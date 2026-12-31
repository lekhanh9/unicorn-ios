import Foundation
import Darwin
import MachO
import CoreFoundation
import UnicornSwift

/// Shared runtime isolation state for in-process `adid` hooks and MIG RPC dispatch.
public final class ADISandboxState {
    public typealias MigDemuxFn = @convention(c) (
        UnsafeMutablePointer<mach_msg_header_t>,
        UnsafeMutablePointer<mach_msg_header_t>
    ) -> Int32

    public static let shared = ADISandboxState()

    public var storageDir: String = ""
    public var customUDID: String = ""
    public var adidBase: UnsafeMutableRawPointer?

    /// Native mode MIG server demux function pointer.
    public var migDemux: MigDemuxFn?

    /// Alias for `migDemux`.
    public var migDemuxPtr: MigDemuxFn? {
        get { migDemux }
        set { migDemux = newValue }
    }

    /// Unicorn mode custom MIG server demux closure.
    public var migDemuxCustom: ((UnsafeMutablePointer<mach_msg_header_t>, UnsafeMutablePointer<mach_msg_header_t>) -> Int32)?

    /// Alias for `migDemuxCustom`.
    public var customMigDemux: ((UnsafeMutablePointer<mach_msg_header_t>, UnsafeMutablePointer<mach_msg_header_t>) -> Int32)? {
        get { migDemuxCustom }
        set { migDemuxCustom = newValue }
    }

    private let stateLock = NSLock()
    private var localAdidPort: mach_port_t = mach_port_t(MACH_PORT_NULL)
    fileprivate var xpcListener: UnsafeMutableRawPointer?
    fileprivate var xpcEndpoint: UnsafeMutableRawPointer?

    private init() {}

    /// Allocate (or return cached) local Mach receive+send port representing `com.apple.adid`.
    public func getOrCreateLocalAdidPort() -> mach_port_t {
        stateLock.lock()
        defer { stateLock.unlock() }
        if localAdidPort == mach_port_t(MACH_PORT_NULL) {
            var port: mach_port_t = mach_port_t(MACH_PORT_NULL)
            if mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS {
                _ = mach_port_insert_right(
                    mach_task_self_,
                    port,
                    port,
                    mach_msg_type_name_t(MACH_MSG_TYPE_MAKE_SEND)
                )
                localAdidPort = port
            }
        }
        return localAdidPort
    }

    /// Cancel and release any cached anonymous XPC listener/endpoint for `com.apple.adid.xpc`.
    public func resetXpcBridge() {
        typealias FnCancel = @convention(c) (UnsafeMutableRawPointer?) -> Void
        typealias FnRelease = @convention(c) (UnsafeMutableRawPointer?) -> Void

        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        let fnCancel = dlsym(rtldDefault, "xpc_connection_cancel").map { unsafeBitCast($0, to: FnCancel.self) }
        let fnRelease = dlsym(rtldDefault, "xpc_release").map { unsafeBitCast($0, to: FnRelease.self) }

        stateLock.lock()
        let ep = xpcEndpoint
        let listener = xpcListener
        xpcEndpoint = nil
        xpcListener = nil
        stateLock.unlock()

        if let ep = ep {
            fnRelease?(ep)
        }
        if let listener = listener {
            fnCancel?(listener)
            fnRelease?(listener)
        }
    }

    fileprivate func updateXpcListener(
        _ newListener: UnsafeMutableRawPointer,
        retain: (@convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?)?,
        release: (@convention(c) (UnsafeMutableRawPointer?) -> Void)?
    ) {
        let retained = retain?(newListener) ?? newListener
        stateLock.lock()
        let oldEp = xpcEndpoint
        let oldListener = xpcListener
        xpcEndpoint = nil
        xpcListener = retained
        stateLock.unlock()

        if let oldEp = oldEp { release?(oldEp) }
        if let oldListener = oldListener { release?(oldListener) }
    }

    fileprivate func getOrCreateXpcEndpoint(
        createEndpoint: @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    ) -> UnsafeMutableRawPointer? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard let listener = xpcListener else { return nil }
        if xpcEndpoint == nil {
            xpcEndpoint = createEndpoint(listener)
        }
        return xpcEndpoint
    }
}

/// Sandbox isolation stubs, file redirection hooks, and in-process MIG RPC dispatcher.
public enum ADISandboxHooks {

    // Portable Mach message bit constants (C function-like macros are not imported into Swift)
    private static let machMsghBitsRemoteMask: UInt32 = 0x0000001f
    private static let machMsghBitsLocalMask: UInt32 = 0x00001f00
    private static let machMsghBitsComplex: UInt32 = 0x80000000

    /// Exact packed CoreADI MIG request size:
    /// hdr(24) + body(4) + ool(16) + ndr(8) + count(4) = 56 bytes (0x38).
    private static let migRequestPacketSize = 56
    private static let offBodyDescriptorCount = 0x18
    private static let offOolAddress = 0x1c
    private static let offOolDeallocate = 0x24
    private static let offOolCopy = 0x25
    private static let offOolType = 0x27
    private static let offOolSize = 0x28

    private static let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
    private static let ptDenyAttach: Int32 = 31

    // MARK: - Thread-Local Pending OOL Copy Tracking

    private struct PendingOOLCopy {
        var addr: vm_address_t = 0
        var size: vm_size_t = 0
    }

    private static let pendingOOLKey: pthread_key_t = {
        var key: pthread_key_t = 0
        pthread_key_create(&key) { ptr in
            free(ptr)
        }
        return key
    }()

    private static func getPendingOOLSlot() -> UnsafeMutablePointer<PendingOOLCopy>? {
        if let raw = pthread_getspecific(pendingOOLKey) {
            return raw.assumingMemoryBound(to: PendingOOLCopy.self)
        }
        guard let mem = calloc(1, MemoryLayout<PendingOOLCopy>.size) else {
            return nil
        }
        pthread_setspecific(pendingOOLKey, mem)
        return mem.assumingMemoryBound(to: PendingOOLCopy.self)
    }

    private static func setPendingOOL(addr: vm_address_t, size: vm_size_t) {
        guard let slot = getPendingOOLSlot() else { return }
        slot.pointee = PendingOOLCopy(addr: addr, size: size)
    }

    private static func clearPendingOOLIfMatching(_ addr: vm_address_t) {
        guard let slot = getPendingOOLSlot(), slot.pointee.addr == addr else { return }
        slot.pointee = PendingOOLCopy(addr: 0, size: 0)
    }

    private static func takePendingOOL() -> PendingOOLCopy {
        guard let slot = getPendingOOLSlot() else { return PendingOOLCopy() }
        let current = slot.pointee
        slot.pointee = PendingOOLCopy(addr: 0, size: 0)
        return current
    }

    // MARK: - Bridge Helpers

    /// Reset cached anonymous XPC listener/endpoint state.
    public static func resetXpcBridge() {
        ADISandboxState.shared.resetXpcBridge()
    }

    // MARK: - In-Process MIG RPC Dispatcher (msgh_size = 56 & OOL alignment fix)

    /// Dispatch a CoreADI MIG RPC (msgh_id 1200..1209) in-process via `migDemux` or `migDemuxCustom`.
    public static func dispatchMigInProcess(
        msg: UnsafeMutablePointer<mach_msg_header_t>,
        option: mach_msg_option_t,
        sendSize: mach_msg_size_t,
        recvSize: mach_msg_size_t,
        recvName: mach_port_t
    ) -> mach_msg_return_t {
        precondition(MemoryLayout<mach_msg_header_t>.size == 24)
        precondition(MemoryLayout<mach_msg_body_t>.size == 4)
        precondition(MemoryLayout<mach_msg_ool_descriptor_t>.size == 16)
        precondition(MemoryLayout<NDR_record_t>.size == 8)

        let reqBufSize = 2048
        let repBufSize = 4096

        let reqBuf = UnsafeMutableRawPointer.allocate(byteCount: reqBufSize, alignment: 16)
        reqBuf.initializeMemory(as: UInt8.self, repeating: 0, count: reqBufSize)
        defer { reqBuf.deallocate() }

        let headerSize = mach_msg_size_t(MemoryLayout<mach_msg_header_t>.size)
        var exactReqSize: mach_msg_size_t = (sendSize >= headerSize) ? sendSize : msg.pointee.msgh_size
        if (msg.pointee.msgh_bits & machMsghBitsComplex) != 0 &&
            Int(exactReqSize) < migRequestPacketSize {
            exactReqSize = mach_msg_size_t(migRequestPacketSize)
        }
        if exactReqSize > 1024 {
            exactReqSize = 1024
        }

        memcpy(reqBuf, msg, Int(exactReqSize))
        let reqHdr = reqBuf.bindMemory(to: mach_msg_header_t.self, capacity: 1)
        reqHdr.pointee.msgh_size = exactReqSize

        // Perform MACH_MSG_VIRTUAL_COPY isolation for OOL descriptor at exact packed offsets
        setPendingOOL(addr: 0, size: 0)
        if (reqHdr.pointee.msgh_bits & machMsghBitsComplex) != 0 &&
            Int(exactReqSize) >= migRequestPacketSize {
            let descriptorCount = reqBuf.loadUnaligned(fromByteOffset: offBodyDescriptorCount, as: UInt32.self)
            let oolAddress = reqBuf.loadUnaligned(fromByteOffset: offOolAddress, as: UInt64.self)
            let oolDeallocate = reqBuf.load(fromByteOffset: offOolDeallocate, as: UInt8.self)
            let oolType = reqBuf.load(fromByteOffset: offOolType, as: UInt8.self)
            let oolSize = reqBuf.loadUnaligned(fromByteOffset: offOolSize, as: UInt32.self)

            if descriptorCount >= 1 &&
                oolType == UInt8(MACH_MSG_OOL_DESCRIPTOR) &&
                oolAddress != 0 &&
                oolSize > 0 &&
                oolDeallocate == 0,
               let srcPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: oolAddress)) {
                var copyAddr: vm_address_t = 0
                if vm_allocate(mach_task_self_, &copyAddr, vm_size_t(oolSize), VM_FLAGS_ANYWHERE) == KERN_SUCCESS,
                   let dstPtr = UnsafeMutableRawPointer(bitPattern: UInt(copyAddr)) {
                    memcpy(dstPtr, srcPtr, Int(oolSize))
                    var addr64 = UInt64(copyAddr)
                    withUnsafeBytes(of: &addr64) { raw in
                        if let base = raw.baseAddress {
                            memcpy(reqBuf.advanced(by: offOolAddress), base, 8)
                        }
                    }
                    reqBuf.storeBytes(of: UInt8(MACH_MSG_VIRTUAL_COPY), toByteOffset: offOolCopy, as: UInt8.self)
                    setPendingOOL(addr: copyAddr, size: vm_size_t(oolSize))
                }
            }
        }

        // Transform request header to match XNU kernel server delivery semantics
        let clientReplyPort = ((option & MACH_RCV_MSG) != 0) ? recvName : msg.pointee.msgh_local_port
        let reqComplex = reqHdr.pointee.msgh_bits & machMsghBitsComplex
        reqHdr.pointee.msgh_local_port = ADISandboxState.shared.getOrCreateLocalAdidPort()
        reqHdr.pointee.msgh_remote_port = clientReplyPort
        reqHdr.pointee.msgh_voucher_port = mach_port_t(MACH_PORT_NULL)
        reqHdr.pointee.msgh_bits = machMsghBits(
            remote: UInt32(MACH_MSG_TYPE_PORT_SEND_ONCE),
            local: UInt32(MACH_MSG_TYPE_PORT_SEND)
        ) | reqComplex

        // Append 4-byte aligned XNU audit trailer immediately after the request body
        let alignedReqSz = (Int(reqHdr.pointee.msgh_size) + 3) & ~3
        let reqTrailer = reqBuf.advanced(by: alignedReqSz).bindMemory(to: mach_msg_max_trailer_t.self, capacity: 1)
        reqTrailer.pointee.msgh_trailer_type = mach_msg_trailer_type_t(MACH_MSG_TRAILER_FORMAT_0)
        reqTrailer.pointee.msgh_trailer_size = mach_msg_trailer_size_t(MemoryLayout<mach_msg_max_trailer_t>.size)
        _ = UnicornCLink.taskAuditToken(&reqTrailer.pointee.msgh_audit)

        let repBuf = UnsafeMutableRawPointer.allocate(byteCount: repBufSize, alignment: 16)
        repBuf.initializeMemory(as: UInt8.self, repeating: 0, count: repBufSize)
        defer { repBuf.deallocate() }
        let repHdr = repBuf.bindMemory(to: mach_msg_header_t.self, capacity: 1)

        if let customDemux = ADISandboxState.shared.migDemuxCustom {
            _ = customDemux(reqHdr, repHdr)
        } else if let nativeDemux = ADISandboxState.shared.migDemux {
            _ = nativeDemux(reqHdr, repHdr)
        }

        // Reclaim temporary OOL copy if server returned early before _mig_deallocate
        let pending = takePendingOOL()
        if pending.addr != 0 && pending.size != 0 {
            _ = vm_deallocate(mach_task_self_, pending.addr, pending.size)
        }

        // Configure reply header & standard trailer for client consumption
        let repComplex = repHdr.pointee.msgh_bits & machMsghBitsComplex
        repHdr.pointee.msgh_bits = machMsghBits(
            remote: 0,
            local: machMsghBitsRemote(reqHdr.pointee.msgh_bits)
        ) | repComplex
        repHdr.pointee.msgh_local_port = clientReplyPort
        repHdr.pointee.msgh_remote_port = mach_port_t(MACH_PORT_NULL)

        let alignedRepSz = (Int(repHdr.pointee.msgh_size) + 3) & ~3
        let trailerSize = MemoryLayout<mach_msg_trailer_t>.size
        if alignedRepSz + trailerSize <= repBufSize {
            let repTrailer = repBuf.advanced(by: alignedRepSz).bindMemory(to: mach_msg_trailer_t.self, capacity: 1)
            repTrailer.pointee.msgh_trailer_type = mach_msg_trailer_type_t(MACH_MSG_TRAILER_FORMAT_0)
            repTrailer.pointee.msgh_trailer_size = mach_msg_trailer_size_t(trailerSize)
        }

        if (option & MACH_RCV_MSG) != 0 {
            var copySize = mach_msg_size_t(alignedRepSz + trailerSize)
            if copySize > recvSize {
                copySize = recvSize
            }
            if copySize < repHdr.pointee.msgh_size && repHdr.pointee.msgh_size <= recvSize {
                copySize = repHdr.pointee.msgh_size
            }
            memcpy(msg, repHdr, Int(copySize))
        }

        return MACH_MSG_SUCCESS
    }

    // MARK: - Non-Variadic File Open Helpers (Used by Swift Hooks & Unicorn ARM64 SVC Bridge)

    /// Redirect `adi*.pb` paths into `ADISandboxState.shared.storageDir` and open with `mode`.
    public static func openDirect(path: UnsafePointer<CChar>?, flags: Int32, mode: Int32) -> Int32 {
        let effectiveMode: Int32 = ((flags & O_CREAT) != 0) ? (mode != 0 ? mode : 0o644) : 0
        let storageDir = ADISandboxState.shared.storageDir
        let origPath = path.map { String(cString: $0) } ?? ""
        let redirected = resolveIsolatedAdiPath(origPath, storageDir: storageDir)
        let target = redirected ?? origPath

        if redirected != nil {
            ensureParentDirs(forFile: target)
        } else if !origPath.isEmpty && (flags & O_CREAT) != 0 && !storageDir.isEmpty && target.hasPrefix(storageDir) {
            ensureParentDirs(forFile: target)
        }

        return target.withCString { cPath in
            UnicornCLink.openWithMode(cPath, flags: flags, mode: effectiveMode)
        }
    }

    /// Data-protected open helper stripping protection class & flags before delegating to `openDirect`.
    public static func openDprotectedDirect(
        path: UnsafePointer<CChar>?,
        flags: Int32,
        protectionClass: Int32,
        dpFlags: Int32,
        mode: Int32
    ) -> Int32 {
        _ = protectionClass
        _ = dpFlags
        let effectiveMode: Int32 = ((flags & O_CREAT) != 0) ? (mode != 0 ? mode : 0o644) : 0
        return openDirect(path: path, flags: flags, mode: effectiveMode)
    }

    /// Alias overload matching C parameter names (`cls`, `dpflags`).
    public static func openDprotectedDirect(
        path: UnsafePointer<CChar>?,
        flags: Int32,
        cls: Int32,
        dpflags: Int32,
        mode: Int32
    ) -> Int32 {
        openDprotectedDirect(path: path, flags: flags, protectionClass: cls, dpFlags: dpflags, mode: mode)
    }

    // MARK: - Hook Table (13 Exported Sandbox & RPC Stubs)

    public static let hookTable: [(symbolName: String, hookFn: UnsafeMutableRawPointer)] = [
        ("_container_system_path_for_identifier", unsafeBitCast(hookContainerSystemPath, to: UnsafeMutableRawPointer.self)),
        ("_CFRunLoopRun",                         unsafeBitCast(hookCFRunLoopRun, to: UnsafeMutableRawPointer.self)),
        ("_ptrace",                               unsafeBitCast(hookPtrace, to: UnsafeMutableRawPointer.self)),
        ("_SecTaskCreateWithAuditToken",          unsafeBitCast(hookSecTaskCreateWithAuditToken, to: UnsafeMutableRawPointer.self)),
        ("_SecTaskCopyValueForEntitlement",       unsafeBitCast(hookSecTaskCopyValueForEntitlement, to: UnsafeMutableRawPointer.self)),
        ("_MGCopyAnswer",                         unsafeBitCast(hookMGCopyAnswer, to: UnsafeMutableRawPointer.self)),
        ("_open_dprotected_np",                   unsafeBitCast(hookOpenDprotectedNP, to: UnsafeMutableRawPointer.self)),
        ("_open",                                 unsafeBitCast(hookOpen, to: UnsafeMutableRawPointer.self)),
        ("_bootstrap_check_in",                   unsafeBitCast(hookBootstrapCheckIn, to: UnsafeMutableRawPointer.self)),
        ("_bootstrap_look_up",                    unsafeBitCast(hookBootstrapLookUp, to: UnsafeMutableRawPointer.self)),
        ("_xpc_connection_create_mach_service",   unsafeBitCast(hookXpcConnectionCreateMachService, to: UnsafeMutableRawPointer.self)),
        ("_mig_deallocate",                       unsafeBitCast(hookMigDeallocate, to: UnsafeMutableRawPointer.self)),
        ("_mach_msg",                             unsafeBitCast(hookMachMsg, to: UnsafeMutableRawPointer.self))
    ]

    // MARK: - @convention(c) Hook Closures

    private static let hookContainerSystemPath: @convention(c) (
        UnsafePointer<CChar>?,
        UnsafeMutablePointer<UInt64>?
    ) -> UnsafeMutablePointer<CChar>? = { _, err in
        let storageDir = ADISandboxState.shared.storageDir
        if !storageDir.isEmpty {
            ensureParentDirs(forFile: storageDir + "/_")
            _ = storageDir.withCString { mkdir($0, 0o755) }
        }
        if let err = err {
            err.pointee = 1 // CONTAINER_ERROR_NONE = 1
        }
        return storageDir.withCString { strdup($0) }
    }

    private static let hookCFRunLoopRun: @convention(c) () -> Void = {
        UnicornCLink.triggerRunloopLongjmp()
    }

    private static let hookPtrace: @convention(c) (
        Int32,
        Int32,
        UnsafeMutableRawPointer?,
        Int32
    ) -> Int32 = { request, pid, addr, data in
        ptraceImpl(request: request, pid: pid, addr: addr, data: data)
    }

    private static let hookSecTaskCreateWithAuditToken: @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?
    ) -> UnsafeMutableRawPointer? = { _, _ in
        typealias FnSecTaskFromSelf = @convention(c) (CFAllocator?) -> UnsafeMutableRawPointer?
        if let sym = dlsym(rtldDefault, "SecTaskCreateFromSelf") {
            let fnSelf = unsafeBitCast(sym, to: FnSecTaskFromSelf.self)
            if let task = fnSelf(kCFAllocatorDefault) {
                return task
            }
        }
        let dict: CFMutableDictionary? = withUnsafePointer(to: kCFTypeDictionaryKeyCallBacks) { keyCB in
            withUnsafePointer(to: kCFTypeDictionaryValueCallBacks) { valCB in
                CFDictionaryCreateMutable(kCFAllocatorDefault, 0, keyCB, valCB)
            }
        }
        guard let dict = dict else { return nil }
        return Unmanaged.passRetained(dict).toOpaque()
    }

    private static let hookSecTaskCopyValueForEntitlement: @convention(c) (
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?,
        UnsafeMutableRawPointer?
    ) -> UnsafeMutableRawPointer? = { _, entitlement, error in
        if let error = error {
            error.storeBytes(of: UInt(0), as: UInt.self)
        }
        if let entitlement = entitlement {
            let cfRef = Unmanaged<CFTypeRef>.fromOpaque(entitlement).takeUnretainedValue()
            if CFGetTypeID(cfRef) == CFStringGetTypeID() {
                let entStr = unsafeBitCast(cfRef, to: CFString.self) as String
                if entStr == "adi-client",
                   let cfVal = CFStringCreateWithCString(
                       kCFAllocatorDefault,
                       "572356293",
                       CFStringBuiltInEncodings.UTF8.rawValue
                   ) {
                    return UnsafeMutableRawPointer(mutating: Unmanaged.passRetained(cfVal).toOpaque())
                }
            }
        }
        guard let boolTrue = kCFBooleanTrue else { return nil }
        return UnsafeMutableRawPointer(mutating: Unmanaged.passRetained(boolTrue).toOpaque())
    }

    private static let hookMGCopyAnswer: @convention(c) (
        UnsafeMutableRawPointer?
    ) -> UnsafeMutableRawPointer? = { key in
        mgCopyAnswerImpl(key: key)
    }

    // Note: Swift @convention(c) cannot declare C variadic `...`, and on ARM64 Darwin variadic
    // arguments are passed on the stack rather than registers. Native calls pass `0o644` as the
    // default mode when `O_CREAT` is set (which matches `adi.pb`'s required permissions); Unicorn
    // emulation dispatches directly to `openDprotectedDirect` with stack arg `s[0]`.
    private static let hookOpenDprotectedNP: @convention(c) (
        UnsafePointer<CChar>?,
        Int32,
        Int32,
        Int32
    ) -> Int32 = { path, flags, cls, dpflags in
        openDprotectedDirect(path: path, flags: flags, protectionClass: cls, dpFlags: dpflags, mode: 0o644)
    }

    // Note: Swift @convention(c) uses default mode `0o644` on `O_CREAT` for native calls (matching
    // `adi.pb`); Unicorn emulation dispatches directly to `openDirect` with stack arg `s[0]`.
    private static let hookOpen: @convention(c) (
        UnsafePointer<CChar>?,
        Int32
    ) -> Int32 = { path, flags in
        openDirect(path: path, flags: flags, mode: 0o644)
    }

    private static let hookBootstrapCheckIn: @convention(c) (
        mach_port_t,
        UnsafePointer<CChar>?,
        UnsafeMutablePointer<mach_port_t>?
    ) -> Int32 = { _, _, sp in
        let port = ADISandboxState.shared.getOrCreateLocalAdidPort()
        if port == mach_port_t(MACH_PORT_NULL) {
            return KERN_FAILURE
        }
        if let sp = sp {
            sp.pointee = port
        }
        return KERN_SUCCESS
    }

    private static let hookBootstrapLookUp: @convention(c) (
        mach_port_t,
        UnsafePointer<CChar>?,
        UnsafeMutablePointer<mach_port_t>?
    ) -> Int32 = { bp, serviceName, sp in
        bootstrapLookUpImpl(bp: bp, serviceName: serviceName, sp: sp)
    }

    private static let hookXpcConnectionCreateMachService: @convention(c) (
        UnsafePointer<CChar>?,
        UnsafeMutableRawPointer?,
        UInt64
    ) -> UnsafeMutableRawPointer? = { name, tq, flags in
        xpcCreateMachServiceImpl(name: name, tq: tq, flags: flags)
    }

    private static let hookMigDeallocate: @convention(c) (
        vm_address_t,
        vm_size_t
    ) -> Void = { addr, size in
        if addr == 0 || size == 0 { return }
        clearPendingOOLIfMatching(addr)
        _ = vm_deallocate(mach_task_self_, addr, size)
    }

    private static let hookMachMsg: @convention(c) (
        UnsafeMutablePointer<mach_msg_header_t>?,
        mach_msg_option_t,
        mach_msg_size_t,
        mach_msg_size_t,
        mach_port_t,
        mach_msg_timeout_t,
        mach_port_t
    ) -> mach_msg_return_t = { msg, option, sendSize, recvSize, recvName, timeout, notify in
        machMsgImpl(
            msg: msg,
            option: option,
            sendSize: sendSize,
            recvSize: recvSize,
            recvName: recvName,
            timeout: timeout,
            notify: notify
        )
    }

    // MARK: - Hook Implementations

    private static func ptraceImpl(
        request: Int32,
        pid: Int32,
        addr: UnsafeMutableRawPointer?,
        data: Int32
    ) -> Int32 {
        if request == ptDenyAttach {
            return 0
        }
        typealias FnPtrace = @convention(c) (Int32, Int32, UnsafeMutableRawPointer?, Int32) -> Int32
        let selfPtr = unsafeBitCast(hookPtrace, to: UnsafeMutableRawPointer.self)
        if let sym = dlsym(rtldDefault, "ptrace"), sym != selfPtr {
            return unsafeBitCast(sym, to: FnPtrace.self)(request, pid, addr, data)
        }
        return 0
    }

    private static func mgCopyAnswerImpl(key: UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer? {
        if let key = key {
            let cfRef = Unmanaged<CFTypeRef>.fromOpaque(key).takeUnretainedValue()
            if CFGetTypeID(cfRef) == CFStringGetTypeID() {
                let keyStr = unsafeBitCast(cfRef, to: CFString.self) as String
                let customUDID = ADISandboxState.shared.customUDID
                if !customUDID.isEmpty && keyStr == "UniqueDeviceID",
                   let cfUDID = CFStringCreateWithCString(
                       kCFAllocatorDefault,
                       customUDID,
                       CFStringBuiltInEncodings.UTF8.rawValue
                   ) {
                    return UnsafeMutableRawPointer(mutating: Unmanaged.passRetained(cfUDID).toOpaque())
                }
            }
        }

        typealias FnMGCopyAnswer = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        let selfPtr = unsafeBitCast(hookMGCopyAnswer, to: UnsafeMutableRawPointer.self)
        var origSym = dlsym(rtldDefault, "MGCopyAnswer")
        if origSym == nil, let mgLib = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_GLOBAL) {
            origSym = dlsym(mgLib, "MGCopyAnswer")
        }
        if let sym = origSym, sym != selfPtr {
            return unsafeBitCast(sym, to: FnMGCopyAnswer.self)(key)
        }
        return nil
    }

    private static func bootstrapLookUpImpl(
        bp: mach_port_t,
        serviceName: UnsafePointer<CChar>?,
        sp: UnsafeMutablePointer<mach_port_t>?
    ) -> Int32 {
        if let serviceName = serviceName, String(cString: serviceName).contains("adid") {
            let port = ADISandboxState.shared.getOrCreateLocalAdidPort()
            if port == mach_port_t(MACH_PORT_NULL) {
                return KERN_FAILURE
            }
            _ = mach_port_mod_refs(mach_task_self_, port, mach_port_right_t(MACH_PORT_RIGHT_SEND), 1)
            if let sp = sp {
                sp.pointee = port
            }
            return KERN_SUCCESS
        }

        typealias FnBootstrapLookUp = @convention(c) (
            mach_port_t,
            UnsafePointer<CChar>?,
            UnsafeMutablePointer<mach_port_t>?
        ) -> Int32
        let selfPtr = unsafeBitCast(hookBootstrapLookUp, to: UnsafeMutableRawPointer.self)
        if let sym = dlsym(rtldDefault, "bootstrap_look_up"), sym != selfPtr {
            return unsafeBitCast(sym, to: FnBootstrapLookUp.self)(bp, serviceName, sp)
        }
        return KERN_FAILURE
    }

    private static func xpcCreateMachServiceImpl(
        name: UnsafePointer<CChar>?,
        tq: UnsafeMutableRawPointer?,
        flags: UInt64
    ) -> UnsafeMutableRawPointer? {
        let kXPCMachServiceListener: UInt64 = 1

        typealias FnConnCreate = @convention(c) (UnsafePointer<CChar>?, UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        typealias FnEndpointCreate = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        typealias FnConnFromEndpoint = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        typealias FnSetTargetQueue = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> Void
        typealias FnRetain = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        typealias FnRelease = @convention(c) (UnsafeMutableRawPointer?) -> Void
        typealias FnOrig = @convention(c) (UnsafePointer<CChar>?, UnsafeMutableRawPointer?, UInt64) -> UnsafeMutableRawPointer?

        let fnConnCreate = dlsym(rtldDefault, "xpc_connection_create").map { unsafeBitCast($0, to: FnConnCreate.self) }
        let fnEndpointCreate = dlsym(rtldDefault, "xpc_endpoint_create").map { unsafeBitCast($0, to: FnEndpointCreate.self) }
        let fnConnFromEp = dlsym(rtldDefault, "xpc_connection_create_from_endpoint").map { unsafeBitCast($0, to: FnConnFromEndpoint.self) }
        let fnSetTQ = dlsym(rtldDefault, "xpc_connection_set_target_queue").map { unsafeBitCast($0, to: FnSetTargetQueue.self) }
        let fnRetain = dlsym(rtldDefault, "xpc_retain").map { unsafeBitCast($0, to: FnRetain.self) }
        let fnRelease = dlsym(rtldDefault, "xpc_release").map { unsafeBitCast($0, to: FnRelease.self) }

        let isAdidSvc = name.map { String(cString: $0).contains("adid") } ?? false

        if (flags & kXPCMachServiceListener) != 0 {
            if let fnConnCreate = fnConnCreate {
                let conn = fnConnCreate(nil, tq)
                if isAdidSvc, let conn = conn {
                    ADISandboxState.shared.updateXpcListener(conn, retain: fnRetain, release: fnRelease)
                }
                return conn
            }
        } else if isAdidSvc, let fnEndpointCreate = fnEndpointCreate {
            if let endpoint = ADISandboxState.shared.getOrCreateXpcEndpoint(createEndpoint: fnEndpointCreate),
               let fnConnFromEp = fnConnFromEp {
                let client = fnConnFromEp(endpoint)
                if let client = client, let tq = tq {
                    fnSetTQ?(client, tq)
                }
                return client
            }
        }

        let selfPtr = unsafeBitCast(hookXpcConnectionCreateMachService, to: UnsafeMutableRawPointer.self)
        if let sym = dlsym(rtldDefault, "xpc_connection_create_mach_service"), sym != selfPtr {
            return unsafeBitCast(sym, to: FnOrig.self)(name, tq, flags)
        }
        return nil
    }

    private static func machMsgImpl(
        msg: UnsafeMutablePointer<mach_msg_header_t>?,
        option: mach_msg_option_t,
        sendSize: mach_msg_size_t,
        recvSize: mach_msg_size_t,
        recvName: mach_port_t,
        timeout: mach_msg_timeout_t,
        notify: mach_port_t
    ) -> mach_msg_return_t {
        if let msg = msg,
           (ADISandboxState.shared.migDemux != nil || ADISandboxState.shared.migDemuxCustom != nil),
           msg.pointee.msgh_id >= 1200 && msg.pointee.msgh_id <= 1209,
           (option & MACH_SEND_MSG) != 0 {
            return dispatchMigInProcess(
                msg: msg,
                option: option,
                sendSize: sendSize,
                recvSize: recvSize,
                recvName: recvName
            )
        }

        typealias FnMachMsg = @convention(c) (
            UnsafeMutablePointer<mach_msg_header_t>?,
            mach_msg_option_t,
            mach_msg_size_t,
            mach_msg_size_t,
            mach_port_t,
            mach_msg_timeout_t,
            mach_port_t
        ) -> mach_msg_return_t
        let selfPtr = unsafeBitCast(hookMachMsg, to: UnsafeMutableRawPointer.self)
        if let sym = dlsym(rtldDefault, "mach_msg"), sym != selfPtr {
            return unsafeBitCast(sym, to: FnMachMsg.self)(msg, option, sendSize, recvSize, recvName, timeout, notify)
        }
        return MACH_MSG_SUCCESS
    }

    // MARK: - Private Path & Bitfield Helpers

    private static func machMsghBits(remote: UInt32, local: UInt32) -> UInt32 {
        (remote & machMsghBitsRemoteMask) | ((local << 8) & machMsghBitsLocalMask)
    }

    private static func machMsghBitsRemote(_ bits: UInt32) -> UInt32 {
        bits & machMsghBitsRemoteMask
    }

    private static func ensureParentDirs(forFile filePath: String) {
        var searchStart = filePath.startIndex
        if searchStart < filePath.endIndex {
            searchStart = filePath.index(after: searchStart)
        }
        while searchStart < filePath.endIndex,
              let slashIdx = filePath[searchStart...].firstIndex(of: "/") {
            let sub = String(filePath[..<slashIdx])
            if !sub.isEmpty {
                _ = sub.withCString { mkdir($0, 0o755) }
            }
            searchStart = filePath.index(after: slashIdx)
        }
    }

    private static func resolveIsolatedAdiPath(_ path: String, storageDir: String) -> String? {
        guard !path.isEmpty, !storageDir.isEmpty else { return nil }
        let fname: Substring
        if let slashIdx = path.lastIndex(of: "/") {
            fname = path[path.index(after: slashIdx)...]
        } else {
            fname = Substring(path)
        }
        if fname.contains("adi") && fname.contains(".pb") {
            _ = storageDir.withCString { mkdir($0, 0o755) }
            return storageDir + "/" + fname
        }
        return nil
    }
}
