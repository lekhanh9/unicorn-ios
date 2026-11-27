import Foundation
import Darwin
import CUnicorn
import UnicornSwift

public enum CoreADIEngineMode: String, CustomStringConvertible {
    case native
    case unicorn
    case unloaded

    public var description: String {
        switch self {
        case .native: return "Native (In-Process)"
        case .unicorn: return "Unicorn ARM64 Emulation"
        case .unloaded: return "Unloaded"
        }
    }
}

public enum CoreADIError: Error, LocalizedError, Equatable {
    case notInitialized
    case binaryNotFound
    case nativeLoadFailed
    case unicornInitFailed
    case adiFailure(Int32)

    public var errorDescription: String? {
        switch self {
        case .notInitialized: return "CoreADIEngine is not initialized"
        case .binaryNotFound: return "Required system binary (adid/akd) not found"
        case .nativeLoadFailed: return "Native in-process CoreADI initialization failed"
        case .unicornInitFailed: return "Unicorn ARM64 CoreADI initialization failed"
        case .adiFailure(let code): return "CoreADI operation failed with status \(code)"
        }
    }
}

public final class CoreADIEngine {
    private static let kAdidMainFallbackOffset: UInt = 0xdeb98
    private static let kAdidMigDemuxFallbackOffset: UInt = 0x14d4
    private static let kAdidTextSizeFallback: Int = 0x198000
    private static let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
    private static let mapFailed = UnsafeMutableRawPointer(bitPattern: -1)

    private typealias FnGetIDMSRoutingInfo = @convention(c) (UInt64, UnsafeMutablePointer<UInt64>?) -> Int32
    private typealias FnSetIDMSRoutingInfo = @convention(c) (UInt64, UInt64) -> Int32
    private typealias FnRequestOTP = @convention(c) (
        UInt64,
        UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        UnsafeMutablePointer<UInt32>?,
        UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        UnsafeMutablePointer<UInt32>?
    ) -> Int32
    private typealias FnDispose = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnIsMachineProvisioned = @convention(c) (UInt64) -> Int32
    private typealias FnStartProvisioning = @convention(c) (
        UInt64,
        UnsafePointer<UInt8>?,
        UInt32,
        UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        UnsafeMutablePointer<UInt32>?,
        UnsafeMutablePointer<UInt32>?
    ) -> Int32
    private typealias FnEndProvisioning = @convention(c) (
        UInt32,
        UnsafePointer<UInt8>?,
        UInt32,
        UnsafePointer<UInt8>?,
        UInt32
    ) -> Int32
    private typealias FnDestroySession = @convention(c) (UInt32) -> Int32
    private typealias FnSynchronize = @convention(c) (
        UInt64,
        UnsafePointer<UInt8>?,
        UInt32,
        UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        UnsafeMutablePointer<UInt32>?,
        UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        UnsafeMutablePointer<UInt32>?
    ) -> Int32
    private typealias FnEraseProvisioning = @convention(c) (UInt64) -> Int32

    private let lock = NSLock()

    public private(set) var mode: CoreADIEngineMode = .unloaded
    public var isReady: Bool { mode != .unloaded }

    private var adidBase: UnsafeMutableRawPointer?
    private var adidSpan: Int = 0
    private var adidSlide: Int = 0
    private var adidMainOffset: UInt = kAdidMainFallbackOffset

    private var akdBase: UnsafeMutableRawPointer?
    private var akdSpan: Int = 0
    private var akdSlide: Int = 0

    private var addresses = AKADIProxyAddresses()
    private var ucRuntime: UnicornARM64Runtime?

    public init() {}

    deinit {
        ADISandboxState.shared.migDemuxPtr = nil
        ADISandboxState.shared.customMigDemux = nil
        ADISandboxState.shared.adidBase = nil
        ucRuntime = nil

        // In Native mode, libdispatch/libxpc hold references inside adidBase until process exit.
        if mode != .native {
            if let adidBase = adidBase, adidSpan > 0 {
                munmap(adidBase, adidSpan)
            }
            if let akdBase = akdBase, akdSpan > 0 {
                munmap(akdBase, akdSpan)
            }
        }
        adidBase = nil
        akdBase = nil
        mode = .unloaded
    }

    // MARK: - Initialization

    public func initialize(storagePath: String, customUDID: String = "") throws {
        lock.lock()
        defer { lock.unlock() }

        mkdir(storagePath, 0o755)
        var resolvedPath = storagePath
        if let real = realpath(storagePath, nil) {
            resolvedPath = String(cString: real)
            free(real)
        }

        let state = ADISandboxState.shared
        state.storageDir = resolvedPath
        state.customUDID = customUDID
        state.migDemuxPtr = nil
        state.customMigDemux = nil
        state.adidBase = nil
        state.resetXpcBridge()

        let modeEnv = ProcessInfo.processInfo.environment["ANISETTE_ENGINE_MODE"]
        let forceUnicorn = (modeEnv == "unicorn")
        let forceNative = (modeEnv == "native")

        if !forceUnicorn {
            do {
                try loadAdidNative()
                ADISandboxState.shared.adidBase = adidBase
                try runAdidMainNative()
                try loadAkdClientNative()
                mode = .native
                return
            } catch {
                cleanupPartialNativeLoad()
                if forceNative {
                    throw error is CoreADIError ? error : CoreADIError.nativeLoadFailed
                }
            }
        }

        do {
            try loadUnicornMode()
            mode = .unicorn
        } catch let err as CoreADIError {
            throw err
        } catch {
            throw CoreADIError.unicornInitFailed
        }
    }

    private func cleanupPartialNativeLoad() {
        if let base = adidBase, adidSpan > 0 {
            munmap(base, adidSpan)
        }
        adidBase = nil
        adidSpan = 0
        adidSlide = 0
        adidMainOffset = Self.kAdidMainFallbackOffset

        if let base = akdBase, akdSpan > 0 {
            munmap(base, akdSpan)
        }
        akdBase = nil
        akdSpan = 0
        akdSlide = 0

        ADISandboxState.shared.migDemuxPtr = nil
        ADISandboxState.shared.adidBase = nil
    }

    private func nativeResolveSymbol(_ symbolName: String) -> UInt64 {
        if let hook = ADISandboxHooks.hookTable.first(where: { $0.symbolName == symbolName }) {
            return UInt64(UInt(bitPattern: hook.hookFn))
        }
        let bare = symbolName.hasPrefix("_") ? String(symbolName.dropFirst()) : symbolName
        if bare == "dyld_stub_binder" {
            return 0
        }
        guard let sym = dlsym(Self.rtldDefault, bare) else {
            return 0
        }
        return UInt64(UInt(bitPattern: sym))
    }

    private func loadAdidNative() throws {
        guard let path = MachOLoader.findAdidPath() else {
            throw CoreADIError.binaryNotFound
        }
        let fd = Darwin.open(path, O_RDONLY)
        guard fd >= 0 else {
            throw CoreADIError.nativeLoadFailed
        }
        defer { Darwin.close(fd) }

        MachOLoader.preloadDylibs(fd: fd)
        let segments = try MachOLoader.parseSegments(fd: fd)

        var minAddr: UInt64 = .max
        var maxAddr: UInt64 = 0
        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            if seg.vmaddr < minAddr { minAddr = seg.vmaddr }
            if seg.vmaddr + seg.vmsize > maxAddr { maxAddr = seg.vmaddr + seg.vmsize }
        }
        guard minAddr != .max, maxAddr > minAddr else {
            throw CoreADIError.nativeLoadFailed
        }

        let totalSpan = Int(maxAddr - minAddr)
        let base = mmap(nil, totalSpan, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard base != Self.mapFailed, let base = base else {
            throw CoreADIError.nativeLoadFailed
        }

        let slide = Int(bitPattern: UInt(bitPattern: base) &- UInt(truncatingIfNeeded: minAddr))
        var textSegSize = Self.kAdidTextSizeFallback

        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            let segAddrVal = UInt(bitPattern: Int(bitPattern: UInt(truncatingIfNeeded: seg.vmaddr)) &+ slide)
            guard let segPtr = UnsafeMutableRawPointer(bitPattern: segAddrVal) else {
                munmap(base, totalSpan)
                throw CoreADIError.nativeLoadFailed
            }

            if seg.name == "__TEXT" {
                textSegSize = Int(seg.vmsize)
                guard MachOLoader.mapExecutableSegment(
                    target: segPtr,
                    vmsize: Int(seg.vmsize),
                    filesize: Int(seg.filesize),
                    fd: fd,
                    fileoff: off_t(seg.fileoff)
                ) else {
                    munmap(base, totalSpan)
                    throw CoreADIError.nativeLoadFailed
                }
            } else {
                let rw = mmap(segPtr, Int(seg.vmsize), PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0)
                if rw == Self.mapFailed {
                    munmap(base, totalSpan)
                    throw CoreADIError.nativeLoadFailed
                }
                if seg.filesize > 0 {
                    guard MachOLoader.preadAll(fd: fd, buffer: segPtr, count: Int(seg.filesize), offset: off_t(seg.fileoff)) else {
                        munmap(base, totalSpan)
                        throw CoreADIError.nativeLoadFailed
                    }
                }
            }
        }

        adidBase = base
        adidSpan = totalSpan
        adidSlide = slide
        if let entryOff = MachOLoader.findEntryOffset(fd: fd) {
            adidMainOffset = UInt(truncatingIfNeeded: entryOff)
        } else {
            adidMainOffset = Self.kAdidMainFallbackOffset
        }

        do {
            try MachOLoader.applyRebase(fd: fd, slide: slide, segments: segments)
            try MachOLoader.applyBind(fd: fd, slide: slide, segments: segments, resolver: nativeResolveSymbol)
        } catch {
            munmap(base, totalSpan)
            adidBase = nil
            adidSpan = 0
            adidSlide = 0
            throw CoreADIError.nativeLoadFailed
        }

        let scanned = MachOLoader.scanMigDemux(textBase: base, textSize: textSegSize)
        let migAddr = scanned != 0 ? scanned : UInt64(UInt(bitPattern: base) + Self.kAdidMigDemuxFallbackOffset)
        if let migPtr = UnsafeMutableRawPointer(bitPattern: UInt(truncatingIfNeeded: migAddr)) {
            typealias MigDemuxFn = @convention(c) (
                UnsafeMutablePointer<mach_msg_header_t>,
                UnsafeMutablePointer<mach_msg_header_t>
            ) -> Int32
            ADISandboxState.shared.migDemuxPtr = unsafeBitCast(migPtr, to: MigDemuxFn.self)
        }
    }

    private func runAdidMainNative() throws {
        guard let adidBase = adidBase else {
            throw CoreADIError.nativeLoadFailed
        }
        let mainAddr = UInt(bitPattern: adidBase) + adidMainOffset
        guard let mainPtr = UnsafeMutableRawPointer(bitPattern: mainAddr) else {
            throw CoreADIError.nativeLoadFailed
        }
        typealias AdidMainFn = @convention(c) (Int32, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Int32
        let fn = unsafeBitCast(mainPtr, to: AdidMainFn.self)

        let arg0 = strdup("adid")
        defer { free(arg0) }
        let argv = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: 2)
        defer { argv.deallocate() }
        argv[0] = arg0
        argv[1] = nil

        let rc = uc_swift_run_adid_main_with_jmp(fn, 1, argv)
        guard rc == 0 else {
            throw CoreADIError.nativeLoadFailed
        }
    }

    private func loadAkdClientNative() throws {
        guard let path = MachOLoader.findAkdPath() else {
            throw CoreADIError.binaryNotFound
        }
        let fd = Darwin.open(path, O_RDONLY)
        guard fd >= 0 else {
            throw CoreADIError.nativeLoadFailed
        }
        defer { Darwin.close(fd) }

        MachOLoader.preloadDylibs(fd: fd)
        let segments = try MachOLoader.parseSegments(fd: fd)

        var minAddr: UInt64 = .max
        var maxAddr: UInt64 = 0
        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            if seg.vmaddr < minAddr { minAddr = seg.vmaddr }
            if seg.vmaddr + seg.vmsize > maxAddr { maxAddr = seg.vmaddr + seg.vmsize }
        }
        guard minAddr != .max, maxAddr > minAddr else {
            throw CoreADIError.nativeLoadFailed
        }

        let totalSpan = Int(maxAddr - minAddr)
        let base = mmap(nil, totalSpan, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard base != Self.mapFailed, let base = base else {
            throw CoreADIError.nativeLoadFailed
        }

        let slide = Int(bitPattern: UInt(bitPattern: base) &- UInt(truncatingIfNeeded: minAddr))
        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            let segAddrVal = UInt(bitPattern: Int(bitPattern: UInt(truncatingIfNeeded: seg.vmaddr)) &+ slide)
            guard let segPtr = UnsafeMutableRawPointer(bitPattern: segAddrVal) else {
                munmap(base, totalSpan)
                throw CoreADIError.nativeLoadFailed
            }
            let rw = mmap(segPtr, Int(seg.vmsize), PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0)
            if rw == Self.mapFailed {
                munmap(base, totalSpan)
                throw CoreADIError.nativeLoadFailed
            }
            if seg.filesize > 0 {
                guard MachOLoader.preadAll(fd: fd, buffer: segPtr, count: Int(seg.filesize), offset: off_t(seg.fileoff)) else {
                    munmap(base, totalSpan)
                    throw CoreADIError.nativeLoadFailed
                }
            }
        }

        akdBase = base
        akdSpan = totalSpan
        akdSlide = slide

        try MachOLoader.applyChainedFixups(fd: fd, slide: slide, segments: segments, resolver: nativeResolveSymbol)

        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            if seg.name.contains("__TEXT") {
                let segAddrVal = UInt(bitPattern: Int(bitPattern: UInt(truncatingIfNeeded: seg.vmaddr)) &+ slide)
                guard let segPtr = UnsafeMutableRawPointer(bitPattern: segAddrVal),
                      MachOLoader.mapExecutableSegment(
                        target: segPtr,
                        vmsize: Int(seg.vmsize),
                        filesize: Int(seg.filesize),
                        fd: fd,
                        fileoff: off_t(seg.fileoff)
                      ) else {
                    munmap(base, totalSpan)
                    akdBase = nil
                    akdSpan = 0
                    akdSlide = 0
                    throw CoreADIError.nativeLoadFailed
                }
            }
        }

        addresses = MachOLoader.resolveAKADIProxyMethods(akdBase: base, akdSlide: slide)
    }

    private func loadUnicornMode() throws {
        guard let adidPath = MachOLoader.findAdidPath(),
              let akdPath = MachOLoader.findAkdPath() else {
            throw CoreADIError.binaryNotFound
        }

        let runtime = UnicornARM64Runtime()
        try runtime.loadAdid(path: adidPath)
        try runtime.runAdidMain()
        try runtime.loadAkd(path: akdPath)

        guard let akdMem = runtime.akdBase else {
            throw CoreADIError.unicornInitFailed
        }

        addresses = MachOLoader.resolveAKADIProxyMethods(akdBase: akdMem, akdSlide: runtime.akdSlide)
        adidSlide = runtime.adidSlide
        akdSlide = runtime.akdSlide
        ucRuntime = runtime
    }

    // MARK: - CoreADI Client APIs

    private func disposeUnlocked(_ ptr: UnsafeMutableRawPointer?) {
        guard let ptr = ptr else { return }
        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.dispose)) {
            let fn = unsafeBitCast(fnPtr, to: FnDispose.self)
            fn(ptr)
        } else if mode == .unicorn, let uc = ucRuntime, addresses.dispose != 0 {
            _ = uc.callAkdFunction(address: addresses.dispose, args: [UInt64(UInt(bitPattern: ptr))])
        }
    }

    public func dispose(_ ptr: UnsafeMutableRawPointer?) {
        lock.lock()
        defer { lock.unlock() }
        disposeUnlocked(ptr)
    }

    public func getRoutingInfo(dsid: UInt64) -> (status: Int32, routingInfo: UInt64) {
        lock.lock()
        defer { lock.unlock() }

        var rinfo: UInt64 = 0
        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.getRoutingInfo)) {
            let fn = unsafeBitCast(fnPtr, to: FnGetIDMSRoutingInfo.self)
            let rc = fn(dsid, &rinfo)
            return (rc, rinfo)
        }
        if mode == .unicorn, let uc = ucRuntime, addresses.getRoutingInfo != 0 {
            let rc = withUnsafeMutablePointer(to: &rinfo) { ptr -> Int32 in
                let raw = uc.callAkdFunction(
                    address: addresses.getRoutingInfo,
                    args: [dsid, UInt64(UInt(bitPattern: ptr))]
                )
                return Int32(truncatingIfNeeded: raw)
            }
            return (rc, rinfo)
        }
        return (-1, 0)
    }

    public func setRoutingInfo(dsid: UInt64, routingInfo: UInt64) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.setRoutingInfo)) {
            let fn = unsafeBitCast(fnPtr, to: FnSetIDMSRoutingInfo.self)
            return fn(dsid, routingInfo)
        }
        if mode == .unicorn, let uc = ucRuntime, addresses.setRoutingInfo != 0 {
            let raw = uc.callAkdFunction(address: addresses.setRoutingInfo, args: [dsid, routingInfo])
            return Int32(truncatingIfNeeded: raw)
        }
        return -1
    }

    public func requestOTP(dsid: UInt64) -> (status: Int32, mid: Data, otp: Data) {
        lock.lock()
        defer { lock.unlock() }

        var midPtr: UnsafeMutablePointer<UInt8>?
        var midSz: UInt32 = 0
        var otpPtr: UnsafeMutablePointer<UInt8>?
        var otpSz: UInt32 = 0

        var rc: Int32 = -1
        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.requestOTP)) {
            let fn = unsafeBitCast(fnPtr, to: FnRequestOTP.self)
            rc = fn(dsid, &midPtr, &midSz, &otpPtr, &otpSz)
        } else if mode == .unicorn, let uc = ucRuntime, addresses.requestOTP != 0 {
            rc = withUnsafeMutablePointer(to: &midPtr) { pMidPtr in
                withUnsafeMutablePointer(to: &midSz) { pMidSz in
                    withUnsafeMutablePointer(to: &otpPtr) { pOtpPtr in
                        withUnsafeMutablePointer(to: &otpSz) { pOtpSz in
                            let raw = uc.callAkdFunction(
                                address: addresses.requestOTP,
                                args: [
                                    dsid,
                                    UInt64(UInt(bitPattern: pMidPtr)),
                                    UInt64(UInt(bitPattern: pMidSz)),
                                    UInt64(UInt(bitPattern: pOtpPtr)),
                                    UInt64(UInt(bitPattern: pOtpSz))
                                ]
                            )
                            return Int32(truncatingIfNeeded: raw)
                        }
                    }
                }
            }
        }

        var mid = Data()
        var otp = Data()
        if rc == 0 {
            if let m = midPtr, midSz > 0 {
                mid = Data(bytes: m, count: Int(midSz))
                disposeUnlocked(m)
            }
            if let o = otpPtr, otpSz > 0 {
                otp = Data(bytes: o, count: Int(otpSz))
                disposeUnlocked(o)
            }
        }
        return (rc, mid, otp)
    }

    public func isMachineProvisioned(dsid: UInt64) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.isMachineProvisioned)) {
            let fn = unsafeBitCast(fnPtr, to: FnIsMachineProvisioned.self)
            return fn(dsid)
        }
        if mode == .unicorn, let uc = ucRuntime, addresses.isMachineProvisioned != 0 {
            let raw = uc.callAkdFunction(address: addresses.isMachineProvisioned, args: [dsid])
            return Int32(truncatingIfNeeded: raw)
        }
        return -1
    }

    public func startProvisioning(dsid: UInt64, spim: Data) -> (status: Int32, cpim: Data, session: UInt32) {
        lock.lock()
        defer { lock.unlock() }

        var cpimPtr: UnsafeMutablePointer<UInt8>?
        var cpimSz: UInt32 = 0
        var session: UInt32 = 0

        var rc: Int32 = -1
        spim.withUnsafeBytes { spimBuf in
            let spimBase = spimBuf.bindMemory(to: UInt8.self).baseAddress
            if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.startProvisioning)) {
                let fn = unsafeBitCast(fnPtr, to: FnStartProvisioning.self)
                rc = fn(dsid, spimBase, UInt32(spim.count), &cpimPtr, &cpimSz, &session)
            } else if mode == .unicorn, let uc = ucRuntime, addresses.startProvisioning != 0 {
                rc = withUnsafeMutablePointer(to: &cpimPtr) { pCpimPtr in
                    withUnsafeMutablePointer(to: &cpimSz) { pCpimSz in
                        withUnsafeMutablePointer(to: &session) { pSession in
                            let raw = uc.callAkdFunction(
                                address: addresses.startProvisioning,
                                args: [
                                    dsid,
                                    UInt64(UInt(bitPattern: spimBase)),
                                    UInt64(spim.count),
                                    UInt64(UInt(bitPattern: pCpimPtr)),
                                    UInt64(UInt(bitPattern: pCpimSz)),
                                    UInt64(UInt(bitPattern: pSession))
                                ]
                            )
                            return Int32(truncatingIfNeeded: raw)
                        }
                    }
                }
            }
        }

        var cpim = Data()
        if rc == 0, let c = cpimPtr, cpimSz > 0 {
            cpim = Data(bytes: c, count: Int(cpimSz))
            disposeUnlocked(c)
        }
        return (rc, cpim, session)
    }

    public func endProvisioning(session: UInt32, ptm: Data, tk: Data) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        return ptm.withUnsafeBytes { ptmBuf in
            tk.withUnsafeBytes { tkBuf in
                let ptmBase = ptmBuf.bindMemory(to: UInt8.self).baseAddress
                let tkBase = tkBuf.bindMemory(to: UInt8.self).baseAddress
                if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.endProvisioning)) {
                    let fn = unsafeBitCast(fnPtr, to: FnEndProvisioning.self)
                    return fn(session, ptmBase, UInt32(ptm.count), tkBase, UInt32(tk.count))
                }
                if mode == .unicorn, let uc = ucRuntime, addresses.endProvisioning != 0 {
                    let raw = uc.callAkdFunction(
                        address: addresses.endProvisioning,
                        args: [
                            UInt64(session),
                            UInt64(UInt(bitPattern: ptmBase)),
                            UInt64(ptm.count),
                            UInt64(UInt(bitPattern: tkBase)),
                            UInt64(tk.count)
                        ]
                    )
                    return Int32(truncatingIfNeeded: raw)
                }
                return -1
            }
        }
    }

    public func destroySession(_ session: UInt32) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.destroySession)) {
            let fn = unsafeBitCast(fnPtr, to: FnDestroySession.self)
            return fn(session)
        }
        if mode == .unicorn, let uc = ucRuntime, addresses.destroySession != 0 {
            let raw = uc.callAkdFunction(address: addresses.destroySession, args: [UInt64(session)])
            return Int32(truncatingIfNeeded: raw)
        }
        return -1
    }

    public func synchronize(dsid: UInt64, sim: Data) -> (status: Int32, mid: Data, srm: Data) {
        lock.lock()
        defer { lock.unlock() }

        var midPtr: UnsafeMutablePointer<UInt8>?
        var midSz: UInt32 = 0
        var srmPtr: UnsafeMutablePointer<UInt8>?
        var srmSz: UInt32 = 0

        var rc: Int32 = -1
        sim.withUnsafeBytes { simBuf in
            let simBase = simBuf.bindMemory(to: UInt8.self).baseAddress
            if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.synchronize)) {
                let fn = unsafeBitCast(fnPtr, to: FnSynchronize.self)
                rc = fn(dsid, simBase, UInt32(sim.count), &midPtr, &midSz, &srmPtr, &srmSz)
            } else if mode == .unicorn, let uc = ucRuntime, addresses.synchronize != 0 {
                rc = withUnsafeMutablePointer(to: &midPtr) { pMidPtr in
                    withUnsafeMutablePointer(to: &midSz) { pMidSz in
                        withUnsafeMutablePointer(to: &srmPtr) { pSrmPtr in
                            withUnsafeMutablePointer(to: &srmSz) { pSrmSz in
                                let raw = uc.callAkdFunction(
                                    address: addresses.synchronize,
                                    args: [
                                        dsid,
                                        UInt64(UInt(bitPattern: simBase)),
                                        UInt64(sim.count),
                                        UInt64(UInt(bitPattern: pMidPtr)),
                                        UInt64(UInt(bitPattern: pMidSz)),
                                        UInt64(UInt(bitPattern: pSrmPtr)),
                                        UInt64(UInt(bitPattern: pSrmSz))
                                    ]
                                )
                                return Int32(truncatingIfNeeded: raw)
                            }
                        }
                    }
                }
            }
        }

        var mid = Data()
        var srm = Data()
        if rc == 0 {
            if let m = midPtr, midSz > 0 {
                mid = Data(bytes: m, count: Int(midSz))
                disposeUnlocked(m)
            }
            if let s = srmPtr, srmSz > 0 {
                srm = Data(bytes: s, count: Int(srmSz))
                disposeUnlocked(s)
            }
        }
        return (rc, mid, srm)
    }

    public func eraseProvisioning(dsid: UInt64) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        if mode == .native, let fnPtr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: addresses.eraseProvisioning)) {
            let fn = unsafeBitCast(fnPtr, to: FnEraseProvisioning.self)
            return fn(dsid)
        }
        if mode == .unicorn, let uc = ucRuntime, addresses.eraseProvisioning != 0 {
            let raw = uc.callAkdFunction(address: addresses.eraseProvisioning, args: [dsid])
            return Int32(truncatingIfNeeded: raw)
        }
        return -1
    }
}
