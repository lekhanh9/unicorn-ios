import Foundation
import Darwin
import MachO
import CUnicorn
import UnicornSwift

public enum UnicornRuntimeError: Error, LocalizedError {
    case vmInitFailed(String)
    case binaryOpenFailed(String)
    case machOMapFailed(String)
    case executionFailed(String)

    public var errorDescription: String? {
        switch self {
        case .vmInitFailed(let msg): return "VM init failed: \(msg)"
        case .binaryOpenFailed(let msg): return "Binary open failed: \(msg)"
        case .machOMapFailed(let msg): return "Mach-O map failed: \(msg)"
        case .executionFailed(let msg): return "Execution failed: \(msg)"
        }
    }
}

private struct UnicornHookEntry {
    let svcId: UInt16
    let symbolName: String
    let hostFn: UnsafeMutableRawPointer?
    let isCustomHook: Bool
}

private struct SavedRegs {
    var x: [UInt64] = Array(repeating: 0, count: 31)
    var sp: UInt64 = 0
    var pc: UInt64 = 0
    var nzcv: UInt64 = 0
    var q: [SIMD2<UInt64>] = Array(repeating: .zero, count: 32)
}

private struct GuestCallFrame {
    var saved: SavedRegs
    var onDone: ((UInt64, inout SavedRegs) -> Void)?
}

private final class MigGuestState {
    let reqBuf: UnsafeMutableRawPointer
    let repBuf: UnsafeMutableRawPointer
    let reqBufSize = 2048
    let repBufSize = 4096

    var origMsg: UnsafeMutableRawPointer?
    var option: mach_msg_option_t = 0
    var sendSize: mach_msg_size_t = 0
    var recvSize: mach_msg_size_t = 0
    var recvName: mach_port_t = mach_port_t(MACH_PORT_NULL)
    var clientReplyPort: mach_port_t = mach_port_t(MACH_PORT_NULL)
    var oolCopyAddr: vm_address_t = 0
    var oolCopySize: vm_size_t = 0

    init() {
        reqBuf = UnsafeMutableRawPointer.allocate(byteCount: reqBufSize, alignment: 16)
        repBuf = UnsafeMutableRawPointer.allocate(byteCount: repBufSize, alignment: 16)
        reqBuf.initializeMemory(as: UInt8.self, repeating: 0, count: reqBufSize)
        repBuf.initializeMemory(as: UInt8.self, repeating: 0, count: repBufSize)
    }

    deinit {
        reqBuf.deallocate()
        repBuf.deallocate()
    }
}

public final class UnicornARM64Runtime {
    private static let kStackSize: Int = 0x400000      // 4 MB shared VM stack
    private static let kThunkSize: Int = 0x10000       // 64 KB SVC thunk table
    private static let kMagicRetSize: Int = 0x4000     // 16 KB return landing page
    private static let kSvcBase: UInt16 = 0xAD10
    private static let kSvcFrameReturn: UInt16 = 0xADFF

    private static let kFakeXpcListener: UInt64 = 0xAD1D0001
    private static let kFakeXpcPeer: UInt64 = 0xAD1D0002
    private static let kFakeXpcClient: UInt64 = 0xAD1D0003

    private static let kAdidMainFallbackOffset: UInt64 = 0xdeb98
    private static let kAdidMigDemuxOffset: UInt64 = 0x14d4
    private static let kAdidTextSize: UInt64 = 0x198000
    private static let kCoreADIMigPacketSize: Int = 56
    private static let kNopInstruction: UInt32 = 0xD503201F

    private static let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
    private static let mapFailed = UnsafeMutableRawPointer(bitPattern: -1)

    public private(set) var adidBase: UnsafeMutableRawPointer?
    public private(set) var adidSlide: Int = 0
    public private(set) var akdBase: UnsafeMutableRawPointer?
    public private(set) var akdSlide: Int = 0
    public var isReady: Bool { engine != nil && initialized }

    private var engine: UnicornEngine?
    private var intrHook: HookHandle?
    private var memHook: HookHandle?
    private var initialized: Bool = false

    private var stackMem: UnsafeMutableRawPointer?
    private var spTop: UInt64 = 0
    private var mappedPages = Set<UInt64>()

    private var adidSpan: Int = 0
    private var akdSpan: Int = 0

    private var thunkMem: UnsafeMutableRawPointer?
    private var thunkCursor: UInt64 = 0
    private var frameRetThunkAddr: UInt64 = 0
    private var magicRetMem: UnsafeMutableRawPointer?
    private var magicRetAddr: UInt64 = 0

    private var migDemuxAddr: UInt64 = 0
    private var adidMainAddr: UInt64 = 0

    private var nextSvcId: UInt16 = kSvcBase
    private var svcDispatch: [UInt16: UnicornHookEntry] = [:]
    private var symbolThunks: [String: UInt64] = [:]

    private var callStack: [GuestCallFrame] = []
    private var executedOnce = Set<UInt64>()
    private var pendingOOLCopies: [vm_address_t: vm_size_t] = [:]

    private var clonedBlocks: [UnsafeMutableRawPointer] = []
    private var xpcListenerBlock: UInt64 = 0
    private var xpcPeerBlock: UInt64 = 0
    private var xpcPeerInitialized: Bool = false
    private var inSyncXpcCall: Bool = false
    private var capturedXpcReply: UnsafeMutableRawPointer?

    private var arg0Storage: UnsafeMutablePointer<CChar>?
    private var fakeArgvStorage: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?

    public init() {}

    deinit {
        for (addr, size) in pendingOOLCopies where addr != 0 && size != 0 {
            vm_deallocate(mach_task_self_, addr, size)
        }
        pendingOOLCopies.removeAll()

        for block in clonedBlocks {
            block.deallocate()
        }
        clonedBlocks.removeAll()

        arg0Storage?.deallocate()
        fakeArgvStorage?.deallocate()

        if let engine = engine {
            if let intrHook = intrHook { try? engine.removeHook(intrHook) }
            if let memHook = memHook { try? engine.removeHook(memHook) }
        }
        intrHook = nil
        memHook = nil
        engine = nil

        if let stackMem = stackMem { munmap(stackMem, Self.kStackSize) }
        if let thunkMem = thunkMem { munmap(thunkMem, Self.kThunkSize) }
        if let magicRetMem = magicRetMem { munmap(magicRetMem, Self.kMagicRetSize) }
        if let akdBase = akdBase, akdSpan > 0 { munmap(akdBase, akdSpan) }
        if let adidBase = adidBase, adidSpan > 0 { munmap(adidBase, adidSpan) }

        initialized = false
    }

    // MARK: - VM Initialization

    private func ensureVMInitialized() throws {
        if engine != nil { return }

        let tMem = mmap(nil, Self.kThunkSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard tMem != Self.mapFailed, let tMem = tMem else {
            throw UnicornRuntimeError.vmInitFailed("mmap thunk table failed")
        }
        thunkMem = tMem
        thunkCursor = UInt64(UInt(bitPattern: tMem))

        let mMem = mmap(nil, Self.kMagicRetSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard mMem != Self.mapFailed, let mMem = mMem else {
            throw UnicornRuntimeError.vmInitFailed("mmap magic return page failed")
        }
        magicRetMem = mMem
        magicRetAddr = UInt64(UInt(bitPattern: mMem))
        var nop = Self.kNopInstruction
        memcpy(mMem, &nop, 4)

        let sMem = mmap(nil, Self.kStackSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard sMem != Self.mapFailed, let sMem = sMem else {
            throw UnicornRuntimeError.vmInitFailed("mmap stack failed")
        }
        stackMem = sMem
        spTop = UInt64(UInt(bitPattern: sMem)) + UInt64(Self.kStackSize) - 0x1000

        let uc = try UnicornEngine(arch: .arm64, mode: .arm)
        self.engine = uc

        // Enable ARM64 FP/NEON instructions (CPACR_EL1.FPEN = 0b11)
        var cpacr = try uc.readRegister(ARM64Register.cpacr_el1)
        cpacr |= (3 << 20)
        try uc.writeRegister(ARM64Register.cpacr_el1, value: cpacr)

        frameRetThunkAddr = createSvcThunk(Self.kSvcFrameReturn)
        setupHookThunks()

        _ = mapHostRangeInVM(pointer: sMem, size: Self.kStackSize, perms: .all)
        _ = mapHostRangeInVM(pointer: tMem, size: Self.kThunkSize, perms: .all)
        _ = mapHostRangeInVM(pointer: mMem, size: Self.kMagicRetSize, perms: .all)

        intrHook = try uc.addInterruptHook { [weak self] _, intno in
            guard let self = self else { return }
            self.onInterrupt(intno: intno)
        }

        memHook = try uc.addUnmappedMemoryHook { [weak self] _, accessType, address, size, value in
            guard let self = self else { return false }
            return self.onMemUnmapped(type: accessType, address: address, size: Int(size), value: value)
        }
    }

    @discardableResult
    private func mapHostRangeInVM(pointer: UnsafeMutableRawPointer?, size: Int, perms: MemoryProtection) -> Bool {
        guard let uc = engine, let pointer = pointer, size > 0 else { return false }
        let rawAddr = UInt64(UInt(bitPattern: pointer))
        let start = rawAddr & ~0xFFF
        let end = (rawAddr + UInt64(size) + 0xFFF) & ~0xFFF

        var runStart: UInt64 = 0
        var page = start
        while page <= end {
            let needMap = (page < end) && !mappedPages.contains(page)
            if needMap {
                if runStart == 0 {
                    runStart = page
                }
            } else if runStart != 0 {
                let runSize = Int(page - runStart)
                if let hostPtr = UnsafeMutableRawPointer(bitPattern: UInt(runStart)) {
                    do {
                        try uc.mapHostPointer(address: runStart, size: runSize, perms: perms, pointer: hostPtr)
                        var p = runStart
                        while p < page {
                            mappedPages.insert(p)
                            p += 0x1000
                        }
                    } catch UnicornError.map {
                        var p = runStart
                        while p < page {
                            mappedPages.insert(p)
                            p += 0x1000
                        }
                    } catch {
                        var p = runStart
                        while p < page {
                            if let pagePtr = UnsafeMutableRawPointer(bitPattern: UInt(p)) {
                                do {
                                    try uc.mapHostPointer(address: p, size: 0x1000, perms: perms, pointer: pagePtr)
                                    mappedPages.insert(p)
                                } catch UnicornError.map {
                                    mappedPages.insert(p)
                                } catch {
                                    return false
                                }
                            } else {
                                return false
                            }
                            p += 0x1000
                        }
                    }
                }
                runStart = 0
            }
            page += 0x1000
        }
        return true
    }

    // MARK: - Thunk Generation & Symbol Resolution

    private func createSvcThunk(_ svcId: UInt16) -> UInt64 {
        guard let tMem = thunkMem else { return 0 }
        let thunkLimit = UInt64(UInt(bitPattern: tMem)) + UInt64(Self.kThunkSize)
        guard thunkCursor + 16 <= thunkLimit else {
            fputs("[UnicornARM64] ERROR: SVC thunk table exhausted\n", stderr)
            return 0
        }
        var svcInstr: UInt32 = 0xD4000001 | (UInt32(svcId) << 5)
        var retInstr: UInt32 = 0xD65F03C0
        let addr = thunkCursor
        if let dst = UnsafeMutableRawPointer(bitPattern: UInt(addr)) {
            memcpy(dst, &svcInstr, 4)
            memcpy(dst.advanced(by: 4), &retInstr, 4)
        }
        thunkCursor += 16
        return addr
    }

    private func setupHookThunks() {
        for hook in ADISandboxHooks.hookTable {
            let svcId = nextSvcId
            nextSvcId &+= 1
            let thunkAddr = createSvcThunk(svcId)
            let entry = UnicornHookEntry(
                svcId: svcId,
                symbolName: hook.symbolName,
                hostFn: hook.hookFn,
                isCustomHook: true
            )
            svcDispatch[svcId] = entry
            symbolThunks[hook.symbolName] = thunkAddr
        }
    }

    private func resolveSymbol1to1(_ symbolName: String) -> UInt64 {
        if let existing = symbolThunks[symbolName] {
            return existing
        }

        let bare = symbolName.hasPrefix("_") ? String(symbolName.dropFirst()) : symbolName
        if bare == "dyld_stub_binder" {
            return 0
        }

        guard let hostSym = dlsym(Self.rtldDefault, bare) else {
            return 0
        }

        if !MachOLoader.isExecutableHostSymbol(hostSym) {
            return UInt64(UInt(bitPattern: hostSym))
        }

        let svcId = nextSvcId
        nextSvcId &+= 1
        let thunkAddr = createSvcThunk(svcId)
        let entry = UnicornHookEntry(
            svcId: svcId,
            symbolName: symbolName,
            hostFn: hostSym,
            isCustomHook: false
        )
        svcDispatch[svcId] = entry
        symbolThunks[symbolName] = thunkAddr
        return thunkAddr
    }

    // MARK: - 1:1 Mach-O Loader

    private func mapMachO1to1(fd: Int32) throws -> (base: UnsafeMutableRawPointer, span: Int, slide: Int, segments: [MachOSegmentInfo]) {
        let segments = try MachOLoader.parseSegments(fd: fd)

        var minAddr: UInt64 = .max
        var maxAddr: UInt64 = 0
        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            if seg.vmaddr < minAddr { minAddr = seg.vmaddr }
            if seg.vmaddr + seg.vmsize > maxAddr { maxAddr = seg.vmaddr + seg.vmsize }
        }
        guard minAddr != .max, maxAddr > minAddr else {
            throw UnicornRuntimeError.machOMapFailed("No mappable segments found")
        }

        let span = Int((maxAddr - minAddr + 0x3FFF) & ~0x3FFF)
        let base = mmap(nil, span, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
        guard base != Self.mapFailed, let base = base else {
            throw UnicornRuntimeError.machOMapFailed("mmap RW span failed")
        }

        let slide = Int(bitPattern: UInt(bitPattern: base) &- UInt(truncatingIfNeeded: minAddr))
        for seg in segments {
            if seg.vmsize == 0 || seg.name.contains("__PAGEZERO") { continue }
            if seg.filesize > 0 {
                let dstAddr = UInt(bitPattern: Int(bitPattern: UInt(truncatingIfNeeded: seg.vmaddr)) &+ slide)
                guard let dst = UnsafeMutableRawPointer(bitPattern: dstAddr),
                      MachOLoader.preadAll(fd: fd, buffer: dst, count: Int(seg.filesize), offset: off_t(seg.fileoff)) else {
                    munmap(base, span)
                    throw UnicornRuntimeError.machOMapFailed("Failed reading segment \(seg.name)")
                }
            }
        }

        return (base, span, slide, segments)
    }

    public func loadAdid(path: String) throws {
        try ensureVMInitialized()

        let fd = Darwin.open(path, O_RDONLY)
        guard fd >= 0 else {
            throw UnicornRuntimeError.binaryOpenFailed("Failed to open adid at \(path)")
        }
        defer { Darwin.close(fd) }

        MachOLoader.preloadDylibs(fd: fd)

        let mapped = try mapMachO1to1(fd: fd)
        adidBase = mapped.base
        adidSpan = mapped.span
        adidSlide = mapped.slide

        try MachOLoader.applyRebase(fd: fd, slide: mapped.slide, segments: mapped.segments)
        try MachOLoader.applyBind(fd: fd, slide: mapped.slide, segments: mapped.segments) { [weak self] sym in
            self?.resolveSymbol1to1(sym) ?? 0
        }

        _ = mapHostRangeInVM(pointer: mapped.base, size: mapped.span, perms: .all)
        _ = mapHostRangeInVM(pointer: thunkMem, size: Self.kThunkSize, perms: .all)

        let textSize = mapped.segments.first(where: { $0.name == "__TEXT" }).map { min(Int($0.vmsize), mapped.span) } ?? Int(Self.kAdidTextSize)
        let scanned = MachOLoader.scanMigDemux(textBase: mapped.base, textSize: textSize)
        migDemuxAddr = scanned != 0 ? scanned : (UInt64(UInt(bitPattern: mapped.base)) + Self.kAdidMigDemuxOffset)
        let entryOffset = MachOLoader.findEntryOffset(fd: fd) ?? Self.kAdidMainFallbackOffset
        adidMainAddr = UInt64(UInt(bitPattern: mapped.base)) + entryOffset
    }

    public func loadAkd(path: String) throws {
        try ensureVMInitialized()

        let fd = Darwin.open(path, O_RDONLY)
        guard fd >= 0 else {
            throw UnicornRuntimeError.binaryOpenFailed("Failed to open akd at \(path)")
        }
        defer { Darwin.close(fd) }

        MachOLoader.preloadDylibs(fd: fd)

        let mapped = try mapMachO1to1(fd: fd)
        akdBase = mapped.base
        akdSpan = mapped.span
        akdSlide = mapped.slide

        try MachOLoader.applyChainedFixups(fd: fd, slide: mapped.slide, segments: mapped.segments) { [weak self] sym in
            self?.resolveSymbol1to1(sym) ?? 0
        }

        _ = mapHostRangeInVM(pointer: mapped.base, size: mapped.span, perms: .all)
        _ = mapHostRangeInVM(pointer: thunkMem, size: Self.kThunkSize, perms: .all)
    }

    // MARK: - Execution

    private func executeTopLevel(fnAddr: UInt64, args: [UInt64]) -> UInt64 {
        guard let uc = engine, fnAddr != 0 else { return UInt64.max }

        callStack.removeAll(keepingCapacity: true)

        #if arch(arm64)
        let tpidrro = uc_swift_read_tpidrro_el0()
        let tpidr = uc_swift_read_tpidr_el0()
        try? uc.writeRegister(ARM64Register.tpidrro_el0, value: tpidrro)
        try? uc.writeRegister(ARM64Register.tpidr_el0, value: tpidr)
        #endif

        let sp = spTop & ~0xF
        try? uc.writeRegister(ARM64Register.sp, value: sp)

        for i in 0..<8 {
            let val = i < args.count ? args[i] : 0
            try? uc.writeRegister(ARM64Register.allX[i], value: val)
        }

        try? uc.writeRegister(ARM64Register.x30, value: magicRetAddr)

        do {
            try uc.start(begin: fnAddr, until: magicRetAddr, timeout: 0, count: 0)
        } catch {
            let pc = (try? uc.readRegister(ARM64Register.pc)) ?? 0
            fputs("[UnicornARM64] uc.start error: \(error) at PC=0x\(String(pc, radix: 16))\n", stderr)
        }

        return (try? uc.readRegister(ARM64Register.x0)) ?? 0
    }

    public func runAdidMain() throws {
        guard engine != nil, adidMainAddr != 0 else {
            throw UnicornRuntimeError.executionFailed("VM or adid_main not ready")
        }

        if arg0Storage == nil {
            let s = strdup("adid")
            arg0Storage = s
        }
        if fakeArgvStorage == nil {
            let arr = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: 2)
            arr[0] = arg0Storage
            arr[1] = nil
            fakeArgvStorage = arr
        }

        if let arg0 = arg0Storage {
            _ = mapHostRangeInVM(pointer: arg0, size: 8, perms: .all)
        }
        if let argv = fakeArgvStorage {
            _ = mapHostRangeInVM(pointer: argv, size: MemoryLayout<UnsafeMutablePointer<CChar>?>.stride * 2, perms: .all)
        }

        let argvAddr = UInt64(UInt(bitPattern: fakeArgvStorage))
        _ = executeTopLevel(fnAddr: adidMainAddr, args: [1, argvAddr])
        initialized = true
    }

    public func callAkdFunction(address: UInt64, args: [UInt64]) -> UInt64 {
        return executeTopLevel(fnAddr: address, args: args)
    }

    // MARK: - Reentrant Guest Call Frame Stack

    private func pushGuestCall(
        targetPC: UInt64,
        a0: UInt64,
        a1: UInt64,
        onDone: ((UInt64, inout SavedRegs) -> Void)? = nil
    ) {
        guard let uc = engine else { return }

        var saved = SavedRegs()
        for i in 0..<31 {
            saved.x[i] = (try? uc.readRegister(ARM64Register.allX[i])) ?? 0
        }
        saved.sp = (try? uc.readRegister(ARM64Register.sp)) ?? 0
        saved.pc = (try? uc.readRegister(ARM64Register.pc)) ?? 0
        saved.nzcv = (try? uc.readRegister(ARM64Register.nzcv)) ?? 0
        for i in 0..<32 {
            saved.q[i] = (try? uc.readRegister128(ARM64Register.allQ[i])) ?? .zero
        }

        let newSP = (saved.sp &- 0x400) & ~0xF
        callStack.append(GuestCallFrame(saved: saved, onDone: onDone))

        try? uc.writeRegister(ARM64Register.x0, value: a0)
        try? uc.writeRegister(ARM64Register.x1, value: a1)
        try? uc.writeRegister(ARM64Register.x2, value: 0)
        try? uc.writeRegister(ARM64Register.x3, value: 0)
        try? uc.writeRegister(ARM64Register.sp, value: newSP)
        try? uc.writeRegister(ARM64Register.x30, value: frameRetThunkAddr)
        try? uc.writeRegister(ARM64Register.pc, value: targetPC)
    }

    private func cloneGuestBlock(_ blockPtr: UInt64) -> UInt64 {
        guard blockPtr != 0, let raw = UnsafeRawPointer(bitPattern: UInt(blockPtr)) else { return 0 }
        let descPtr = raw.loadUnaligned(fromByteOffset: 24, as: UInt64.self)
        var blkSize: UInt64 = 32
        if descPtr != 0, let descRaw = UnsafeRawPointer(bitPattern: UInt(descPtr)) {
            blkSize = descRaw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)
        }
        blkSize = min(max(blkSize, 32), 4096)

        let buf = UnsafeMutableRawPointer.allocate(byteCount: Int(blkSize), alignment: 16)
        memcpy(buf, raw, Int(blkSize))
        _ = mapHostRangeInVM(pointer: buf, size: Int(blkSize), perms: .all)
        clonedBlocks.append(buf)
        return UInt64(UInt(bitPattern: buf))
    }

    // MARK: - Memory & Interrupt Hooks

    private func onMemUnmapped(type: MemoryAccessType, address: UInt64, size: Int, value: Int64) -> Bool {
        guard let uc = engine, address >= 0x10000 else { return false }

        let pageBase = address & ~0xFFF
        var prot: UInt32 = 0
        if uc_swift_mach_vm_region_prot(pageBase, &prot) == 0 && (prot & UInt32(VM_PROT_READ)) != 0 {
            var perms: MemoryProtection = [.read, .exec]
            if (prot & UInt32(VM_PROT_WRITE)) != 0 {
                perms.insert(.write)
            }
            if let pagePtr = UnsafeMutableRawPointer(bitPattern: UInt(pageBase)) {
                return mapHostRangeInVM(pointer: pagePtr, size: 0x1000, perms: perms)
            }
        }

        let pc = (try? uc.readRegister(ARM64Register.pc)) ?? 0
        let sp = (try? uc.readRegister(ARM64Register.sp)) ?? 0
        fputs("[UnicornARM64] Unmapped fault: PC=0x\(String(pc, radix: 16)) addr=0x\(String(address, radix: 16)) SP=0x\(String(sp, radix: 16)) type=\(type.rawValue)\n", stderr)
        return false
    }

    private func onInterrupt(intno: UInt32) {
        guard let uc = engine else { return }
        guard intno == 2 else {
            try? uc.stop()
            return
        }

        let pc = (try? uc.readRegister(ARM64Register.pc)) ?? 0
        guard pc >= 4, let instrPtr = UnsafeRawPointer(bitPattern: UInt(pc - 4)) else {
            try? uc.stop()
            return
        }
        let instr = instrPtr.loadUnaligned(as: UInt32.self)
        let svcImm = UInt16((instr >> 5) & 0xFFFF)
        handleSVC(svcImm)
    }

    private func isFakeXpcHandle(_ val: UInt64) -> Bool {
        return val == Self.kFakeXpcListener || val == Self.kFakeXpcPeer || val == Self.kFakeXpcClient
    }

    @inline(__always)
    private func machMsghBits(_ remote: Int32, _ local: Int32) -> mach_msg_bits_t {
        return mach_msg_bits_t(UInt32(bitPattern: remote) | (UInt32(bitPattern: local) << 8))
    }

    @inline(__always)
    private func machMsghBitsRemote(_ bits: mach_msg_bits_t) -> Int32 {
        return Int32(bits & 0x1F)
    }

    // MARK: - SVC Dispatch

    private func handleSVC(_ svcImm: UInt16) {
        guard let uc = engine else { return }

        // 0. GuestCallFrame Return Sentinel (SVC #0xADFF)
        if svcImm == Self.kSvcFrameReturn {
            guard var frame = callStack.popLast() else {
                try? uc.stop()
                return
            }
            let retX0 = (try? uc.readRegister(ARM64Register.x0)) ?? 0
            frame.onDone?(retX0, &frame.saved)

            for i in 0..<31 {
                try? uc.writeRegister(ARM64Register.allX[i], value: frame.saved.x[i])
            }
            for i in 0..<32 {
                try? uc.writeRegister128(ARM64Register.allQ[i], value: frame.saved.q[i])
            }
            try? uc.writeRegister(ARM64Register.sp, value: frame.saved.sp)
            try? uc.writeRegister(ARM64Register.nzcv, value: frame.saved.nzcv)
            try? uc.writeRegister(ARM64Register.pc, value: frame.saved.pc)
            return
        }

        guard let entry = svcDispatch[svcImm] else {
            fputs("[UnicornARM64] ERROR: Unknown SVC #0x\(String(svcImm, radix: 16))\n", stderr)
            try? uc.stop()
            return
        }

        // 1. CFRunLoopRun stops adid_main emulation cleanly
        if entry.symbolName == "_CFRunLoopRun" {
            try? uc.stop()
            return
        }

        var x = [UInt64](repeating: 0, count: 8)
        for i in 0..<8 {
            x[i] = (try? uc.readRegister(ARM64Register.allX[i])) ?? 0
        }
        let sp = (try? uc.readRegister(ARM64Register.sp)) ?? 0
        var s = [UInt64](repeating: 0, count: 8)
        if sp != 0, let spPtr = UnsafeRawPointer(bitPattern: UInt(sp)) {
            for i in 0..<8 {
                s[i] = spPtr.loadUnaligned(fromByteOffset: i * 8, as: UInt64.self)
            }
        }

        // 2. _pthread_once
        if entry.symbolName == "_pthread_once" {
            if executedOnce.contains(x[0]) {
                try? uc.writeRegister(ARM64Register.x0, value: 0)
                return
            }
            executedOnce.insert(x[0])
            pushGuestCall(targetPC: x[1], a0: 0, a1: 0) { _, saved in
                saved.x[0] = 0
            }
            return
        }

        // 3. _mach_msg -> reentrant in-VM MIG RPC dispatch (msgh_size = 56 fix)
        if entry.symbolName == "_mach_msg", x[0] != 0,
           let msgRaw = UnsafeMutableRawPointer(bitPattern: UInt(x[0])) {
            let option = mach_msg_option_t(truncatingIfNeeded: x[1])
            let sendSize = mach_msg_size_t(truncatingIfNeeded: x[2])
            let recvSize = mach_msg_size_t(truncatingIfNeeded: x[3])
            let recvName = mach_port_t(truncatingIfNeeded: x[4])

            let origHdr = msgRaw.loadUnaligned(as: mach_msg_header_t.self)
            if (option & MACH_SEND_MSG) != 0,
               origHdr.msgh_id >= 1200 && origHdr.msgh_id <= 1209,
               migDemuxAddr != 0 {

                let state = MigGuestState()
                state.origMsg = msgRaw
                state.option = option
                state.sendSize = sendSize
                state.recvSize = recvSize
                state.recvName = recvName
                state.clientReplyPort = ((option & MACH_RCV_MSG) != 0) ? recvName : origHdr.msgh_local_port

                let hdrSize = mach_msg_size_t(MemoryLayout<mach_msg_header_t>.size)
                var exactReqSize = (sendSize >= hdrSize) ? sendSize : origHdr.msgh_size
                let complexFlag = UInt32(MACH_MSGH_BITS_COMPLEX)
                if (origHdr.msgh_bits & complexFlag) != 0 && Int(exactReqSize) < Self.kCoreADIMigPacketSize {
                    exactReqSize = mach_msg_size_t(Self.kCoreADIMigPacketSize)
                }
                if exactReqSize > 1024 { exactReqSize = 1024 }

                memcpy(state.reqBuf, msgRaw, Int(exactReqSize))
                state.reqBuf.storeBytes(of: exactReqSize, toByteOffset: 4, as: UInt32.self) // msgh_size

                let reqBits = state.reqBuf.loadUnaligned(fromByteOffset: 0, as: UInt32.self)
                if (reqBits & complexFlag) != 0 && Int(exactReqSize) >= Self.kCoreADIMigPacketSize {
                    let descCount = state.reqBuf.loadUnaligned(fromByteOffset: 0x18, as: UInt32.self)
                    let oolAddr = state.reqBuf.loadUnaligned(fromByteOffset: 0x1C, as: UInt64.self)
                    let oolDeallocate = state.reqBuf.load(fromByteOffset: 0x24, as: UInt8.self)
                    let oolType = state.reqBuf.load(fromByteOffset: 0x27, as: UInt8.self)
                    let oolSize = state.reqBuf.loadUnaligned(fromByteOffset: 0x28, as: UInt32.self)

                    if descCount >= 1,
                       oolType == UInt8(MACH_MSG_OOL_DESCRIPTOR),
                       oolAddr != 0,
                       oolSize > 0,
                       oolDeallocate == 0 {
                        var copyAddr: vm_address_t = 0
                        if vm_allocate(mach_task_self_, &copyAddr, vm_size_t(oolSize), VM_FLAGS_ANYWHERE) == KERN_SUCCESS,
                           let srcPtr = UnsafeRawPointer(bitPattern: UInt(oolAddr)),
                           let dstPtr = UnsafeMutableRawPointer(bitPattern: UInt(copyAddr)) {
                            memcpy(dstPtr, srcPtr, Int(oolSize))
                            state.reqBuf.storeBytes(of: UInt64(copyAddr), toByteOffset: 0x1C, as: UInt64.self)
                            state.reqBuf.storeBytes(of: UInt8(MACH_MSG_VIRTUAL_COPY), toByteOffset: 0x25, as: UInt8.self)
                            state.oolCopyAddr = copyAddr
                            state.oolCopySize = vm_size_t(oolSize)
                            pendingOOLCopies[copyAddr] = vm_size_t(oolSize)
                            _ = mapHostRangeInVM(pointer: dstPtr, size: Int(oolSize), perms: .all)
                        }
                    }
                }

                let reqComplex = reqBits & complexFlag
                let newBits = machMsghBits(MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_MSG_TYPE_PORT_SEND) | reqComplex
                state.reqBuf.storeBytes(of: newBits, toByteOffset: 0x00, as: UInt32.self)
                state.reqBuf.storeBytes(of: state.clientReplyPort, toByteOffset: 0x08, as: mach_port_t.self) // msgh_remote_port
                state.reqBuf.storeBytes(of: ADISandboxState.shared.getOrCreateLocalAdidPort(), toByteOffset: 0x0C, as: mach_port_t.self) // msgh_local_port
                state.reqBuf.storeBytes(of: mach_port_t(MACH_PORT_NULL), toByteOffset: 0x10, as: mach_port_t.self) // msgh_voucher_port

                let alignedReqSz = (Int(exactReqSize) + 3) & ~3
                let trailerPtr = state.reqBuf.advanced(by: alignedReqSz)
                var trailer = mach_msg_max_trailer_t()
                trailer.msgh_trailer_type = mach_msg_trailer_type_t(MACH_MSG_TRAILER_FORMAT_0)
                trailer.msgh_trailer_size = mach_msg_trailer_size_t(MemoryLayout<mach_msg_max_trailer_t>.size)
                withUnsafeMutablePointer(to: &trailer.msgh_audit) { auditPtr in
                    _ = uc_swift_task_audit_token(UnsafeMutableRawPointer(auditPtr))
                }
                memcpy(trailerPtr, &trailer, MemoryLayout<mach_msg_max_trailer_t>.size)

                _ = mapHostRangeInVM(pointer: state.reqBuf, size: state.reqBufSize, perms: .all)
                _ = mapHostRangeInVM(pointer: state.repBuf, size: state.repBufSize, perms: .all)

                let reqAddr = UInt64(UInt(bitPattern: state.reqBuf))
                let repAddr = UInt64(UInt(bitPattern: state.repBuf))
                pushGuestCall(targetPC: migDemuxAddr, a0: reqAddr, a1: repAddr) { [weak self, state] _, saved in
                    if let self = self, state.oolCopyAddr != 0 {
                        if let sz = self.pendingOOLCopies.removeValue(forKey: state.oolCopyAddr) {
                            vm_deallocate(mach_task_self_, state.oolCopyAddr, sz)
                        }
                    }

                    let reqHdrOut = state.reqBuf.loadUnaligned(as: mach_msg_header_t.self)
                    var repHdrOut = state.repBuf.loadUnaligned(as: mach_msg_header_t.self)
                    let repComplex = repHdrOut.msgh_bits & UInt32(MACH_MSGH_BITS_COMPLEX)
                    repHdrOut.msgh_bits = (self?.machMsghBits(0, self?.machMsghBitsRemote(reqHdrOut.msgh_bits) ?? 0) ?? 0) | repComplex
                    repHdrOut.msgh_local_port = state.clientReplyPort
                    repHdrOut.msgh_remote_port = mach_port_t(MACH_PORT_NULL)
                    memcpy(state.repBuf, &repHdrOut, MemoryLayout<mach_msg_header_t>.size)

                    let alignedRepSz = (Int(repHdrOut.msgh_size) + 3) & ~3
                    let stdTrailerSz = MemoryLayout<mach_msg_trailer_t>.size
                    if alignedRepSz + stdTrailerSz <= state.repBufSize {
                        var repTrailer = mach_msg_trailer_t()
                        repTrailer.msgh_trailer_type = mach_msg_trailer_type_t(MACH_MSG_TRAILER_FORMAT_0)
                        repTrailer.msgh_trailer_size = mach_msg_trailer_size_t(stdTrailerSz)
                        memcpy(state.repBuf.advanced(by: alignedRepSz), &repTrailer, stdTrailerSz)
                    }

                    if (state.option & MACH_RCV_MSG) != 0, let origMsg = state.origMsg {
                        var copySize = mach_msg_size_t(alignedRepSz + stdTrailerSz)
                        if copySize > state.recvSize {
                            copySize = state.recvSize
                        }
                        if copySize < repHdrOut.msgh_size && repHdrOut.msgh_size <= state.recvSize {
                            copySize = repHdrOut.msgh_size
                        }
                        if copySize > 0 {
                            memcpy(origMsg, state.repBuf, Int(copySize))
                        }
                    }
                    saved.x[0] = UInt64(MACH_MSG_SUCCESS)
                }
                return
            }
        }

        // 4. _mig_deallocate
        if entry.symbolName == "_mig_deallocate" {
            let addr = vm_address_t(truncatingIfNeeded: x[0])
            let sz = vm_size_t(truncatingIfNeeded: x[1])
            if addr != 0 && sz != 0 {
                pendingOOLCopies.removeValue(forKey: addr)
                vm_deallocate(mach_task_self_, addr, sz)
            }
            return
        }

        // 5. Synchronous In-Thread Mock XPC Loopback for com.apple.adid.xpc
        if entry.symbolName == "_xpc_connection_create_mach_service" {
            if let namePtr = UnsafePointer<CChar>(bitPattern: UInt(x[0])) {
                let name = String(cString: namePtr)
                if name.contains("adid") {
                    let handle = ((x[2] & 1) != 0) ? Self.kFakeXpcListener : Self.kFakeXpcClient
                    try? uc.writeRegister(ARM64Register.x0, value: handle)
                    return
                }
            }
        }
        if entry.symbolName == "_xpc_connection_set_event_handler" {
            if x[0] == Self.kFakeXpcListener {
                xpcListenerBlock = cloneGuestBlock(x[1])
                return
            }
            if x[0] == Self.kFakeXpcPeer {
                xpcPeerBlock = cloneGuestBlock(x[1])
                return
            }
            if x[0] == Self.kFakeXpcClient {
                return
            }
        }
        if entry.symbolName == "_xpc_connection_resume" || entry.symbolName == "_xpc_connection_activate" {
            if x[0] == Self.kFakeXpcListener {
                if xpcListenerBlock != 0 && !xpcPeerInitialized,
                   let blkPtr = UnsafeRawPointer(bitPattern: UInt(xpcListenerBlock)) {
                    xpcPeerInitialized = true
                    let invoke = blkPtr.loadUnaligned(fromByteOffset: 16, as: UInt64.self)
                    pushGuestCall(targetPC: invoke, a0: xpcListenerBlock, a1: Self.kFakeXpcPeer)
                }
                return
            }
            if isFakeXpcHandle(x[0]) {
                return
            }
        }
        if entry.symbolName == "_xpc_connection_set_target_queue" ||
            entry.symbolName == "_xpc_connection_cancel" ||
            entry.symbolName == "_xpc_release" {
            if isFakeXpcHandle(x[0]) {
                return
            }
        }
        if entry.symbolName == "_xpc_get_type" && isFakeXpcHandle(x[0]) {
            let connType = dlsym(Self.rtldDefault, "_xpc_type_connection")
            try? uc.writeRegister(ARM64Register.x0, value: UInt64(UInt(bitPattern: connType)))
            return
        }
        if entry.symbolName == "_xpc_dictionary_get_audit_token" && x[1] != 0 {
            _ = uc_swift_task_audit_token(UnsafeMutableRawPointer(bitPattern: UInt(x[1])))
            return
        }
        if entry.symbolName == "_xpc_dictionary_create_reply" && inSyncXpcCall {
            if let sym = dlsym(Self.rtldDefault, "xpc_dictionary_create_empty") {
                typealias FnEmpty = @convention(c) () -> UnsafeMutableRawPointer?
                let fn = unsafeBitCast(sym, to: FnEmpty.self)
                let rep = fn()
                try? uc.writeRegister(ARM64Register.x0, value: UInt64(UInt(bitPattern: rep)))
            } else {
                try? uc.writeRegister(ARM64Register.x0, value: 0)
            }
            return
        }
        if entry.symbolName == "_xpc_dictionary_send_reply" && inSyncXpcCall {
            let replyDict = UnsafeMutableRawPointer(bitPattern: UInt(x[0]))
            if let replyDict = replyDict, let sym = dlsym(Self.rtldDefault, "xpc_retain") {
                typealias FnRetain = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
                let fn = unsafeBitCast(sym, to: FnRetain.self)
                capturedXpcReply = fn(replyDict)
            } else {
                capturedXpcReply = replyDict
            }
            return
        }
        if entry.symbolName == "_xpc_connection_send_message_with_reply_sync",
           x[0] == Self.kFakeXpcClient, xpcPeerBlock != 0,
           let blkPtr = UnsafeRawPointer(bitPattern: UInt(xpcPeerBlock)) {
            inSyncXpcCall = true
            capturedXpcReply = nil
            let invoke = blkPtr.loadUnaligned(fromByteOffset: 16, as: UInt64.self)
            pushGuestCall(targetPC: invoke, a0: xpcPeerBlock, a1: x[1]) { [weak self] _, saved in
                guard let self = self else { return }
                self.inSyncXpcCall = false
                saved.x[0] = UInt64(UInt(bitPattern: self.capturedXpcReply))
                self.capturedXpcReply = nil
            }
            return
        }

        // 6. Suppress noisy variadic os_log calls
        if entry.symbolName == "__os_log_type_enabled" || entry.symbolName == "_os_log_type_enabled" {
            try? uc.writeRegister(ARM64Register.x0, value: 0)
            return
        }
        if entry.symbolName == "__os_log_impl" ||
            entry.symbolName == "__os_log_error_impl" ||
            entry.symbolName == "__os_log_fault_impl" {
            return
        }

        // 7. Darwin ARM64 variadic functions (variadic args start at [SP + 0])
        if entry.symbolName == "_open" {
            let pathPtr = UnsafePointer<CChar>(bitPattern: UInt(x[0]))
            let res = ADISandboxHooks.openDirect(
                path: pathPtr,
                flags: Int32(truncatingIfNeeded: x[1]),
                mode: Int32(truncatingIfNeeded: s[0])
            )
            try? uc.writeRegister(ARM64Register.x0, value: UInt64(bitPattern: Int64(res)))
            return
        }
        if entry.symbolName == "_open_dprotected_np" {
            let pathPtr = UnsafePointer<CChar>(bitPattern: UInt(x[0]))
            let res = ADISandboxHooks.openDprotectedDirect(
                path: pathPtr,
                flags: Int32(truncatingIfNeeded: x[1]),
                cls: Int32(truncatingIfNeeded: x[2]),
                dpflags: Int32(truncatingIfNeeded: x[3]),
                mode: Int32(truncatingIfNeeded: s[0])
            )
            try? uc.writeRegister(ARM64Register.x0, value: UInt64(bitPattern: Int64(res)))
            return
        }
        if entry.symbolName == "_fcntl" {
            let res = uc_swift_fcntl_ptr(
                Int32(truncatingIfNeeded: x[0]),
                Int32(truncatingIfNeeded: x[1]),
                UnsafeMutableRawPointer(bitPattern: UInt(s[0]))
            )
            try? uc.writeRegister(ARM64Register.x0, value: UInt64(bitPattern: Int64(res)))
            return
        }

        // 8. Generic 1:1 ARM64 Host Call
        let ret = uc_swift_call_host_16(
            entry.hostFn,
            x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7],
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]
        )
        try? uc.writeRegister(ARM64Register.x0, value: ret.x0)
        try? uc.writeRegister(ARM64Register.x1, value: ret.x1)
    }
}
