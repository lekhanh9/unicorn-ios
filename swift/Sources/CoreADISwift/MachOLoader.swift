import Foundation
import Darwin
import MachO
import UnicornSwift

/// Parsed 64-bit Mach-O segment metadata (`LC_SEGMENT_64`).
public struct MachOSegmentInfo {
    public let name: String
    public let vmaddr: UInt64
    public let vmsize: UInt64
    public let fileoff: UInt64
    public let filesize: UInt64
    public let maxprot: Int32
    public let initprot: Int32

    public init(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        maxprot: Int32,
        initprot: Int32
    ) {
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.maxprot = maxprot
        self.initprot = initprot
    }
}

/// Resolved virtual addresses for all 10 `AKADIProxy` class methods in `akd`.
public struct AKADIProxyAddresses {
    public var getRoutingInfo: UInt64
    public var setRoutingInfo: UInt64
    public var requestOTP: UInt64
    public var dispose: UInt64
    public var isMachineProvisioned: UInt64
    public var startProvisioning: UInt64
    public var endProvisioning: UInt64
    public var destroySession: UInt64
    public var synchronize: UInt64
    public var eraseProvisioning: UInt64

    public init(
        getRoutingInfo: UInt64 = 0,
        setRoutingInfo: UInt64 = 0,
        requestOTP: UInt64 = 0,
        dispose: UInt64 = 0,
        isMachineProvisioned: UInt64 = 0,
        startProvisioning: UInt64 = 0,
        endProvisioning: UInt64 = 0,
        destroySession: UInt64 = 0,
        synchronize: UInt64 = 0,
        eraseProvisioning: UInt64 = 0
    ) {
        self.getRoutingInfo = getRoutingInfo
        self.setRoutingInfo = setRoutingInfo
        self.requestOTP = requestOTP
        self.dispose = dispose
        self.isMachineProvisioned = isMachineProvisioned
        self.startProvisioning = startProvisioning
        self.endProvisioning = endProvisioning
        self.destroySession = destroySession
        self.synchronize = synchronize
        self.eraseProvisioning = eraseProvisioning
    }
}

/// Errors thrown during Mach-O parsing, rebasing, binding, or chained-fixup resolution.
public enum MachOLoaderError: Error {
    case invalidMachOHeader
    case readFailed(String)
    case invalidFixupData(String)
}

/// Mach-O 64-bit loader, dyld rebase/bind/chained-fixup patcher, and binary metadata scanner.
public enum MachOLoader {

    // Portable Mach-O command and section attribute constants (avoids SDK macro signedness variance)
    private static let lcLoadDylib: UInt32 = 0x0c
    private static let lcLoadWeakDylib: UInt32 = 0x80000018
    private static let lcSegment64: UInt32 = 0x19
    private static let lcCodeSignature: UInt32 = 0x1d
    private static let lcReexportDylib: UInt32 = 0x8000001f
    private static let lcDyldInfo: UInt32 = 0x22
    private static let lcDyldInfoOnly: UInt32 = 0x80000022
    private static let lcMain: UInt32 = 0x80000028
    private static let lcDyldChainedFixups: UInt32 = 0x80000034

    private static let attrPureInstructions: UInt32 = 0x80000000
    private static let attrSomeInstructions: UInt32 = 0x00000400

    // MIG demux ARM64 signature: `cmp wN, #0x4b0`
    private static let migCmpPattern: UInt32 = 0x7112c01f
    private static let migCmpMask: UInt32 = 0xfffffc1f

    // Verified iOS 16 ARM64 AKADIProxy fallbacks (used only if dynamic ObjC scan misses an API)
    private static let fallbackGetRoutingInfo: UInt64 = 0x91e24
    private static let fallbackSetRoutingInfo: UInt64 = 0xac1b4
    private static let fallbackRequestOTP: UInt64 = 0xa50dc
    private static let fallbackDispose: UInt64 = 0xa8fcc
    private static let fallbackIsProvisioned: UInt64 = 0xa2e08
    private static let fallbackStartProvisioning: UInt64 = 0x98f94
    private static let fallbackEndProvisioning: UInt64 = 0xa028c
    private static let fallbackDestroySession: UInt64 = 0x9bffc
    private static let fallbackSynchronize: UInt64 = 0xa901c
    private static let fallbackEraseProvisioning: UInt64 = 0x9de4c

    // MARK: - System Binary Discovery

    /// Locate `/usr/libexec/adid` across standard and rootless/rootfs jailbreak layouts.
    public static func findAdidPath() -> String? {
        let candidates = [
            "/usr/libexec/adid",
            "/rootfs/usr/libexec/adid",
            "/var/jb/usr/libexec/adid"
        ]
        return candidates.first { access($0, R_OK) == 0 }
    }

    /// Locate `AuthKit.framework/akd` across standard and rootfs layouts.
    public static func findAkdPath() -> String? {
        let candidates = [
            "/System/Library/PrivateFrameworks/AuthKit.framework/akd",
            "/rootfs/System/Library/PrivateFrameworks/AuthKit.framework/akd"
        ]
        return candidates.first { access($0, R_OK) == 0 }
    }

    // MARK: - Dylib Preloading & Segment Parsing

    /// Preload all Mach-O dependent dylibs and `AuthKit` into the host process so `dlsym` succeeds.
    public static func preloadDylibs(fd: Int32) {
        guard let mh = try? readMachHeader(fd: fd) else { return }
        var offset = off_t(MemoryLayout<mach_header_64>.size)

        for _ in 0..<mh.ncmds {
            guard let lc = readStruct(fd: fd, offset: offset, as: load_command.self) else { break }
            if lc.cmd == lcLoadDylib || lc.cmd == lcLoadWeakDylib || lc.cmd == lcReexportDylib {
                let readSize = min(Int(lc.cmdsize), 511)
                if readSize >= MemoryLayout<dylib_command>.size {
                    var buf = [UInt8](repeating: 0, count: readSize + 1)
                    let got = buf.withUnsafeMutableBytes { raw in
                        pread(fd, raw.baseAddress, readSize, offset)
                    }
                    if got == readSize {
                        let nameOff = buf.withUnsafeBytes { raw in
                            Int(raw.loadUnaligned(fromByteOffset: 0, as: dylib_command.self).dylib.name.offset)
                        }
                        if nameOff >= 0 && nameOff < readSize {
                            buf.withUnsafeBufferPointer { ptr in
                                if let base = ptr.baseAddress {
                                    let cstr = UnsafeRawPointer(base.advanced(by: nameOff))
                                        .assumingMemoryBound(to: CChar.self)
                                    _ = dlopen(cstr, RTLD_LAZY | RTLD_GLOBAL)
                                }
                            }
                        }
                    }
                }
            }
            offset += off_t(lc.cmdsize)
        }

        _ = dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_LAZY | RTLD_GLOBAL)
    }

    /// Parse all `LC_SEGMENT_64` load commands from a Mach-O 64-bit file descriptor.
    public static func parseSegments(fd: Int32) throws -> [MachOSegmentInfo] {
        let mh = try readMachHeader(fd: fd)
        var segments: [MachOSegmentInfo] = []
        var offset = off_t(MemoryLayout<mach_header_64>.size)

        for _ in 0..<mh.ncmds {
            guard let lc = readStruct(fd: fd, offset: offset, as: load_command.self) else { break }
            if lc.cmd == lcSegment64,
               let seg = readStruct(fd: fd, offset: offset, as: segment_command_64.self) {
                let name = withUnsafeBytes(of: seg.segname) { raw -> String in
                    let bytes = raw.prefix { $0 != 0 }
                    return String(decoding: bytes, as: UTF8.self)
                }
                segments.append(MachOSegmentInfo(
                    name: name,
                    vmaddr: seg.vmaddr,
                    vmsize: seg.vmsize,
                    fileoff: seg.fileoff,
                    filesize: seg.filesize,
                    maxprot: seg.maxprot,
                    initprot: seg.initprot
                ))
            }
            offset += off_t(lc.cmdsize)
        }
        return segments
    }

    /// Parse `LC_MAIN` (`entry_point_command.entryoff`) from a Mach-O 64-bit file descriptor.
    public static func findEntryOffset(fd: Int32) -> UInt64? {
        guard let mh = try? readMachHeader(fd: fd) else { return nil }
        var offset = off_t(MemoryLayout<mach_header_64>.size)

        for _ in 0..<mh.ncmds {
            guard let lc = readStruct(fd: fd, offset: offset, as: load_command.self) else { break }
            if lc.cmd == lcMain,
               let ep = readStruct(fd: fd, offset: offset, as: entry_point_command.self) {
                return ep.entryoff
            }
            offset += off_t(lc.cmdsize)
        }
        return nil
    }

    // MARK: - 3-Tier Executable Mapping

    /// Map an executable Mach-O segment using TrustCache mmap -> F_ADDFILESIGS_RETURN retry -> RW+RX JIT fallback.
    public static func mapExecutableSegment(
        target: UnsafeMutableRawPointer,
        vmsize: Int,
        filesize: Int,
        fd: Int32,
        fileoff: off_t
    ) -> Bool {
        let mapFailed = UnsafeMutableRawPointer(bitPattern: -1)

        // Tier 1: Direct TrustCache file-backed PROT_EXEC mapping
        if mmap(target, vmsize, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, fileoff) != mapFailed {
            return true
        }

        // Tier 2: Attach LC_CODE_SIGNATURE to vnode and retry file-backed mmap
        attachCodeSignatureIfNeeded(fd: fd)
        if mmap(target, vmsize, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, fileoff) != mapFailed {
            return true
        }

        // Tier 3: Anonymous RW + pread + mprotect(PROT_READ | PROT_EXEC) when CS_DEBUGGED/JIT is active
        if mmap(target, vmsize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) != mapFailed {
            if filesize > 0 {
                _ = preadAll(fd: fd, buffer: target, count: filesize, offset: fileoff)
            }
            if mprotect(target, vmsize, PROT_READ | PROT_EXEC) == 0 {
                UnicornCLink.icacheInvalidate(target, vmsize)
                return true
            }
        }
        return false
    }

    // MARK: - Dyld Rebase / Bind / Chained Fixups

    /// Apply `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` rebase opcodes in-place.
    public static func applyRebase(fd: Int32, slide: Int, segments: [MachOSegmentInfo]) throws {
        let mh = try readMachHeader(fd: fd)
        guard let dic = findDyldInfoCommand(fd: fd, ncmds: mh.ncmds),
              dic.rebase_off != 0, dic.rebase_size != 0 else {
            return
        }

        let data = try readBytes(fd: fd, offset: off_t(dic.rebase_off), count: Int(dic.rebase_size))
        let slideU64 = UInt64(bitPattern: Int64(slide))
        var cursor = 0
        var segIndex = 0
        var segOffset: UInt64 = 0

        func readULEB() -> UInt64 {
            readULEB128(from: data, cursor: &cursor)
        }

        func doRebase() {
            guard segIndex < segments.count else { return }
            let slotAddr = segments[segIndex].vmaddr &+ segOffset &+ slideU64
            guard let slotPtr = UnsafeMutablePointer<UInt64>(bitPattern: UInt(truncatingIfNeeded: slotAddr)) else {
                return
            }
            slotPtr.pointee = slotPtr.pointee &+ slideU64
        }

        while cursor < data.count {
            let byte = data[cursor]
            cursor += 1
            let opcode = byte & 0xF0
            let imm = byte & 0x0F

            switch opcode {
            case 0x00:
                return
            case 0x10:
                break
            case 0x20:
                segIndex = Int(imm)
                segOffset = readULEB()
            case 0x30:
                segOffset &+= readULEB()
            case 0x40:
                segOffset &+= UInt64(imm) * 8
            case 0x50:
                for _ in 0..<imm {
                    doRebase()
                    segOffset &+= 8
                }
            case 0x60:
                let times = readULEB()
                for _ in 0..<times {
                    doRebase()
                    segOffset &+= 8
                }
            case 0x70:
                doRebase()
                segOffset &+= 8 &+ readULEB()
            case 0x80:
                let times = readULEB()
                let skip = readULEB()
                for _ in 0..<times {
                    doRebase()
                    segOffset &+= 8 &+ skip
                }
            default:
                break
            }
        }
    }

    /// Apply `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` eager and lazy bind opcodes, preserving signed addends.
    public static func applyBind(
        fd: Int32,
        slide: Int,
        segments: [MachOSegmentInfo],
        resolver: (String) -> UInt64
    ) throws {
        let mh = try readMachHeader(fd: fd)
        guard let dic = findDyldInfoCommand(fd: fd, ncmds: mh.ncmds) else {
            return
        }

        let slideU64 = UInt64(bitPattern: Int64(slide))

        func runBindTable(offset: UInt32, size: UInt32, isLazy: Bool) throws {
            guard offset != 0, size != 0 else { return }
            let data = try readBytes(fd: fd, offset: off_t(offset), count: Int(size))
            var cursor = 0
            var segIndex = 0
            var segOffset: UInt64 = 0
            var addend: Int64 = 0
            var symName = ""

            func readULEB() -> UInt64 {
                readULEB128(from: data, cursor: &cursor)
            }

            func readSLEB() -> Int64 {
                readSLEB128(from: data, cursor: &cursor)
            }

            func doBind() {
                guard segIndex < segments.count else { return }
                let slotAddr = segments[segIndex].vmaddr &+ segOffset &+ slideU64
                guard let slotPtr = UnsafeMutablePointer<UInt64>(bitPattern: UInt(truncatingIfNeeded: slotAddr)) else {
                    return
                }
                let target = resolver(symName)
                slotPtr.pointee = (target == 0) ? 0 : (target &+ UInt64(bitPattern: addend))
            }

            while cursor < data.count {
                let byte = data[cursor]
                cursor += 1
                let opcode = byte & 0xF0
                let imm = byte & 0x0F

                switch opcode {
                case 0x00:
                    if isLazy { break }
                    return
                case 0x10:
                    break
                case 0x20:
                    _ = readULEB()
                case 0x30:
                    break
                case 0x40:
                    let start = cursor
                    while cursor < data.count && data[cursor] != 0 {
                        cursor += 1
                    }
                    symName = String(decoding: data[start..<cursor], as: UTF8.self)
                    if cursor < data.count { cursor += 1 }
                    addend = 0
                case 0x50:
                    break
                case 0x60:
                    addend = readSLEB()
                case 0x70:
                    segIndex = Int(imm)
                    segOffset = readULEB()
                case 0x80:
                    segOffset &+= readULEB()
                case 0x90:
                    doBind()
                    segOffset &+= 8
                case 0xA0:
                    doBind()
                    segOffset &+= 8 &+ readULEB()
                case 0xB0:
                    doBind()
                    segOffset &+= 8 &+ UInt64(imm) * 8
                case 0xC0:
                    let count = readULEB()
                    let skip = readULEB()
                    for _ in 0..<count {
                        doBind()
                        segOffset &+= 8 &+ skip
                    }
                default:
                    break
                }
            }
        }

        try runBindTable(offset: dic.bind_off, size: dic.bind_size, isLazy: false)
        try runBindTable(offset: dic.lazy_bind_off, size: dic.lazy_bind_size, isLazy: true)
    }

    /// Apply `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64_OFFSET`, `pointer_format == 6`).
    public static func applyChainedFixups(
        fd: Int32,
        slide: Int,
        segments: [MachOSegmentInfo],
        resolver: (String) -> UInt64
    ) throws {
        let mh = try readMachHeader(fd: fd)
        guard let ldc = findLinkeditDataCommand(fd: fd, ncmds: mh.ncmds, cmd: lcDyldChainedFixups),
              ldc.dataoff != 0, ldc.datasize != 0 else {
            return
        }

        let fixupData = try readBytes(fd: fd, offset: off_t(ldc.dataoff), count: Int(ldc.datasize))
        guard fixupData.count >= 28 else {
            throw MachOLoaderError.invalidFixupData("LC_DYLD_CHAINED_FIXUPS header truncated")
        }

        let startsOffset = Int(loadUInt32(fixupData, at: 4))
        let importsOffset = Int(loadUInt32(fixupData, at: 8))
        let symbolsOffset = Int(loadUInt32(fixupData, at: 12))
        let importsFormat = loadUInt32(fixupData, at: 20)

        guard startsOffset >= 0, startsOffset + 4 <= fixupData.count else {
            throw MachOLoaderError.invalidFixupData("Invalid starts_offset")
        }

        let minAddr = segments.first { $0.vmsize > 0 && !$0.name.contains("__PAGEZERO") }?.vmaddr ?? 0
        let slideU64 = UInt64(bitPattern: Int64(slide))
        let segCount = Int(loadUInt32(fixupData, at: startsOffset))

        for si in 0..<min(segCount, segments.count) {
            let entryOff = startsOffset + 4 + si * 4
            guard entryOff + 4 <= fixupData.count else { break }
            let segInfoRel = Int(loadUInt32(fixupData, at: entryOff))
            if segInfoRel == 0 { continue }
            if segments[si].vmsize == 0 || segments[si].name.contains("__PAGEZERO") { continue }

            let segStartsOff = startsOffset + segInfoRel
            guard segStartsOff + 22 <= fixupData.count else { continue }

            let pageSize = UInt64(loadUInt16(fixupData, at: segStartsOff + 4))
            let ptrFmt = loadUInt16(fixupData, at: segStartsOff + 6)
            let pageCount = Int(loadUInt16(fixupData, at: segStartsOff + 20))

            for page in 0..<pageCount {
                let psOff = segStartsOff + 22 + page * 2
                guard psOff + 2 <= fixupData.count else { break }
                let pageStart = loadUInt16(fixupData, at: psOff)
                if pageStart == 0xFFFF { continue }

                let pageAddr = segments[si].vmaddr &+ UInt64(page) * pageSize &+ slideU64
                var slotAddr = pageAddr &+ UInt64(pageStart)

                while true {
                    guard let slotPtr = UnsafeMutablePointer<UInt64>(bitPattern: UInt(truncatingIfNeeded: slotAddr)) else {
                        break
                    }
                    let raw = slotPtr.pointee
                    // DYLD_CHAINED_PTR_64 (2) and DYLD_CHAINED_PTR_64_OFFSET (6)
                    if ptrFmt == 6 || ptrFmt == 2 {
                        let isBind = ((raw >> 63) & 1) != 0
                        let next = (raw >> 51) & 0xFFF

                        if isBind {
                            let ordinal = Int(raw & 0xFFFFFF)
                            // Per <mach-o/fixup-chains.h>: dyld_chained_ptr_64_bind.addend is unsigned 8-bit (0..255)
                            let inlineAddend = Int64((raw >> 24) & 0xFF)

                            if let imp = readChainedImport(
                                data: fixupData,
                                importsOffset: importsOffset,
                                importsFormat: importsFormat,
                                symbolsOffset: symbolsOffset,
                                ordinal: ordinal
                            ) {
                                let target = resolver(imp.name)
                                let totalAddend = imp.addend &+ inlineAddend
                                slotPtr.pointee = (target == 0) ? 0 : (target &+ UInt64(bitPattern: totalAddend))
                            } else {
                                slotPtr.pointee = 0
                            }
                        } else {
                            let target = raw & 0xFFFFFFFFF
                            let high8 = ((raw >> 36) & 0xFF) << 56
                            let rebased = (ptrFmt == 6)
                                ? (target &+ minAddr &+ slideU64)
                                : (target &+ slideU64)
                            slotPtr.pointee = rebased | high8
                        }

                        if next == 0 { break }
                        slotAddr &+= next * 4
                    } else {
                        break
                    }
                }
            }
        }
    }

    // MARK: - Binary Signature & ObjC Proxy Scanning

    /// Scan `__TEXT` for `adid` MIG demux entry point (`cmp wN, #0x4b0` + `stp x29, x30` prologue).
    public static func scanMigDemux(textBase: UnsafeRawPointer, textSize: Int) -> UInt64 {
        let count = textSize / 4
        guard count > 2 else { return 0 }
        let code = textBase.bindMemory(to: UInt32.self, capacity: count)
        let baseAddr = UInt64(UInt(bitPattern: textBase))

        for i in 2..<count {
            if (code[i] & migCmpMask) == (migCmpPattern & migCmpMask) {
                let maxBack = min(15, i)
                for back in 1...maxBack {
                    if (code[i - back] & 0xFFC003E0) == 0xA98003E0 {
                        return baseAddr &+ UInt64((i - back) * 4)
                    }
                }
            }
        }
        return 0
    }

    /// Resolve all 10 `AKADIProxy` class methods from `akd` ObjC metadata, with iOS 16 fallbacks.
    public static func resolveAKADIProxyMethods(akdBase: UnsafeRawPointer, akdSlide: Int) -> AKADIProxyAddresses {
        var result = AKADIProxyAddresses()
        let baseU = UInt64(UInt(bitPattern: akdBase))
        let slideU64 = UInt64(bitPattern: Int64(akdSlide))

        let mh = akdBase.load(as: mach_header_64.self)
        if mh.magic == MH_MAGIC_64 {
            var classlistAddr: UInt64 = 0
            var classlistSize: UInt64 = 0
            var cmdPtr = akdBase.advanced(by: MemoryLayout<mach_header_64>.size)

            for _ in 0..<mh.ncmds {
                let lc = cmdPtr.load(as: load_command.self)
                if lc.cmd == lcSegment64 {
                    let seg = cmdPtr.load(as: segment_command_64.self)
                    let sects = cmdPtr.advanced(by: MemoryLayout<segment_command_64>.size)
                        .bindMemory(to: section_64.self, capacity: Int(seg.nsects))
                    for s in 0..<Int(seg.nsects) {
                        let sectName = withUnsafeBytes(of: sects[s].sectname) { raw -> String in
                            let bytes = raw.prefix { $0 != 0 }
                            return String(decoding: bytes, as: UTF8.self)
                        }
                        if sectName == "__objc_classlist" {
                            classlistAddr = sects[s].addr &+ slideU64
                            classlistSize = sects[s].size
                            break
                        }
                    }
                }
                if classlistAddr != 0 { break }
                cmdPtr = cmdPtr.advanced(by: Int(lc.cmdsize))
            }

            if classlistAddr != 0, classlistSize >= 8,
               let classes = UnsafePointer<UInt64>(bitPattern: UInt(truncatingIfNeeded: classlistAddr)) {
                let nclasses = Int(classlistSize / 8)
                for c in 0..<nclasses {
                    let cls = classes[c]
                    if cls == 0 { continue }
                    let ro = readUInt64(at: cls &+ 32) & ~7
                    if ro == 0 { continue }
                    let cnamePtr = readUInt64(at: ro &+ 24)
                    if cnamePtr == 0 { continue }
                    guard let cnameCStr = UnsafePointer<CChar>(bitPattern: UInt(truncatingIfNeeded: cnamePtr)),
                          String(cString: cnameCStr) == "AKADIProxy" else {
                        continue
                    }

                    let metaclass = readUInt64(at: cls)
                    if metaclass == 0 { break }
                    let metaRo = readUInt64(at: metaclass &+ 32) & ~7
                    if metaRo == 0 { break }
                    let mlist = readUInt64(at: metaRo &+ 32)
                    if mlist == 0 { break }

                    let entsizeFlags = readUInt32(at: mlist)
                    let mcount = readUInt32(at: mlist &+ 4)
                    let isRelative = (entsizeFlags & 0x80000000) != 0
                    var cur = mlist &+ 8

                    for _ in 0..<mcount {
                        let selPtr: UInt64
                        let imp: UInt64

                        if isRelative {
                            let nameRel = Int64(Int32(bitPattern: readUInt32(at: cur)))
                            let impRel = Int64(Int32(bitPattern: readUInt32(at: cur &+ 8)))
                            let selRef = UInt64(bitPattern: Int64(bitPattern: cur) &+ nameRel)
                            selPtr = readUInt64(at: selRef)
                            imp = UInt64(bitPattern: Int64(bitPattern: cur &+ 8) &+ impRel)
                            cur &+= 12
                        } else {
                            selPtr = readUInt64(at: cur)
                            imp = readUInt64(at: cur &+ 16)
                            cur &+= 24
                        }

                        if selPtr == 0 || imp == 0 { continue }
                        guard let selCStr = UnsafePointer<CChar>(bitPattern: UInt(truncatingIfNeeded: selPtr)) else {
                            continue
                        }
                        let sel = String(cString: selCStr)

                        // Follow unconditional branch `B target` inside ObjC method trampoline
                        var target = imp
                        for step in 0..<16 {
                            let insAddr = imp &+ UInt64(step * 4)
                            let ins = readUInt32(at: insAddr)
                            if (ins & 0xFC000000) == 0x14000000 {
                                var imm26 = Int32(ins & 0x03FFFFFF)
                                if (imm26 & (1 << 25)) != 0 {
                                    imm26 -= (1 << 26)
                                }
                                target = UInt64(bitPattern: Int64(bitPattern: insAddr) &+ Int64(imm26) * 4)
                                break
                            }
                        }

                        if sel == "getIDMSRoutingInfo:forDSID:" {
                            result.getRoutingInfo = target
                        } else if sel == "setIDMSRoutingInfo:forDSID:" {
                            result.setRoutingInfo = target
                        } else if sel.hasPrefix("requestOTPForDSID:") {
                            result.requestOTP = target
                        } else if sel == "dispose:" {
                            result.dispose = target
                        } else if sel == "isMachineProvisioned:" {
                            result.isMachineProvisioned = target
                        } else if sel.hasPrefix("startProvisioningWithDSID:") {
                            result.startProvisioning = target
                        } else if sel.hasPrefix("endProvisioningWithSession:") {
                            result.endProvisioning = target
                        } else if sel == "destroyProvisioningSession:" {
                            result.destroySession = target
                        } else if sel.hasPrefix("synchronizeWithDSID:") {
                            result.synchronize = target
                        } else if sel == "eraseProvisioningForDSID:" {
                            result.eraseProvisioning = target
                        }
                    }
                    break
                }
            }
        }

        if result.getRoutingInfo == 0 { result.getRoutingInfo = baseU &+ fallbackGetRoutingInfo }
        if result.setRoutingInfo == 0 { result.setRoutingInfo = baseU &+ fallbackSetRoutingInfo }
        if result.requestOTP == 0 { result.requestOTP = baseU &+ fallbackRequestOTP }
        if result.dispose == 0 { result.dispose = baseU &+ fallbackDispose }
        if result.isMachineProvisioned == 0 { result.isMachineProvisioned = baseU &+ fallbackIsProvisioned }
        if result.startProvisioning == 0 { result.startProvisioning = baseU &+ fallbackStartProvisioning }
        if result.endProvisioning == 0 { result.endProvisioning = baseU &+ fallbackEndProvisioning }
        if result.destroySession == 0 { result.destroySession = baseU &+ fallbackDestroySession }
        if result.synchronize == 0 { result.synchronize = baseU &+ fallbackSynchronize }
        if result.eraseProvisioning == 0 { result.eraseProvisioning = baseU &+ fallbackEraseProvisioning }

        return result
    }

    /// Determine whether a host `dlsym` pointer resides inside an executable code section vs data.
    public static func isExecutableHostSymbol(_ addr: UnsafeRawPointer) -> Bool {
        var dli = Dl_info()
        guard dladdr(addr, &dli) != 0, let fbase = dli.dli_fbase else {
            return false
        }
        let mh = fbase.load(as: mach_header_64.self)
        guard mh.magic == MH_MAGIC_64 else {
            return false
        }

        let uaddr = UInt64(UInt(bitPattern: addr))
        var slide: Int = 0
        var cmdPtr = UnsafeRawPointer(fbase).advanced(by: MemoryLayout<mach_header_64>.size)

        for _ in 0..<mh.ncmds {
            let lc = cmdPtr.load(as: load_command.self)
            if lc.cmd == lcSegment64 {
                let seg = cmdPtr.load(as: segment_command_64.self)
                let segName = withUnsafeBytes(of: seg.segname) { raw -> String in
                    let bytes = raw.prefix { $0 != 0 }
                    return String(decoding: bytes, as: UTF8.self)
                }
                if segName == "__TEXT" {
                    slide = Int(bitPattern: fbase) &- Int(truncatingIfNeeded: seg.vmaddr)
                    break
                }
            }
            cmdPtr = cmdPtr.advanced(by: Int(lc.cmdsize))
        }

        let slideU64 = UInt64(bitPattern: Int64(slide))
        cmdPtr = UnsafeRawPointer(fbase).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<mh.ncmds {
            let lc = cmdPtr.load(as: load_command.self)
            if lc.cmd == lcSegment64 {
                let seg = cmdPtr.load(as: segment_command_64.self)
                let sects = cmdPtr.advanced(by: MemoryLayout<segment_command_64>.size)
                    .bindMemory(to: section_64.self, capacity: Int(seg.nsects))
                for s in 0..<Int(seg.nsects) {
                    let sStart = sects[s].addr &+ slideU64
                    let sEnd = sStart &+ sects[s].size
                    if uaddr >= sStart && uaddr < sEnd {
                        return (sects[s].flags & (attrPureInstructions | attrSomeInstructions)) != 0
                    }
                }
            }
            cmdPtr = cmdPtr.advanced(by: Int(lc.cmdsize))
        }
        return false
    }

    // MARK: - Private Helpers

    private static func readMachHeader(fd: Int32) throws -> mach_header_64 {
        guard let mh = readStruct(fd: fd, offset: 0, as: mach_header_64.self),
              mh.magic == MH_MAGIC_64 else {
            throw MachOLoaderError.invalidMachOHeader
        }
        return mh
    }

    private static func readStruct<T>(fd: Int32, offset: off_t, as type: T.Type) -> T? {
        let size = MemoryLayout<T>.size
        var buf = [UInt8](repeating: 0, count: size)
        let got = buf.withUnsafeMutableBytes { raw in
            pread(fd, raw.baseAddress, size, offset)
        }
        guard got == size else { return nil }
        return buf.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: T.self) }
    }

    private static func readBytes(fd: Int32, offset: off_t, count: Int) throws -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: count)
        let ok = buf.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return preadAll(fd: fd, buffer: base, count: count, offset: offset)
        }
        if !ok {
            throw MachOLoaderError.readFailed("pread failed at offset \(offset) size \(count)")
        }
        return buf
    }

    public static func preadAll(
        fd: Int32,
        buffer: UnsafeMutableRawPointer,
        count: Int,
        offset: off_t
    ) -> Bool {
        var total = 0
        while total < count {
            let n = pread(fd, buffer.advanced(by: total), count - total, offset + off_t(total))
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            total += n
        }
        return true
    }

    private static func findDyldInfoCommand(fd: Int32, ncmds: UInt32) -> dyld_info_command? {
        var offset = off_t(MemoryLayout<mach_header_64>.size)
        for _ in 0..<ncmds {
            guard let lc = readStruct(fd: fd, offset: offset, as: load_command.self) else { break }
            if lc.cmd == lcDyldInfoOnly || lc.cmd == lcDyldInfo {
                return readStruct(fd: fd, offset: offset, as: dyld_info_command.self)
            }
            offset += off_t(lc.cmdsize)
        }
        return nil
    }

    private static func findLinkeditDataCommand(fd: Int32, ncmds: UInt32, cmd: UInt32) -> linkedit_data_command? {
        var offset = off_t(MemoryLayout<mach_header_64>.size)
        for _ in 0..<ncmds {
            guard let lc = readStruct(fd: fd, offset: offset, as: load_command.self) else { break }
            if lc.cmd == cmd {
                return readStruct(fd: fd, offset: offset, as: linkedit_data_command.self)
            }
            offset += off_t(lc.cmdsize)
        }
        return nil
    }

    private static func attachCodeSignatureIfNeeded(fd: Int32) {
        guard let mh = try? readMachHeader(fd: fd),
              let ldc = findLinkeditDataCommand(fd: fd, ncmds: mh.ncmds, cmd: lcCodeSignature),
              ldc.dataoff != 0, ldc.datasize != 0,
              let blob = try? readBytes(fd: fd, offset: off_t(ldc.dataoff), count: Int(ldc.datasize)) else {
            return
        }
        blob.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                _ = UnicornCLink.attachCodesig(fd, base, blob.count)
            }
        }
    }

    private static func readULEB128(from data: [UInt8], cursor: inout Int) -> UInt64 {
        var val: UInt64 = 0
        var shift: UInt64 = 0
        while cursor < data.count {
            let b = data[cursor]
            cursor += 1
            if shift < 64 {
                val |= UInt64(b & 0x7f) << shift
            }
            if (b & 0x80) == 0 { break }
            shift += 7
        }
        return val
    }

    private static func readSLEB128(from data: [UInt8], cursor: inout Int) -> Int64 {
        var val: UInt64 = 0
        var shift: UInt64 = 0
        var b: UInt8 = 0
        repeat {
            guard cursor < data.count else { break }
            b = data[cursor]
            cursor += 1
            if shift < 64 {
                val |= UInt64(b & 0x7f) << shift
            }
            shift += 7
        } while (b & 0x80) != 0

        if shift < 64 && (b & 0x40) != 0 {
            val |= (~0 as UInt64) << shift
        }
        return Int64(bitPattern: val)
    }

    private static func loadUInt16(_ data: [UInt8], at offset: Int) -> UInt16 {
        data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt16.self) }
    }

    private static func loadUInt32(_ data: [UInt8], at offset: Int) -> UInt32 {
        data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }
    }

    private static func readChainedImport(
        data: [UInt8],
        importsOffset: Int,
        importsFormat: UInt32,
        symbolsOffset: Int,
        ordinal: Int
    ) -> (name: String, addend: Int64)? {
        let nameOffset: Int
        let importAddend: Int64
        switch importsFormat {
        case 1: // DYLD_CHAINED_IMPORT (4 bytes)
            let entryOff = importsOffset + ordinal * 4
            guard entryOff + 4 <= data.count else { return nil }
            let word = loadUInt32(data, at: entryOff)
            nameOffset = Int((word >> 9) & 0x7FFFFF)
            importAddend = 0
        case 2: // DYLD_CHAINED_IMPORT_ADDEND (8 bytes)
            let entryOff = importsOffset + ordinal * 8
            guard entryOff + 8 <= data.count else { return nil }
            let word = loadUInt32(data, at: entryOff)
            nameOffset = Int((word >> 9) & 0x7FFFFF)
            let addend32 = Int32(bitPattern: loadUInt32(data, at: entryOff + 4))
            importAddend = Int64(addend32)
        case 3: // DYLD_CHAINED_IMPORT_ADDEND64 (16 bytes)
            let entryOff = importsOffset + ordinal * 16
            guard entryOff + 16 <= data.count else { return nil }
            let qword = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: entryOff, as: UInt64.self) }
            nameOffset = Int((qword >> 32) & 0xFFFFFFFF)
            let addend64 = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: entryOff + 8, as: UInt64.self) }
            importAddend = Int64(bitPattern: addend64)
        default:
            let entryOff = importsOffset + ordinal * 4
            guard entryOff + 4 <= data.count else { return nil }
            let word = loadUInt32(data, at: entryOff)
            nameOffset = Int((word >> 9) & 0x7FFFFF)
            importAddend = 0
        }

        let strStart = symbolsOffset + nameOffset
        guard strStart >= 0 && strStart < data.count else { return nil }
        var strEnd = strStart
        while strEnd < data.count && data[strEnd] != 0 {
            strEnd += 1
        }
        return (String(decoding: data[strStart..<strEnd], as: UTF8.self), importAddend)
    }

    private static func readUInt32(at address: UInt64) -> UInt32 {
        guard let ptr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: address)) else { return 0 }
        return ptr.loadUnaligned(as: UInt32.self)
    }

    private static func readUInt64(at address: UInt64) -> UInt64 {
        guard let ptr = UnsafeRawPointer(bitPattern: UInt(truncatingIfNeeded: address)) else { return 0 }
        return ptr.loadUnaligned(as: UInt64.self)
    }
}
