import Foundation
import Darwin
import Unicorn

/// Low-level C/ABI bridges used by `UnicornSwift` and `CoreADISwift`.
///
/// The package keeps no C target. Unicorn's prebuilt XCFramework is imported
/// directly, and the small set of calls Swift cannot express natively
/// (variadic C functions, system-register reads, `setjmp`/`longjmp`) is handled
/// here with `@_silgen_name`, `dlsym` and the Apple ARM64 ABI rules.
#if arch(arm64)
// On Apple ARM64, variadic arguments live on the stack. A 9th fixed
// argument lands at [sp], which is where uc_ctl's va_list reads it.
@_silgen_name("uc_ctl")
private func ucCtlBridge(
    _ uc: OpaquePointer?,
    _ control: Int32,
    _ p0: UInt64,
    _ p1: UInt64,
    _ p2: UInt64,
    _ p3: UInt64,
    _ p4: UInt64,
    _ p5: UInt64,
    _ arg: UInt64
) -> uc_err
#else
@_silgen_name("uc_ctl")
private func ucCtlBridge(
    _ uc: OpaquePointer?,
    _ control: Int32,
    _ arg: Int32
) -> uc_err
#endif

@_silgen_name("uc_hook_add")
private func ucHookAddBridge(
    _ uc: OpaquePointer?,
    _ hh: UnsafeMutablePointer<uc_hook>?,
    _ type: Int32,
    _ callback: UnsafeMutableRawPointer?,
    _ userData: UnsafeMutableRawPointer?,
    _ begin: UInt64,
    _ end: UInt64
) -> uc_err

public enum UnicornCLink {

    private static let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)

    private static func symbol(_ name: String) -> UnsafeMutableRawPointer? {
        dlsym(rtldDefault, name)
    }

    // MARK: - Unicorn variadic entry points

    private static func ctlValue(_ type: uc_control_type, nr: UInt32) -> Int32 {
        let raw = UInt32(type.rawValue) | (nr << 26) | (UInt32(1) << 30)
        return Int32(bitPattern: raw)
    }

    /// Installs a Unicorn hook with no variadic extra arguments.
    public static func hookAdd0(
        _ uc: OpaquePointer,
        _ hh: UnsafeMutablePointer<uc_hook>,
        type: Int32,
        callback: UnsafeMutableRawPointer?,
        userData: UnsafeMutableRawPointer?,
        begin: UInt64,
        end: UInt64
    ) -> uc_err {
        ucHookAddBridge(uc, hh, type, callback, userData, begin, end)
    }

    /// Runs `uc_ctl(UC_CTL_TLB_FLUSH)`.
    public static func ctlFlushTLB(_ uc: OpaquePointer) -> uc_err {
        let control = ctlValue(UC_CTL_TLB_FLUSH, nr: 0)
#if arch(arm64)
        return ucCtlBridge(uc, control, 0, 0, 0, 0, 0, 0, 0)
#else
        return ucCtlBridge(uc, control, 0)
#endif
    }

    /// Runs `uc_ctl(UC_CTL_CPU_MODEL, model)`.
    public static func ctlSetCPUModel(_ uc: OpaquePointer, model: Int32) -> uc_err {
        let control = ctlValue(UC_CTL_CPU_MODEL, nr: 1)
#if arch(arm64)
        let arg = UInt64(UInt32(bitPattern: model))
        return ucCtlBridge(uc, control, 0, 0, 0, 0, 0, 0, arg)
#else
        return ucCtlBridge(uc, control, model)
#endif
    }

    // MARK: - ARM64 thread pointer registers

    /// Reads the current thread's Darwin TSD base (`TPIDRRO_EL0`) through
    /// `thread_info(THREAD_IDENTIFIER_INFO)` because Swift has no inline asm.
    public static func readTPIDRRO_EL0() -> UInt64 {
#if arch(arm64)
        guard let selfPtr = symbol("mach_thread_self"),
              let infoPtr = symbol("thread_info") else {
            return 0
        }
        typealias MachThreadSelfFn = @convention(c) () -> UInt32
        typealias ThreadInfoFn = @convention(c) (
            UInt32,
            UInt32,
            UnsafeMutablePointer<Int32>?,
            UnsafeMutablePointer<UInt32>?
        ) -> Int32
        let machThreadSelf = unsafeBitCast(selfPtr, to: MachThreadSelfFn.self)
        let threadInfo = unsafeBitCast(infoPtr, to: ThreadInfoFn.self)

        let port = machThreadSelf()
        var info = [UInt64](repeating: 0, count: 3) // 24 bytes
        var count: UInt32 = 6
        let kr: Int32 = info.withUnsafeMutableBytes { raw in
            let intPtr = raw.bindMemory(to: Int32.self).baseAddress
            return threadInfo(port, 4, intPtr, &count)
        }
        if port != 0 {
            deallocatePort(port)
        }
        return kr == KERN_SUCCESS ? info[1] : 0
#else
        return 0
#endif
    }

    /// Darwin keeps the CPU number in `TPIDR_EL0`, which has no public Swift
    /// reader. Report CPU 0; the guest runtime only uses it as an identifier.
    public static func readTPIDR_EL0() -> UInt64 {
        return 0
    }

    private static func deallocatePort(_ port: UInt32) {
        guard port != 0, let ptr = symbol("mach_port_deallocate") else { return }
        typealias Fn = @convention(c) (UInt32, UInt32) -> Int32
        _ = unsafeBitCast(ptr, to: Fn.self)(mach_task_self_, port)
    }

    // MARK: - Host call trampoline

    /// Calls a host function pointer with x0-x7 and s0-s7 and returns x0/x1.
    ///
    /// `uc_tb` is a 16-byte C struct of two integer eightbytes, so the C ABI
    /// returns it in x0/x1 on ARM64 and rax/rdx on x86-64.
    public static func callHost16(
        _ fn: UnsafeMutableRawPointer?,
        _ x0: UInt64, _ x1: UInt64, _ x2: UInt64, _ x3: UInt64,
        _ x4: UInt64, _ x5: UInt64, _ x6: UInt64, _ x7: UInt64,
        _ s0: UInt64, _ s1: UInt64, _ s2: UInt64, _ s3: UInt64,
        _ s4: UInt64, _ s5: UInt64, _ s6: UInt64, _ s7: UInt64
    ) -> (x0: UInt64, x1: UInt64) {
        guard let fn = fn else { return (0, 0) }
        typealias HostFn16 = @convention(c) (
            UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64,
            UInt64, UInt64, UInt64, UInt64
        ) -> uc_tb
        let target = unsafeBitCast(fn, to: HostFn16.self)
        let result = target(x0, x1, x2, x3, x4, x5, x6, x7, s0, s1, s2, s3, s4, s5, s6, s7)
        var r0: UInt64 = 0
        var r1: UInt64 = 0
        withUnsafeBytes(of: result) { raw in
            if raw.count >= 8 {
                r0 = raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)
            }
            if raw.count >= 16 {
                r1 = raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)
            }
        }
        return (r0, r1)
    }

    // MARK: - Darwin VM / Mach helpers

    /// Returns the host VM protection bits for the region containing `pageBase`.
    public static func machVMRegionProt(
        _ pageBase: UInt64,
        _ outProt: UnsafeMutablePointer<UInt32>?
    ) -> Int32 {
        outProt?.pointee = 0
        guard let ptr = symbol("mach_vm_region") else { return -1 }
        typealias MachVMRegionFn = @convention(c) (
            UInt32,
            UnsafeMutablePointer<UInt64>?,
            UnsafeMutablePointer<UInt64>?,
            Int32,
            UnsafeMutablePointer<Int32>?,
            UnsafeMutablePointer<UInt32>?,
            UnsafeMutablePointer<UInt32>?
        ) -> Int32
        let fn = unsafeBitCast(ptr, to: MachVMRegionFn.self)

        var addr = pageBase
        var size: UInt64 = 0
        var info = [Int32](repeating: 0, count: 9) // sizeof(vm_region_basic_info_data_64_t) / 4
        var count: UInt32 = 9
        var objName: UInt32 = 0
        let kr = fn(mach_task_self_, &addr, &size, 9, &info, &count, &objName)
        if objName != 0 {
            deallocatePort(objName)
        }
        let prot = info[0]
        if kr == KERN_SUCCESS,
           pageBase >= addr,
           pageBase < addr &+ size,
           (prot & Int32(VM_PROT_READ)) != 0 {
            outProt?.pointee = UInt32(bitPattern: prot)
            return 0
        }
        return -1
    }

    // MARK: - File / fcntl helpers

    /// `open(path, flags, mode)` without relying on C variadic calls.
    public static func openWithMode(
        _ path: UnsafePointer<CChar>?,
        flags: Int32,
        mode: Int32
    ) -> Int32 {
        guard let path = path else { return -1 }
        return Darwin.open(path, flags, mode_t(truncatingIfNeeded: mode))
    }

    /// Calls `fcntl(fd, cmd, arg)` where `arg` is pointer-sized.
    public static func fcntlPtr(
        _ fd: Int32,
        _ cmd: Int32,
        _ arg: UnsafeMutableRawPointer?
    ) -> Int32 {
        guard let ptr = symbol("fcntl") else { return -1 }
        let argValue = arg.map { UInt64(UInt(bitPattern: $0)) } ?? 0
#if arch(arm64)
        // Variadic third argument goes on the stack on Apple ARM64.
        typealias FcntlFn = @convention(c) (
            Int32, Int32,
            UInt64, UInt64, UInt64, UInt64, UInt64, UInt64,
            UInt64
        ) -> Int32
        let fn = unsafeBitCast(ptr, to: FcntlFn.self)
        return fn(fd, cmd, 0, 0, 0, 0, 0, 0, argValue)
#else
        typealias FcntlFn = @convention(c) (Int32, Int32, UInt64) -> Int32
        let fn = unsafeBitCast(ptr, to: FcntlFn.self)
        return fn(fd, cmd, argValue)
#endif
    }

    /// Attaches an `LC_CODE_SIGNATURE` blob to `fd` with `F_ADDFILESIGS_RETURN` (97).
    public static func attachCodesig(
        _ fd: Int32,
        _ blob: UnsafeRawPointer?,
        _ blobSize: Int
    ) -> Int32 {
        guard fd >= 0, let blob = blob, blobSize > 0 else { return -1 }
        // fsignatures_t: fs_file_start (8), fs_blob_start (8), fs_blob_size (8)
        var sig = [UInt64](repeating: 0, count: 3)
        sig[1] = UInt64(UInt(bitPattern: blob))
        sig[2] = UInt64(blobSize)
        return sig.withUnsafeMutableBytes { raw in
            fcntlPtr(fd, 97, raw.baseAddress)
        }
    }

    /// Invalidates the instruction cache with `sys_icache_invalidate`.
    public static func icacheInvalidate(
        _ start: UnsafeMutableRawPointer?,
        _ length: Int
    ) {
        guard let start = start, length > 0 else { return }
        guard let ptr = symbol("sys_icache_invalidate") else { return }
        typealias Fn = @convention(c) (UnsafeMutableRawPointer?, Int) -> Void
        unsafeBitCast(ptr, to: Fn.self)(start, length)
    }

    // MARK: - Audit / runloop helpers

    /// Copies the current task's 32-byte audit token into `out`.
    public static func taskAuditToken(_ out: UnsafeMutableRawPointer?) -> Int32 {
        guard let out = out else { return -1 }
        var token = [Int32](repeating: 0, count: 8)
        var count: UInt32 = 8
        var kr: Int32 = -1
        if let ptr = symbol("task_info") {
            typealias TaskInfoFn = @convention(c) (
                UInt32,
                UInt32,
                UnsafeMutablePointer<Int32>?,
                UnsafeMutablePointer<UInt32>?
            ) -> Int32
            let fn = unsafeBitCast(ptr, to: TaskInfoFn.self)
            kr = token.withUnsafeMutableBufferPointer { buf in
                fn(mach_task_self_, 15, buf.baseAddress, &count)
            }
        }
        if kr != KERN_SUCCESS {
            token = [Int32](repeating: 0, count: 8)
            token[5] = Int32(bitPattern: UInt32(bitPattern: getpid()))
        }
        token.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                out.copyMemory(from: base, byteCount: 32)
            }
        }
        return kr == KERN_SUCCESS ? 0 : -1
    }

    public typealias AdidMainFn = @convention(c) (
        Int32,
        UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Int32

    private static let jmpBuffer: UnsafeMutableRawPointer = {
        let buf = UnsafeMutableRawPointer.allocate(byteCount: 512, alignment: 16)
        buf.initializeMemory(as: UInt8.self, repeating: 0, count: 512)
        return buf
    }()

    private static let runloopActive: UnsafeMutablePointer<Int32> = {
        let ptr = UnsafeMutablePointer<Int32>.allocate(capacity: 1)
        ptr.initialize(to: 0)
        return ptr
    }()

    /// Runs `adid_main` and exits early if the hooked `CFRunLoopRun` fires.
    public static func runAdidMainWithJmp(
        _ fn: AdidMainFn,
        argc: Int32,
        argv: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Int32 {
        guard let setjmpPtr = symbol("sigsetjmp"),
              symbol("siglongjmp") != nil else {
            runloopActive.pointee = 1
            _ = fn(argc, argv)
            runloopActive.pointee = 0
            return -1
        }
        typealias SigSetJmpFn = @convention(c) (UnsafeMutableRawPointer?, Int32) -> Int32
        let sigsetjmpFn = unsafeBitCast(setjmpPtr, to: SigSetJmpFn.self)

        runloopActive.pointee = 1
        let r = sigsetjmpFn(jmpBuffer, 1)
        if r == 0 {
            _ = fn(argc, argv)
            runloopActive.pointee = 0
            return -1
        }
        runloopActive.pointee = 0
        return 0
    }

    /// Jumps back out of `adid_main` when the hooked `CFRunLoopRun` is called.
    public static func triggerRunloopLongjmp() {
        guard runloopActive.pointee != 0,
              let ptr = symbol("siglongjmp") else { return }
        typealias SigLongJmpFn = @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void
        unsafeBitCast(ptr, to: SigLongJmpFn.self)(jmpBuffer, 1)
    }
}
