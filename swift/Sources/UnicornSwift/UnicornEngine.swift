import Unicorn
import Foundation

/// Swift wrapper around a `uc_engine` emulator instance.
public final class UnicornEngine {
    internal let handle: OpaquePointer
    private let hooksLock = NSLock()
    private var hookBoxes: [uc_hook: AnyObject] = [:]

    /// Unicorn API major and minor version numbers.
    public static var version: (major: UInt32, minor: UInt32) {
        var major: UInt32 = 0
        var minor: UInt32 = 0
        _ = uc_version(&major, &minor)
        return (major, minor)
    }

    /// Returns whether the given CPU architecture is compiled into this Unicorn build.
    public static func isArchSupported(_ arch: UnicornArch) -> Bool {
        uc_arch_supported(arch.cArch)
    }

    /// Creates a new Unicorn emulator instance for the given architecture and mode.
    public init(arch: UnicornArch, mode: UnicornMode) throws {
        var engine: OpaquePointer?
        try UnicornError.check(uc_open(arch.cArch, mode.cMode, &engine))
        guard let engine else {
            throw UnicornError.handle
        }
        self.handle = engine
    }

    deinit {
        hooksLock.lock()
        let boxes = hookBoxes
        hookBoxes.removeAll()
        hooksLock.unlock()

        for (hook, box) in boxes {
            _ = uc_hook_del(handle, hook)
            Unmanaged.passUnretained(box).release()
        }
        _ = uc_close(handle)
    }

    // MARK: - Memory Management

    /// Maps an emulator-owned memory region at `address` of `size` bytes.
    public func mapMemory(address: UInt64, size: Int, perms: MemoryProtection = .all) throws {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        try UnicornError.check(uc_mem_map(handle, address, UInt64(size), perms.rawValue))
    }

    /// Maps existing host memory backed by `pointer` into the emulator at `address`.
    public func mapHostPointer(
        address: UInt64,
        size: Int,
        perms: MemoryProtection = .all,
        pointer: UnsafeMutableRawPointer
    ) throws {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        try UnicornError.check(uc_mem_map_ptr(handle, address, UInt64(size), perms.rawValue, pointer))
    }

    /// Unmaps a previously mapped memory region.
    public func unmapMemory(address: UInt64, size: Int) throws {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        try UnicornError.check(uc_mem_unmap(handle, address, UInt64(size)))
    }

    /// Updates page protection permissions on a mapped memory region.
    public func protectMemory(address: UInt64, size: Int, perms: MemoryProtection) throws {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        try UnicornError.check(uc_mem_protect(handle, address, UInt64(size), perms.rawValue))
    }

    /// Reads `size` bytes from emulator memory starting at `address`.
    public func readMemory(address: UInt64, size: Int) throws -> Data {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        if size == 0 {
            return Data()
        }
        var data = Data(count: size)
        try data.withUnsafeMutableBytes { buffer in
            try UnicornError.check(uc_mem_read(handle, address, buffer.baseAddress, UInt64(size)))
        }
        return data
    }

    /// Writes `data` into emulator memory starting at `address`.
    public func writeMemory(address: UInt64, data: Data) throws {
        if data.isEmpty {
            return
        }
        try data.withUnsafeBytes { buffer in
            try UnicornError.check(uc_mem_write(handle, address, buffer.baseAddress, UInt64(data.count)))
        }
    }

    /// Writes `size` bytes from `bytes` into emulator memory starting at `address`.
    public func writeMemory(address: UInt64, bytes: UnsafeRawPointer, size: Int) throws {
        guard size >= 0 else {
            throw UnicornError.arg
        }
        if size == 0 {
            return
        }
        try UnicornError.check(uc_mem_write(handle, address, bytes, UInt64(size)))
    }

    /// Returns all currently mapped memory regions.
    public func memoryRegions() throws -> [MemoryRegion] {
        var regionsPtr: UnsafeMutablePointer<uc_mem_region>?
        var count: UInt32 = 0
        try UnicornError.check(uc_mem_regions(handle, &regionsPtr, &count))
        guard let regionsPtr else {
            return []
        }
        defer { _ = uc_free(regionsPtr) }

        let buffer = UnsafeBufferPointer(start: regionsPtr, count: Int(count))
        return buffer.map {
            MemoryRegion(
                begin: $0.begin,
                end: $0.end,
                perms: MemoryProtection(rawValue: $0.perms)
            )
        }
    }

    // MARK: - Register Access

    /// Reads a scalar (up to 64-bit) register value by raw Unicorn register ID.
    public func readRegister(_ reg: Int32) throws -> UInt64 {
        var value: UInt64 = 0
        try UnicornError.check(uc_reg_read(handle, reg, &value))
        return value
    }

    /// Reads an ARM64 scalar register value.
    public func readRegister(_ reg: ARM64Register) throws -> UInt64 {
        try readRegister(reg.rawValue)
    }

    /// Reads an x86/x86-64 scalar register value.
    public func readRegister(_ reg: X86Register) throws -> UInt64 {
        try readRegister(reg.rawValue)
    }

    /// Writes a scalar (up to 64-bit) register value by raw Unicorn register ID.
    public func writeRegister(_ reg: Int32, value: UInt64) throws {
        var v = value
        try UnicornError.check(uc_reg_write(handle, reg, &v))
    }

    /// Writes an ARM64 scalar register value.
    public func writeRegister(_ reg: ARM64Register, value: UInt64) throws {
        try writeRegister(reg.rawValue, value: value)
    }

    /// Writes an x86/x86-64 scalar register value.
    public func writeRegister(_ reg: X86Register, value: UInt64) throws {
        try writeRegister(reg.rawValue, value: value)
    }

    /// Reads a 128-bit ARM64 SIMD/FP register (such as `q0...q31` or `v0...v31`).
    public func readRegister128(_ reg: ARM64Register) throws -> SIMD2<UInt64> {
        var value = SIMD2<UInt64>.zero
        try withUnsafeMutablePointer(to: &value) { ptr in
            try UnicornError.check(uc_reg_read(handle, reg.rawValue, ptr))
        }
        return value
    }

    /// Writes a 128-bit ARM64 SIMD/FP register (such as `q0...q31` or `v0...v31`).
    public func writeRegister128(_ reg: ARM64Register, value: SIMD2<UInt64>) throws {
        var v = value
        try withUnsafePointer(to: &v) { ptr in
            try UnicornError.check(uc_reg_write(handle, reg.rawValue, ptr))
        }
    }

    // MARK: - Emulation & Control

    /// Starts emulation at `begin`, stopping at `until` (or after `timeout` us / `count` instructions).
    public func start(begin: UInt64, until: UInt64, timeout: UInt64 = 0, count: Int = 0) throws {
        guard count >= 0 else {
            throw UnicornError.arg
        }
        try UnicornError.check(uc_emu_start(handle, begin, until, timeout, count))
    }

    /// Requests emulation to stop at the earliest safe point.
    public func stop() throws {
        try UnicornError.check(uc_emu_stop(handle))
    }

    /// Flushes all TLB entries and translation block caches.
    public func flushTLB() throws {
        try UnicornError.check(UnicornCLink.ctlFlushTLB(handle))
    }

    /// Sets the emulated CPU model (must be called immediately after engine initialization).
    public func setCPUModel(_ model: Int32) throws {
        try UnicornError.check(UnicornCLink.ctlSetCPUModel(handle, model: model))
    }

    /// Allocates and saves a snapshot of the current CPU context.
    public func saveContext() throws -> UnicornContext {
        var ctx: OpaquePointer?
        try UnicornError.check(uc_context_alloc(handle, &ctx))
        guard let ctx else {
            throw UnicornError.nomem
        }
        let context = UnicornContext(handle: ctx)
        try UnicornError.check(uc_context_save(handle, context.handle))
        return context
    }

    /// Restores the CPU context from a previously saved snapshot.
    public func restoreContext(_ context: UnicornContext) throws {
        try UnicornError.check(uc_context_restore(handle, context.handle))
    }

    // MARK: - Hooks

    /// Installs a hook for CPU interrupt/exception/syscall events.
    public func addInterruptHook(
        begin: UInt64 = 1,
        end: UInt64 = 0,
        handler: @escaping (UnicornEngine, UInt32) -> Void
    ) throws -> HookHandle {
        let box = InterruptHookBox(engine: self, handler: handler)
        let callback: uc_cb_hookintr_t = { _, intno, userData in
            guard let userData else { return }
            let box = Unmanaged<InterruptHookBox>.fromOpaque(userData).takeUnretainedValue()
            withExtendedLifetime(box) {
                box.handler(box.engine, intno)
            }
        }
        return try registerHook(
            type: Int32(UC_HOOK_INTR.rawValue),
            begin: begin,
            end: end,
            box: box,
            callback: unsafeBitCast(callback, to: UnsafeMutableRawPointer.self)
        )
    }

    /// Installs a hook for unmapped memory read, write, and fetch events.
    public func addUnmappedMemoryHook(
        begin: UInt64 = 1,
        end: UInt64 = 0,
        handler: @escaping (UnicornEngine, MemoryAccessType, UInt64, Int32, Int64) -> Bool
    ) throws -> HookHandle {
        let box = UnmappedMemoryHookBox(engine: self, handler: handler)
        let callback: uc_cb_eventmem_t = { _, memType, address, size, value, userData in
            guard let userData, let accessType = MemoryAccessType(rawC: memType) else {
                return false
            }
            let box = Unmanaged<UnmappedMemoryHookBox>.fromOpaque(userData).takeUnretainedValue()
            return withExtendedLifetime(box) {
                box.handler(box.engine, accessType, address, size, value)
            }
        }
        let hookType = Int32(
            UC_HOOK_MEM_READ_UNMAPPED.rawValue
                | UC_HOOK_MEM_WRITE_UNMAPPED.rawValue
                | UC_HOOK_MEM_FETCH_UNMAPPED.rawValue
        )
        return try registerHook(
            type: hookType,
            begin: begin,
            end: end,
            box: box,
            callback: unsafeBitCast(callback, to: UnsafeMutableRawPointer.self)
        )
    }

    /// Installs a hook invoked for each executed instruction in `[begin, end]`.
    public func addCodeHook(
        begin: UInt64 = 1,
        end: UInt64 = 0,
        handler: @escaping (UnicornEngine, UInt64, UInt32) -> Void
    ) throws -> HookHandle {
        try addCodeLikeHook(
            type: Int32(UC_HOOK_CODE.rawValue),
            begin: begin,
            end: end,
            handler: handler
        )
    }

    /// Installs a hook invoked at the start of each executed basic block in `[begin, end]`.
    public func addBlockHook(
        begin: UInt64 = 1,
        end: UInt64 = 0,
        handler: @escaping (UnicornEngine, UInt64, UInt32) -> Void
    ) throws -> HookHandle {
        try addCodeLikeHook(
            type: Int32(UC_HOOK_BLOCK.rawValue),
            begin: begin,
            end: end,
            handler: handler
        )
    }

    /// Removes a previously installed hook and releases its callback storage.
    public func removeHook(_ handle: HookHandle) throws {
        try UnicornError.check(uc_hook_del(self.handle, handle.rawValue))
        hooksLock.lock()
        let box = hookBoxes.removeValue(forKey: handle.rawValue)
        hooksLock.unlock()
        if let box {
            Unmanaged.passUnretained(box).release()
        }
    }

    private func addCodeLikeHook(
        type: Int32,
        begin: UInt64,
        end: UInt64,
        handler: @escaping (UnicornEngine, UInt64, UInt32) -> Void
    ) throws -> HookHandle {
        let box = CodeHookBox(engine: self, handler: handler)
        let callback: uc_cb_hookcode_t = { _, address, size, userData in
            guard let userData else { return }
            let box = Unmanaged<CodeHookBox>.fromOpaque(userData).takeUnretainedValue()
            withExtendedLifetime(box) {
                box.handler(box.engine, address, size)
            }
        }
        return try registerHook(
            type: type,
            begin: begin,
            end: end,
            box: box,
            callback: unsafeBitCast(callback, to: UnsafeMutableRawPointer.self)
        )
    }

    private func registerHook<Box: AnyObject>(
        type: Int32,
        begin: UInt64,
        end: UInt64,
        box: Box,
        callback: UnsafeMutableRawPointer
    ) throws -> HookHandle {
        var hook: uc_hook = 0
        // Balanced by Unmanaged.passUnretained(box).release() in removeHook(_:) / deinit,
        // or immediately below if hook registration fails.
        let userData = Unmanaged.passRetained(box).toOpaque()
        let err = UnicornCLink.hookAdd0(
            handle,
            &hook,
            type: type,
            callback: callback,
            userData: userData,
            begin: begin,
            end: end
        )
        if err != UC_ERR_OK {
            Unmanaged<Box>.fromOpaque(userData).release()
            try UnicornError.check(err)
        }
        hooksLock.lock()
        hookBoxes[hook] = box
        hooksLock.unlock()
        return HookHandle(rawValue: hook)
    }
}

// MARK: - Hook Callback Boxes

private final class InterruptHookBox {
    unowned let engine: UnicornEngine
    let handler: (UnicornEngine, UInt32) -> Void

    init(engine: UnicornEngine, handler: @escaping (UnicornEngine, UInt32) -> Void) {
        self.engine = engine
        self.handler = handler
    }
}

private final class UnmappedMemoryHookBox {
    unowned let engine: UnicornEngine
    let handler: (UnicornEngine, MemoryAccessType, UInt64, Int32, Int64) -> Bool

    init(
        engine: UnicornEngine,
        handler: @escaping (UnicornEngine, MemoryAccessType, UInt64, Int32, Int64) -> Bool
    ) {
        self.engine = engine
        self.handler = handler
    }
}

private final class CodeHookBox {
    unowned let engine: UnicornEngine
    let handler: (UnicornEngine, UInt64, UInt32) -> Void

    init(engine: UnicornEngine, handler: @escaping (UnicornEngine, UInt64, UInt32) -> Void) {
        self.engine = engine
        self.handler = handler
    }
}
