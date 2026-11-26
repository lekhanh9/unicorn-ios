import CUnicorn
import Foundation

/// CPU architecture supported by Unicorn.
public enum UnicornArch: UInt32 {
    case arm = 1
    case arm64 = 2
    case mips = 3
    case x86 = 4
    case ppc = 5
    case sparc = 6
    case m68k = 7
    case riscv = 8
    case s390x = 9
    case tricore = 10

    public var cArch: uc_arch {
        uc_arch(rawValue: rawValue)
    }
}

/// Hardware execution mode flags for a Unicorn engine instance.
public struct UnicornMode: OptionSet {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let littleEndian = UnicornMode(rawValue: UC_MODE_LITTLE_ENDIAN.rawValue)
    public static let bigEndian = UnicornMode(rawValue: UC_MODE_BIG_ENDIAN.rawValue)
    public static let arm = UnicornMode(rawValue: UC_MODE_ARM.rawValue)
    public static let thumb = UnicornMode(rawValue: UC_MODE_THUMB.rawValue)
    public static let mode16 = UnicornMode(rawValue: UC_MODE_16.rawValue)
    public static let mode32 = UnicornMode(rawValue: UC_MODE_32.rawValue)
    public static let mode64 = UnicornMode(rawValue: UC_MODE_64.rawValue)

    public var cMode: uc_mode {
        uc_mode(rawValue: rawValue)
    }
}

/// Page protection flags for mapped emulator memory regions.
public struct MemoryProtection: OptionSet {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let none = MemoryProtection([])
    public static let read = MemoryProtection(rawValue: UC_PROT_READ.rawValue)
    public static let write = MemoryProtection(rawValue: UC_PROT_WRITE.rawValue)
    public static let exec = MemoryProtection(rawValue: UC_PROT_EXEC.rawValue)
    public static let all = MemoryProtection(rawValue: UC_PROT_ALL.rawValue)
}

/// Memory access event type delivered to memory hooks.
public enum MemoryAccessType: UInt32 {
    case read = 16
    case write = 17
    case fetch = 18
    case readUnmapped = 19
    case writeUnmapped = 20
    case fetchUnmapped = 21
    case writeProt = 22
    case readProt = 23
    case fetchProt = 24
    case readAfter = 25

    public init?(rawC: uc_mem_type) {
        self.init(rawValue: rawC.rawValue)
    }
}

/// A mapped memory region reported by Unicorn.
public struct MemoryRegion: Equatable {
    public let begin: UInt64
    public let end: UInt64
    public let perms: MemoryProtection

    public init(begin: UInt64, end: UInt64, perms: MemoryProtection) {
        self.begin = begin
        self.end = end
        self.perms = perms
    }
}

/// Opaque handle identifying an installed Unicorn hook.
public struct HookHandle: Hashable {
    public let rawValue: uc_hook

    public init(rawValue: uc_hook) {
        self.rawValue = rawValue
    }
}

/// Saved snapshot of a Unicorn engine's CPU context.
public final class UnicornContext {
    internal let handle: OpaquePointer

    internal init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        _ = uc_context_free(handle)
    }
}
