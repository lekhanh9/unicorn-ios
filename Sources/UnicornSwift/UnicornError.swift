import CUnicorn
import Foundation

/// Errors returned by the Unicorn emulator engine.
public enum UnicornError: Error, LocalizedError, Equatable {
    case nomem
    case arch
    case handle
    case mode
    case version
    case readUnmapped
    case writeUnmapped
    case fetchUnmapped
    case hook
    case insnInvalid
    case map
    case writeProt
    case readProt
    case fetchProt
    case arg
    case readUnaligned
    case writeUnaligned
    case fetchUnaligned
    case hookExist
    case resource
    case exception
    case unknown(Int32)

    /// Creates a `UnicornError` from a C `uc_err`, returning `nil` for `UC_ERR_OK`.
    public init?(code: uc_err) {
        switch code {
        case UC_ERR_OK:
            return nil
        case UC_ERR_NOMEM:
            self = .nomem
        case UC_ERR_ARCH:
            self = .arch
        case UC_ERR_HANDLE:
            self = .handle
        case UC_ERR_MODE:
            self = .mode
        case UC_ERR_VERSION:
            self = .version
        case UC_ERR_READ_UNMAPPED:
            self = .readUnmapped
        case UC_ERR_WRITE_UNMAPPED:
            self = .writeUnmapped
        case UC_ERR_FETCH_UNMAPPED:
            self = .fetchUnmapped
        case UC_ERR_HOOK:
            self = .hook
        case UC_ERR_INSN_INVALID:
            self = .insnInvalid
        case UC_ERR_MAP:
            self = .map
        case UC_ERR_WRITE_PROT:
            self = .writeProt
        case UC_ERR_READ_PROT:
            self = .readProt
        case UC_ERR_FETCH_PROT:
            self = .fetchProt
        case UC_ERR_ARG:
            self = .arg
        case UC_ERR_READ_UNALIGNED:
            self = .readUnaligned
        case UC_ERR_WRITE_UNALIGNED:
            self = .writeUnaligned
        case UC_ERR_FETCH_UNALIGNED:
            self = .fetchUnaligned
        case UC_ERR_HOOK_EXIST:
            self = .hookExist
        case UC_ERR_RESOURCE:
            self = .resource
        case UC_ERR_EXCEPTION:
            self = .exception
        default:
            self = .unknown(Int32(bitPattern: code.rawValue))
        }
    }

    /// Throws a `UnicornError` if `code` is not `UC_ERR_OK`.
    public static func check(_ code: uc_err) throws {
        if let error = UnicornError(code: code) {
            throw error
        }
    }

    private var cError: uc_err {
        switch self {
        case .nomem: return UC_ERR_NOMEM
        case .arch: return UC_ERR_ARCH
        case .handle: return UC_ERR_HANDLE
        case .mode: return UC_ERR_MODE
        case .version: return UC_ERR_VERSION
        case .readUnmapped: return UC_ERR_READ_UNMAPPED
        case .writeUnmapped: return UC_ERR_WRITE_UNMAPPED
        case .fetchUnmapped: return UC_ERR_FETCH_UNMAPPED
        case .hook: return UC_ERR_HOOK
        case .insnInvalid: return UC_ERR_INSN_INVALID
        case .map: return UC_ERR_MAP
        case .writeProt: return UC_ERR_WRITE_PROT
        case .readProt: return UC_ERR_READ_PROT
        case .fetchProt: return UC_ERR_FETCH_PROT
        case .arg: return UC_ERR_ARG
        case .readUnaligned: return UC_ERR_READ_UNALIGNED
        case .writeUnaligned: return UC_ERR_WRITE_UNALIGNED
        case .fetchUnaligned: return UC_ERR_FETCH_UNALIGNED
        case .hookExist: return UC_ERR_HOOK_EXIST
        case .resource: return UC_ERR_RESOURCE
        case .exception: return UC_ERR_EXCEPTION
        case .unknown(let raw): return uc_err(rawValue: UInt32(bitPattern: raw))
        }
    }

    public var errorDescription: String? {
        guard let cString = uc_strerror(cError) else {
            return nil
        }
        return String(cString: cString)
    }
}
