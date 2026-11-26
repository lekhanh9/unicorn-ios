import XCTest
import Darwin
@testable import UnicornSwift
@testable import CoreADISwift

final class CoreADISwiftTests: XCTestCase {

    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CoreADISwiftTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir = tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
        ADISandboxState.shared.storageDir = ""
        ADISandboxState.shared.customUDID = ""
    }

    func testEngineInitialStateAndUninitializedCalls() {
        let engine = CoreADIEngine()
        XCTAssertEqual(engine.mode, .unloaded)
        XCTAssertFalse(engine.isReady)

        XCTAssertLessThan(engine.isMachineProvisioned(dsid: 12345), 0)
        XCTAssertLessThan(engine.getRoutingInfo(dsid: 12345).status, 0)
        XCTAssertLessThan(engine.setRoutingInfo(dsid: 12345, routingInfo: 1), 0)
        XCTAssertLessThan(engine.requestOTP(dsid: 12345).status, 0)
        XCTAssertLessThan(engine.destroySession(1), 0)
        XCTAssertLessThan(engine.eraseProvisioning(dsid: 12345), 0)
    }

    func testUnicornRuntimeInitialState() {
        let runtime = UnicornARM64Runtime()
        XCTAssertFalse(runtime.isReady)
        XCTAssertNil(runtime.adidBase)
        XCTAssertNil(runtime.akdBase)
        XCTAssertEqual(runtime.adidSlide, 0)
        XCTAssertEqual(runtime.akdSlide, 0)
    }

    func testSandboxOpenRedirection() {
        ADISandboxState.shared.storageDir = tempDir.path

        let fd = "/var/root/Library/Caches/adi.pb".withCString { cPath in
            ADISandboxHooks.openDirect(path: cPath, flags: O_CREAT | O_RDWR, mode: 0o644)
        }
        XCTAssertGreaterThanOrEqual(fd, 0)
        if fd >= 0 {
            let payload = Data([0x41, 0x44, 0x49])
            _ = payload.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress, payload.count)
            }
            Darwin.close(fd)
        }

        let redirectedURL = tempDir.appendingPathComponent("adi.pb")
        XCTAssertTrue(FileManager.default.fileExists(atPath: redirectedURL.path))
    }

    func testScanMigDemuxFindsPrologue() {
        // stp x29, x30, [sp, #-16]! ; mov x29, sp ; cmp w0, #0x4b0
        let code: [UInt32] = [
            0xD503201F, // nop
            0xA9BF7BFD, // stp x29, x30, [sp, #-16]!
            0x910003FD, // mov x29, sp
            0x7112C01F  // cmp w0, #0x4b0
        ]
        let found = code.withUnsafeBytes { raw -> UInt64 in
            guard let base = raw.baseAddress else { return 0 }
            let scanned = MachOLoader.scanMigDemux(textBase: base, textSize: raw.count)
            let baseAddr = UInt64(UInt(bitPattern: base))
            return scanned == 0 ? 0 : (scanned - baseAddr)
        }
        XCTAssertEqual(found, 4)
    }

    func testDualModeInitializeAndStatusCallsWhenBinariesPresent() throws {
        let adidPath = MachOLoader.findAdidPath()
        let akdPath = MachOLoader.findAkdPath()

        let engine = CoreADIEngine()
        if adidPath == nil || akdPath == nil {
            XCTAssertThrowsError(try engine.initialize(storagePath: tempDir.path)) { error in
                XCTAssertEqual(error as? CoreADIError, .binaryNotFound)
            }
            return
        }

        try engine.initialize(storagePath: tempDir.path, customUDID: "TEST-UDID-00000000")
        XCTAssertTrue(engine.isReady)
        XCTAssertNotEqual(engine.mode, .unloaded)

        let provStatus = engine.isMachineProvisioned(dsid: 0)
        // Fresh isolated storage is expected to return -45061 (not provisioned) or 0
        XCTAssertTrue(provStatus == 0 || provStatus == -45061, "Unexpected isMachineProvisioned status: \(provStatus)")
    }
}
