import XCTest
@testable import UnicornSwift

final class UnicornSwiftTests: XCTestCase {

    func testEngineVersionAndArchSupport() {
        let ver = UnicornEngine.version
        XCTAssertGreaterThanOrEqual(ver.major, 2)
        XCTAssertTrue(UnicornEngine.isArchSupported(.arm64))
    }

    func testARM64BasicArithmeticAndRegisters() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let codeAddr: UInt64 = 0x10000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // movz x0, #40; add x0, x0, #2; movz x1, #100
        let code: [UInt32] = [
            0xD2800500,
            0x91000800,
            0xD2800C81
        ]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)

        try engine.start(begin: codeAddr, until: codeAddr + UInt64(codeData.count))

        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 42)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x1), 100)
        XCTAssertEqual(try engine.readRegister(ARM64Register.pc), codeAddr + UInt64(codeData.count))
    }

    func testARM64NEONAndFloatingPoint() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let codeAddr: UInt64 = 0x20000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // Enable CPACR_EL1.FPEN = 0b11
        var cpacr = try engine.readRegister(ARM64Register.cpacr_el1)
        cpacr |= (3 << 20)
        try engine.writeRegister(ARM64Register.cpacr_el1, value: cpacr)

        try engine.writeRegister128(ARM64Register.q0, value: SIMD2<UInt64>(0x00000002_00000001, 0x00000004_00000003))
        try engine.writeRegister128(ARM64Register.q1, value: SIMD2<UInt64>(0x00000014_0000000A, 0x00000028_0000001E))

        // add v2.4s, v0.4s, v1.4s
        // fmov d3, #1.0; fmov d4, #2.0; fadd d5, d3, d4
        let code: [UInt32] = [
            0x4EA18402,
            0x1E6E1003,
            0x1E601004,
            0x1E642865
        ]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)

        try engine.start(begin: codeAddr, until: codeAddr + UInt64(codeData.count))

        let q2 = try engine.readRegister128(ARM64Register.q2)
        XCTAssertEqual(q2, SIMD2<UInt64>(0x00000016_0000000B, 0x0000002C_00000021))

        let q5 = try engine.readRegister128(ARM64Register.q5)
        XCTAssertEqual(Double(bitPattern: q5.x), 3.0, accuracy: 1e-12)
    }

    func testARM64InterruptSVCHook() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let codeAddr: UInt64 = 0x30000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // movz x0, #7; svc #0xAD10; add x0, x0, #1
        let svcInstr: UInt32 = 0xD4000001 | (0xAD10 << 5)
        let code: [UInt32] = [
            0xD28000E0,
            svcInstr,
            0x91000400
        ]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)

        var observedSvcImm: UInt16 = 0
        var observedX0AtSvc: UInt64 = 0
        let hook = try engine.addInterruptHook { uc, intno in
            guard intno == 2 else {
                try? uc.stop()
                return
            }
            let pc = (try? uc.readRegister(ARM64Register.pc)) ?? 0
            if let bytes = try? uc.readMemory(address: pc - 4, size: 4) {
                let instr = bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
                observedSvcImm = UInt16((instr >> 5) & 0xFFFF)
            }
            observedX0AtSvc = (try? uc.readRegister(ARM64Register.x0)) ?? 0
            try? uc.writeRegister(ARM64Register.x0, value: 99)
        }
        defer { try? engine.removeHook(hook) }

        try engine.start(begin: codeAddr, until: codeAddr + UInt64(codeData.count))

        XCTAssertEqual(observedSvcImm, 0xAD10)
        XCTAssertEqual(observedX0AtSvc, 7)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 100)
    }

    func testARM64UnmappedMemoryRecovery() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let codeAddr: UInt64 = 0x40000
        let dataAddr: UInt64 = 0x80000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // ldr x0, [x1]
        let code: [UInt32] = [0xF9400020]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)
        try engine.writeRegister(ARM64Register.x1, value: dataAddr)

        var faultCount = 0
        let hook = try engine.addUnmappedMemoryHook { uc, accessType, address, _, _ in
            guard accessType == .readUnmapped, address == dataAddr else {
                return false
            }
            faultCount += 1
            do {
                try uc.mapMemory(address: dataAddr, size: 0x1000, perms: .all)
                var expected: UInt64 = 0x123456789ABCDEF0
                try withUnsafeBytes(of: &expected) { raw in
                    if let base = raw.baseAddress {
                        try uc.writeMemory(address: dataAddr, bytes: base, size: 8)
                    }
                }
                return true
            } catch {
                return false
            }
        }
        defer { try? engine.removeHook(hook) }

        try engine.start(begin: codeAddr, until: codeAddr + UInt64(codeData.count))

        XCTAssertEqual(faultCount, 1)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 0x123456789ABCDEF0)
    }

    func testARM64ContextSaveAndRestore() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let codeAddr: UInt64 = 0x50000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // movz x0, #11; movz x0, #99
        let code: [UInt32] = [
            0xD2800160,
            0xD2800C60
        ]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)

        try engine.start(begin: codeAddr, until: codeAddr + 4)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 11)
        let snapshot = try engine.saveContext()

        try engine.start(begin: codeAddr + 4, until: codeAddr + 8)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 99)

        try engine.restoreContext(snapshot)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), 11)
        XCTAssertEqual(try engine.readRegister(ARM64Register.pc), codeAddr + 4)
    }

    func testARM64MapHostPointer() throws {
        let engine = try UnicornEngine(arch: .arm64, mode: .arm)
        let hostMem = UnsafeMutableRawPointer.allocate(byteCount: 0x1000, alignment: 0x1000)
        defer { hostMem.deallocate() }
        memset(hostMem, 0, 0x1000)

        let guestAddr: UInt64 = 0x100000
        let codeAddr: UInt64 = 0x60000
        try engine.mapHostPointer(address: guestAddr, size: 0x1000, perms: .all, pointer: hostMem)
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        let magic: UInt64 = 0xCAFEBABEDEADBEEF
        hostMem.storeBytes(of: magic, as: UInt64.self)

        // ldr x0, [x1]
        let code: [UInt32] = [0xF9400020]
        let codeData = code.withUnsafeBytes { Data($0) }
        try engine.writeMemory(address: codeAddr, data: codeData)
        try engine.writeRegister(ARM64Register.x1, value: guestAddr)

        try engine.start(begin: codeAddr, until: codeAddr + 4)
        XCTAssertEqual(try engine.readRegister(ARM64Register.x0), magic)
    }

    func testX86_64Execution() throws {
        try XCTSkipUnless(
            UnicornEngine.isArchSupported(.x86),
            "UC_ARCH_X86 is not compiled into this Unicorn build"
        )
        let engine = try UnicornEngine(arch: .x86, mode: .mode64)
        let codeAddr: UInt64 = 0x1000000
        try engine.mapMemory(address: codeAddr, size: 0x1000, perms: .all)

        // mov rax, 40; add rax, 2; nop
        let x86Code = Data([
            0x48, 0xC7, 0xC0, 0x28, 0x00, 0x00, 0x00,
            0x48, 0x83, 0xC0, 0x02,
            0x90
        ])
        try engine.writeMemory(address: codeAddr, data: x86Code)

        try engine.start(begin: codeAddr, until: codeAddr + UInt64(x86Code.count))
        XCTAssertEqual(try engine.readRegister(X86Register.rax), 42)
        XCTAssertEqual(try engine.readRegister(X86Register.rip), codeAddr + UInt64(x86Code.count))
    }
}
