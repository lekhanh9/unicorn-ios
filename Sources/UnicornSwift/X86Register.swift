import CUnicorn
import Foundation

/// x86 / x86-64 CPU register identifiers matching `uc_x86_reg`.
public enum X86Register: Int32, CaseIterable {
    // 64-bit general purpose & instruction pointer registers
    case rax = 35
    case rbx = 37
    case rcx = 38
    case rdx = 40
    case rsi = 43
    case rdi = 39
    case rbp = 36
    case rsp = 44
    case r8 = 106
    case r9 = 107
    case r10 = 108
    case r11 = 109
    case r12 = 110
    case r13 = 111
    case r14 = 112
    case r15 = 113
    case rip = 41

    // 32-bit general purpose, instruction pointer & flags registers
    case eax = 19
    case ebx = 21
    case ecx = 22
    case edx = 24
    case esi = 29
    case edi = 23
    case ebp = 20
    case esp = 30
    case eip = 26
    case eflags = 25

    // 16-bit segment selector registers
    case cs = 11
    case ds = 17
    case es = 28
    case fs = 32
    case gs = 33
    case ss = 49

    // 64-bit segment base registers
    case fsBase = 250
    case gsBase = 251
}
