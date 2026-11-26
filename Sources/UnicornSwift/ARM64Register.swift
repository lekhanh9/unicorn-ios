import CUnicorn
import Foundation

/// ARM64 (AArch64) CPU register identifiers matching `uc_arm64_reg`.
public enum ARM64Register: Int32, CaseIterable {
    // 64-bit general purpose registers (in arm64.h, X29/X30 precede X0..X28)
    case x0 = 199
    case x1 = 200
    case x2 = 201
    case x3 = 202
    case x4 = 203
    case x5 = 204
    case x6 = 205
    case x7 = 206
    case x8 = 207
    case x9 = 208
    case x10 = 209
    case x11 = 210
    case x12 = 211
    case x13 = 212
    case x14 = 213
    case x15 = 214
    case x16 = 215
    case x17 = 216
    case x18 = 217
    case x19 = 218
    case x20 = 219
    case x21 = 220
    case x22 = 221
    case x23 = 222
    case x24 = 223
    case x25 = 224
    case x26 = 225
    case x27 = 226
    case x28 = 227
    case x29 = 1
    case x30 = 2

    // 32-bit general purpose registers
    case w0 = 168
    case w1 = 169
    case w2 = 170
    case w3 = 171
    case w4 = 172
    case w5 = 173
    case w6 = 174
    case w7 = 175
    case w8 = 176
    case w9 = 177
    case w10 = 178
    case w11 = 179
    case w12 = 180
    case w13 = 181
    case w14 = 182
    case w15 = 183
    case w16 = 184
    case w17 = 185
    case w18 = 186
    case w19 = 187
    case w20 = 188
    case w21 = 189
    case w22 = 190
    case w23 = 191
    case w24 = 192
    case w25 = 193
    case w26 = 194
    case w27 = 195
    case w28 = 196
    case w29 = 197
    case w30 = 198

    // 128-bit SIMD/FP Q registers
    case q0 = 104
    case q1 = 105
    case q2 = 106
    case q3 = 107
    case q4 = 108
    case q5 = 109
    case q6 = 110
    case q7 = 111
    case q8 = 112
    case q9 = 113
    case q10 = 114
    case q11 = 115
    case q12 = 116
    case q13 = 117
    case q14 = 118
    case q15 = 119
    case q16 = 120
    case q17 = 121
    case q18 = 122
    case q19 = 123
    case q20 = 124
    case q21 = 125
    case q22 = 126
    case q23 = 127
    case q24 = 128
    case q25 = 129
    case q26 = 130
    case q27 = 131
    case q28 = 132
    case q29 = 133
    case q30 = 134
    case q31 = 135

    // 128-bit SIMD/FP V registers
    case v0 = 228
    case v1 = 229
    case v2 = 230
    case v3 = 231
    case v4 = 232
    case v5 = 233
    case v6 = 234
    case v7 = 235
    case v8 = 236
    case v9 = 237
    case v10 = 238
    case v11 = 239
    case v12 = 240
    case v13 = 241
    case v14 = 242
    case v15 = 243
    case v16 = 244
    case v17 = 245
    case v18 = 246
    case v19 = 247
    case v20 = 248
    case v21 = 249
    case v22 = 250
    case v23 = 251
    case v24 = 252
    case v25 = 253
    case v26 = 254
    case v27 = 255
    case v28 = 256
    case v29 = 257
    case v30 = 258
    case v31 = 259

    // Special & system registers
    case sp = 4
    case wsp = 5
    case pc = 260
    case nzcv = 3
    case pstate = 265
    case cpacr_el1 = 261
    case tpidr_el0 = 262
    case tpidrro_el0 = 263
    case fpcr = 291
    case fpsr = 292

    /// All 64-bit general purpose registers `x0...x30` in numerical order.
    public static let allX: [ARM64Register] = [
        .x0, .x1, .x2, .x3, .x4, .x5, .x6, .x7,
        .x8, .x9, .x10, .x11, .x12, .x13, .x14, .x15,
        .x16, .x17, .x18, .x19, .x20, .x21, .x22, .x23,
        .x24, .x25, .x26, .x27, .x28, .x29, .x30,
    ]

    /// All 128-bit SIMD/FP registers `q0...q31` in numerical order.
    public static let allQ: [ARM64Register] = [
        .q0, .q1, .q2, .q3, .q4, .q5, .q6, .q7,
        .q8, .q9, .q10, .q11, .q12, .q13, .q14, .q15,
        .q16, .q17, .q18, .q19, .q20, .q21, .q22, .q23,
        .q24, .q25, .q26, .q27, .q28, .q29, .q30, .q31,
    ]
}
