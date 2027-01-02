//! Bit-exact native Rust ARM64 (A64) instruction decoder (zero text regexes).
//!
//! Covers GPR ALU/logic/bitfield/multiply/divide, loads/stores (imm/pre/post/reg/literal/pair),
//! PC-relative addressing, conditional select, branches, bit manipulation, system traps,
//! and key NEON/Crypto (`AESE/AESD/AESMC/AESIMC/EOR.16B/AND.16B/ORR.16B/LD1/ST1/LDR Q/STR Q`).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShiftType {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendType {
    Uxtb,
    Uxth,
    Uxtw,
    Uxtx,
    Sxtb,
    Sxth,
    Sxtw,
    Sxtx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arm64Cond {
    Eq = 0,
    Ne = 1,
    Cs = 2,
    Cc = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
    Al = 14,
    Nv = 15,
}

impl Arm64Cond {
    #[inline]
    pub fn from_u32(v: u32) -> Self {
        match v & 0xF {
            0 => Self::Eq,
            1 => Self::Ne,
            2 => Self::Cs,
            3 => Self::Cc,
            4 => Self::Mi,
            5 => Self::Pl,
            6 => Self::Vs,
            7 => Self::Vc,
            8 => Self::Hi,
            9 => Self::Ls,
            10 => Self::Ge,
            11 => Self::Lt,
            12 => Self::Gt,
            13 => Self::Le,
            14 => Self::Al,
            _ => Self::Nv,
        }
    }

    #[inline]
    pub fn invert(self) -> Self {
        Self::from_u32((self as u32) ^ 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemIndexMode {
    UnsignedOffset,
    SignedUnscaled,
    PreIndex,
    PostIndex,
    RegOffset {
        rm: u8,
        extend: ExtendType,
        shift: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicOp {
    And,
    Orr,
    Eor,
    Ands,
    Bic,
    Orn,
    Eon,
    Bics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitfieldOp {
    Sbfm,
    Bfm,
    Ubfm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CselOp {
    Csel,
    Csinc,
    Csinv,
    Csneg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryBitOp {
    Rbit,
    Rev16,
    Rev32,
    Rev64,
    Clz,
    Cls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeonCryptoOp {
    Aese,
    Aesd,
    Aesmc,
    Aesimc,
    Eor16B,
    And16B,
    Orr16B,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arm64Op {
    // Add/Sub
    AddImm {
        rd: u8,
        rn: u8,
        imm: u64,
        is_sub: bool,
        set_flags: bool,
        is_64: bool,
    },
    AddReg {
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftType,
        amount: u8,
        is_sub: bool,
        set_flags: bool,
        is_64: bool,
    },
    AddExt {
        rd: u8,
        rn: u8,
        rm: u8,
        extend: ExtendType,
        amount: u8,
        is_sub: bool,
        set_flags: bool,
        is_64: bool,
    },
    // Logic
    LogicImm {
        op: LogicOp,
        rd: u8,
        rn: u8,
        imm: u64,
        is_64: bool,
    },
    LogicReg {
        op: LogicOp,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftType,
        amount: u8,
        is_64: bool,
    },
    // Move wide
    Movz {
        rd: u8,
        imm16: u16,
        shift: u8,
        is_64: bool,
    },
    Movn {
        rd: u8,
        imm16: u16,
        shift: u8,
        is_64: bool,
    },
    Movk {
        rd: u8,
        imm16: u16,
        shift: u8,
        is_64: bool,
    },
    // Bitfield & Extract
    Bitfield {
        op: BitfieldOp,
        rd: u8,
        rn: u8,
        immr: u8,
        imms: u8,
        is_64: bool,
    },
    Extr {
        rd: u8,
        rn: u8,
        rm: u8,
        lsb: u8,
        is_64: bool,
    },
    // Variable shifts & div
    ShiftVar {
        rd: u8,
        rn: u8,
        rm: u8,
        shift: ShiftType,
        is_64: bool,
    },
    Div {
        rd: u8,
        rn: u8,
        rm: u8,
        signed: bool,
        is_64: bool,
    },
    // Multiply-accumulate
    Madd {
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
        is_sub: bool,
        is_64: bool,
    },
    Mull {
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
        signed: bool,
        is_sub: bool,
    },
    Mulh {
        rd: u8,
        rn: u8,
        rm: u8,
        signed: bool,
    },
    // Unary bit manipulation
    UnaryBit {
        op: UnaryBitOp,
        rd: u8,
        rn: u8,
        is_64: bool,
    },
    // PC-relative
    Adr {
        rd: u8,
        target: u64,
        is_page: bool,
    },
    // Conditional select
    CondSelect {
        op: CselOp,
        rd: u8,
        rn: u8,
        rm: u8,
        cond: Arm64Cond,
        is_64: bool,
    },
    // Conditional compare (CCMP / CCMN)
    CondCompare {
        is_sub: bool,
        is_imm: bool,
        rn: u8,
        rm_or_imm5: u8,
        cond: Arm64Cond,
        nzcv: u8,
        is_64: bool,
    },
    // Add/Sub with carry (ADC / ADCS / SBC / SBCS)
    AdcSbc {
        rd: u8,
        rn: u8,
        rm: u8,
        is_sub: bool,
        set_flags: bool,
        is_64: bool,
    },
    // Loads & Stores
    LoadStore {
        is_load: bool,
        is_simd: bool,
        sign_extend: bool,
        sign_extend_64: bool,
        size_bytes: u8,
        rt: u8,
        rn: u8,
        offset: i64,
        mode: MemIndexMode,
    },
    LoadLiteral {
        rt: u8,
        target: u64,
        size_bytes: u8,
        sign_extend: bool,
        is_simd: bool,
    },
    LoadStorePair {
        is_load: bool,
        is_simd: bool,
        sign_extend: bool,
        size_bytes: u8, // per register (4, 8, or 16)
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        mode: MemIndexMode,
    },
    // Branches
    B {
        target: u64,
        is_link: bool,
    },
    BCond {
        cond: Arm64Cond,
        target: u64,
    },
    Cbz {
        rt: u8,
        is_nz: bool,
        is_64: bool,
        target: u64,
    },
    Tbz {
        rt: u8,
        bit: u8,
        is_nz: bool,
        target: u64,
    },
    BranchReg {
        rn: u8,
        kind: BranchRegKind,
    },
    // System / Traps
    Svc {
        imm16: u16,
    },
    Brk {
        imm16: u16,
    },
    Udf {
        imm16: u16,
    },
    Nop,
    Barrier,
    MrsTpidr {
        rd: u8,
        read_only: bool,
    },
    PacOp {
        rd: u8,
        is_strip: bool,
    },
    // NEON / Crypto / Scalar-FP helpers
    NeonCrypto {
        op: NeonCryptoOp,
        vd: u8,
        vn: u8,
        vm: u8,
    },
    NeonLdSt1 {
        is_load: bool,
        vt: u8,
        rn: u8,
        count: u8,
        post_inc: bool,
        is_128: bool,
    },
    NeonMoviZero {
        vd: u8,
    },
    NeonMovi16B {
        vd: u8,
        imm8: u8,
        is_128: bool,
    },
    NeonDupGpr {
        vd: u8,
        rn: u8,
        elem_bytes: u8, // 1 (.8b/.16b) or 8 (.2d)
        is_128: bool,
    },
    NeonAdd2D {
        vd: u8,
        vn: u8,
        vm: u8,
    },
    FmovGpr {
        rd: u8,
        rn: u8,
        to_gpr: bool,
        is_64: bool,
    },
    NeonPopcntStep {
        vd: u8,
        vn: u8,
        is_uaddlv: bool,
    },
    NeonExt {
        vd: u8,
        vn: u8,
        vm: u8,
        imm4: u8,
        is_128: bool,
    },
    NeonTbl {
        vd: u8,
        vn: u8,
        vm: u8,
        len_regs: u8,
        is_tbx: bool,
        is_128: bool,
    },
    NeonRev {
        vd: u8,
        vn: u8,
        rev_bits: u8,  // 16, 32, or 64
        elem_bits: u8, // 8, 16, or 32
        is_128: bool,
    },
    Unknown(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchRegKind {
    Br,
    Blr,
    Ret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arm64Insn {
    pub pc: u64,
    pub raw: u32,
    pub op: Arm64Op,
}

impl Arm64Insn {
    pub fn is_branch(&self) -> bool {
        matches!(
            self.op,
            Arm64Op::B { .. }
                | Arm64Op::BCond { .. }
                | Arm64Op::Cbz { .. }
                | Arm64Op::Tbz { .. }
                | Arm64Op::BranchReg { .. }
        )
    }

    pub fn is_terminator(&self) -> bool {
        matches!(
            self.op,
            Arm64Op::B { is_link: false, .. }
                | Arm64Op::BCond { .. }
                | Arm64Op::Cbz { .. }
                | Arm64Op::Tbz { .. }
                | Arm64Op::BranchReg {
                    kind: BranchRegKind::Br | BranchRegKind::Ret,
                    ..
                }
        )
    }
}

#[inline]
const fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

#[inline]
const fn decode_shift(v: u32) -> ShiftType {
    match v & 3 {
        0 => ShiftType::Lsl,
        1 => ShiftType::Lsr,
        2 => ShiftType::Asr,
        _ => ShiftType::Ror,
    }
}

#[inline]
const fn decode_extend(v: u32) -> ExtendType {
    match v & 7 {
        0 => ExtendType::Uxtb,
        1 => ExtendType::Uxth,
        2 => ExtendType::Uxtw,
        3 => ExtendType::Uxtx,
        4 => ExtendType::Sxtb,
        5 => ExtendType::Sxth,
        6 => ExtendType::Sxtw,
        _ => ExtendType::Sxtx,
    }
}

/// Exact ARMv8-A `DecodeBitMasks(immN, imms, immr)` for 32/64-bit logical immediate instructions.
pub fn decode_bitmask_immediate(n: u32, immr: u32, imms: u32, is_64: bool) -> Option<u64> {
    let combined = ((n & 1) << 6) | ((!imms) & 0x3F);
    let len = if combined == 0 {
        return None;
    } else {
        31 - combined.leading_zeros()
    };
    if len < 1 || (!is_64 && len > 5) || (is_64 && len > 6) {
        return None;
    }
    let esize: u32 = 1 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None; // Reserved all-ones encoding
    }
    let welem: u64 = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    // Rotate `welem` right by `r` within `esize` bits
    let rot_elem = if r == 0 {
        welem
    } else {
        let mask = if esize >= 64 {
            u64::MAX
        } else {
            (1u64 << esize) - 1
        };
        ((welem >> r) | (welem << (esize - r))) & mask
    };
    // Replicate `rot_elem` across 64 (or 32) bits
    let total_bits = if is_64 { 64 } else { 32 };
    let mut result = 0u64;
    let mut pos = 0u32;
    while pos < total_bits {
        result |= rot_elem << pos;
        pos += esize;
    }
    Some(result)
}

/// Decode one 32-bit AArch64 instruction at `pc` using pure bit-level decoding.
pub fn decode_arm64(pc: u64, insn: u32) -> Arm64Insn {
    let op = decode_arm64_op(pc, insn);
    Arm64Insn { pc, raw: insn, op }
}

fn decode_arm64_op(pc: u64, insn: u32) -> Arm64Op {
    // Fast exact checks for common hints (NOP, BTI, PACIASP, AUTIASP, YIELD, WFE, ...) & barriers
    if (insn & 0xFFFF_F01F) == 0xD503_201F {
        return Arm64Op::Nop;
    }
    if (insn & 0xFFFF_F01F) == 0xD503_301F {
        return Arm64Op::Barrier;
    }
    // MRS Xt, TPIDR_EL0 (0xD53BD040|rt) / MRS Xt, TPIDRRO_EL0 (0xD53BD060|rt)
    if (insn & 0xFFFF_FFE0) == 0xD53B_D040 {
        return Arm64Op::MrsTpidr {
            rd: (insn & 0x1F) as u8,
            read_only: false,
        };
    }
    if (insn & 0xFFFF_FFE0) == 0xD53B_D060 {
        return Arm64Op::MrsTpidr {
            rd: (insn & 0x1F) as u8,
            read_only: true,
        };
    }
    // UDF #imm16
    if (insn >> 16) == 0 {
        return Arm64Op::Udf {
            imm16: (insn & 0xFFFF) as u16,
        };
    }

    let op0 = (insn >> 25) & 0xF;

    // ---- 1. Data Processing - Immediate (op0 = 100x) ----
    if (op0 & 0b1110) == 0b1000 {
        let op23_25 = (insn >> 23) & 0x7;
        let sf = ((insn >> 31) & 1) != 0;
        let rd = (insn & 0x1F) as u8;
        let rn = ((insn >> 5) & 0x1F) as u8;

        match op23_25 {
            0b000 | 0b001 => {
                // ADR / ADRP
                let immlo = ((insn >> 29) & 0x3) as u64;
                let immhi = ((insn >> 5) & 0x7_FFFF) as u64;
                let imm21 = (immhi << 2) | immlo;
                let off = sign_extend(imm21, 21);
                let target = if sf {
                    (pc & !0xFFF).wrapping_add((off << 12) as u64)
                } else {
                    pc.wrapping_add(off as u64)
                };
                return Arm64Op::Adr {
                    rd,
                    target,
                    is_page: sf,
                };
            }
            0b010 | 0b011 => {
                // ADD/ADDS/SUB/SUBS (immediate)
                let is_sub = ((insn >> 30) & 1) != 0;
                let set_flags = ((insn >> 29) & 1) != 0;
                let sh = (insn >> 22) & 1;
                let imm12 = ((insn >> 10) & 0xFFF) as u64;
                let imm = if sh != 0 { imm12 << 12 } else { imm12 };
                return Arm64Op::AddImm {
                    rd,
                    rn,
                    imm,
                    is_sub,
                    set_flags,
                    is_64: sf,
                };
            }
            0b100 => {
                // Logical (immediate): AND/ORR/EOR/ANDS
                let opc = (insn >> 29) & 0x3;
                let n = (insn >> 22) & 1;
                let immr = (insn >> 16) & 0x3F;
                let imms = (insn >> 10) & 0x3F;
                if let Some(imm) = decode_bitmask_immediate(n, immr, imms, sf) {
                    let op = match opc {
                        0 => LogicOp::And,
                        1 => LogicOp::Orr,
                        2 => LogicOp::Eor,
                        _ => LogicOp::Ands,
                    };
                    return Arm64Op::LogicImm {
                        op,
                        rd,
                        rn,
                        imm,
                        is_64: sf,
                    };
                }
            }
            0b101 => {
                // Move wide immediate: MOVN / MOVZ / MOVK
                let opc = (insn >> 29) & 0x3;
                let hw = ((insn >> 21) & 0x3) as u8;
                let imm16 = ((insn >> 5) & 0xFFFF) as u16;
                let shift = hw * 16;
                return match opc {
                    0 => Arm64Op::Movn {
                        rd,
                        imm16,
                        shift,
                        is_64: sf,
                    },
                    2 => Arm64Op::Movz {
                        rd,
                        imm16,
                        shift,
                        is_64: sf,
                    },
                    3 => Arm64Op::Movk {
                        rd,
                        imm16,
                        shift,
                        is_64: sf,
                    },
                    _ => Arm64Op::Unknown(insn),
                };
            }
            0b110 => {
                // Bitfield: SBFM / BFM / UBFM
                let opc = (insn >> 29) & 0x3;
                let immr = ((insn >> 16) & 0x3F) as u8;
                let imms = ((insn >> 10) & 0x3F) as u8;
                let op = match opc {
                    0 => BitfieldOp::Sbfm,
                    1 => BitfieldOp::Bfm,
                    2 => BitfieldOp::Ubfm,
                    _ => return Arm64Op::Unknown(insn),
                };
                return Arm64Op::Bitfield {
                    op,
                    rd,
                    rn,
                    immr,
                    imms,
                    is_64: sf,
                };
            }
            0b111 => {
                // EXTR
                let rm = ((insn >> 16) & 0x1F) as u8;
                let lsb = ((insn >> 10) & 0x3F) as u8;
                return Arm64Op::Extr {
                    rd,
                    rn,
                    rm,
                    lsb,
                    is_64: sf,
                };
            }
            _ => {}
        }
    }

    // ---- 2. Branches, Exceptions & System (op0 = 101x) ----
    if (op0 & 0b1110) == 0b1010 {
        let top6 = (insn >> 26) & 0x3F;
        // B / BL
        if (top6 & 0b01_1111) == 0b00_0101 {
            let is_link = (insn >> 31) != 0;
            let off = sign_extend((insn & 0x03FF_FFFF) as u64, 26) << 2;
            return Arm64Op::B {
                target: pc.wrapping_add(off as u64),
                is_link,
            };
        }
        // CBZ / CBNZ
        if ((insn >> 25) & 0x3F) == 0b01_1010 {
            let is_64 = (insn >> 31) != 0;
            let is_nz = ((insn >> 24) & 1) != 0;
            let off = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
            let rt = (insn & 0x1F) as u8;
            return Arm64Op::Cbz {
                rt,
                is_nz,
                is_64,
                target: pc.wrapping_add(off as u64),
            };
        }
        // TBZ / TBNZ
        if ((insn >> 25) & 0x3F) == 0b01_1011 {
            let b5 = ((insn >> 31) & 1) as u8;
            let is_nz = ((insn >> 24) & 1) != 0;
            let b40 = ((insn >> 19) & 0x1F) as u8;
            let bit = (b5 << 5) | b40;
            let off = sign_extend(((insn >> 5) & 0x3FFF) as u64, 14) << 2;
            let rt = (insn & 0x1F) as u8;
            return Arm64Op::Tbz {
                rt,
                bit,
                is_nz,
                target: pc.wrapping_add(off as u64),
            };
        }
        // B.cond
        if (insn >> 24) == 0b0101_0100 && ((insn >> 4) & 1) == 0 {
            let off = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
            let cond = Arm64Cond::from_u32(insn & 0xF);
            return Arm64Op::BCond {
                cond,
                target: pc.wrapping_add(off as u64),
            };
        }
        // Exception generation: SVC / BRK
        if (insn >> 24) == 0b1101_0100 {
            let opc = (insn >> 21) & 0x7;
            let imm16 = ((insn >> 5) & 0xFFFF) as u16;
            let ll = insn & 0x3;
            if opc == 0 && ll == 1 {
                return Arm64Op::Svc { imm16 };
            }
            if opc == 1 && ll == 0 {
                return Arm64Op::Brk { imm16 };
            }
        }
        // Unconditional branch register: BR / BLR / RET + ARMv8.3 PAC BRAA/BRAB/BLRAA/BLRAB/RETAA/RETAB
        if (insn >> 25) == 0b110_1011 {
            let opc = (insn >> 21) & 0xF;
            let mut rn = ((insn >> 5) & 0x1F) as u8;
            let kind = match opc {
                0 | 8 => BranchRegKind::Br,
                1 | 9 => BranchRegKind::Blr,
                2 => {
                    // RETAA (0xD65F0BFF) / RETAB (0xD65F0FFF) set A=1 (bit 11) and encode rn=31 -> return via LR (x30)
                    if ((insn >> 11) & 1) != 0 && rn == 31 {
                        rn = 30;
                    }
                    BranchRegKind::Ret
                }
                _ => return Arm64Op::Unknown(insn),
            };
            return Arm64Op::BranchReg { rn, kind };
        }
    }

    // ---- 3. Loads and Stores ((op0 & 0101) == 0100) ----
    if (op0 & 0b0101) == 0b0100 {
        let rt = (insn & 0x1F) as u8;
        let rn = ((insn >> 5) & 0x1F) as u8;

        // Load-Acquire / Store-Release / Load-Acquire-Exclusive single-threaded semantics:
        // LDAR / LDARH / LDARB / LDAXR / LDAXRH / LDAXRB / LDXR / LDXRH / LDXRB / STLR / STLRH / STLRB
        // Encoding: [29:24] == 001000, o1 ([21]) == 0, size = [31:30] -> 1<<size bytes.
        if ((insn >> 24) & 0x3F) == 0b00_1000 {
            let size = (insn >> 30) & 0x3;
            let o2 = (insn >> 23) & 1;
            let is_load = ((insn >> 22) & 1) != 0;
            let o1 = (insn >> 21) & 1;
            let o0 = (insn >> 15) & 1;
            if o1 == 0 && ((o2 == 1 && o0 == 1) || (o2 == 0 && is_load)) {
                return Arm64Op::LoadStore {
                    is_load,
                    is_simd: false,
                    sign_extend: false,
                    sign_extend_64: false,
                    size_bytes: 1u8 << size,
                    rt,
                    rn,
                    offset: 0,
                    mode: MemIndexMode::UnsignedOffset,
                };
            }
        }

        // NEON LD1 / ST1 (multiple structures): [31]=0, [29:24]=001100
        if (insn >> 31) == 0 && ((insn >> 24) & 0x3F) == 0b00_1100 {
            let is_128 = ((insn >> 30) & 1) != 0;
            let is_load = ((insn >> 22) & 1) != 0;
            let post_inc = ((insn >> 23) & 1) != 0;
            let opcode = (insn >> 12) & 0xF;
            let count = match opcode {
                0b0111 => 1,
                0b1010 => 2,
                0b0110 => 3,
                0b0010 => 4,
                _ => 1,
            };
            return Arm64Op::NeonLdSt1 {
                is_load,
                vt: rt,
                rn,
                count,
                post_inc,
                is_128,
            };
        }

        // Load register (literal): [29:27]=011, [25:24]=00
        if ((insn >> 27) & 0x7) == 0b011 && ((insn >> 24) & 0x3) == 0b00 {
            let opc = (insn >> 30) & 0x3;
            let is_simd = ((insn >> 26) & 1) != 0;
            let off = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
            let (size_bytes, sign_extend) = if is_simd {
                match opc {
                    0 => (4, false),
                    1 => (8, false),
                    2 => (16, false),
                    _ => return Arm64Op::Unknown(insn),
                }
            } else {
                match opc {
                    0 => (4, false),
                    1 => (8, false),
                    2 => (4, true),
                    _ => return Arm64Op::Unknown(insn),
                }
            };
            return Arm64Op::LoadLiteral {
                rt,
                target: pc.wrapping_add(off as u64),
                size_bytes,
                sign_extend,
                is_simd,
            };
        }

        // Load/Store register pair (LDP / STP): [29:27] == 101
        if ((insn >> 27) & 0x7) == 0b101 {
            let opc = (insn >> 30) & 0x3;
            let is_simd = ((insn >> 26) & 1) != 0;
            let mode_bits = (insn >> 23) & 0x7;
            let is_load = ((insn >> 22) & 1) != 0;
            let rt2 = ((insn >> 10) & 0x1F) as u8;
            let imm7 = sign_extend(((insn >> 15) & 0x7F) as u64, 7);
            let (size_bytes, sign_ext) = if is_simd {
                match opc {
                    0 => (4u8, false),
                    1 => (8u8, false),
                    2 => (16u8, false),
                    _ => return Arm64Op::Unknown(insn),
                }
            } else {
                match opc {
                    0 => (4u8, false),
                    1 => (4u8, true),
                    2 => (8u8, false),
                    _ => return Arm64Op::Unknown(insn),
                }
            };
            let mode = match mode_bits {
                0b001 => MemIndexMode::PostIndex,
                0b010 | 0b000 => MemIndexMode::SignedUnscaled,
                0b011 => MemIndexMode::PreIndex,
                _ => return Arm64Op::Unknown(insn),
            };
            return Arm64Op::LoadStorePair {
                is_load,
                is_simd,
                sign_extend: sign_ext,
                size_bytes,
                rt,
                rt2,
                rn,
                offset: imm7 * (size_bytes as i64),
                mode,
            };
        }

        // Load/Store single register: [29:27] == 111
        if ((insn >> 27) & 0x7) == 0b111 {
            let size = (insn >> 30) & 0x3;
            let is_simd = ((insn >> 26) & 1) != 0;
            let opc = (insn >> 22) & 0x3;

            let (is_load, is_sign_ext, sign_extend_64, scale) = if is_simd {
                let is_q = (opc & 0b10) != 0 && size == 0;
                let sc = if is_q { 4u8 } else { size as u8 };
                let ld = (opc & 1) != 0;
                (ld, false, false, sc)
            } else {
                let sc = size as u8;
                match opc {
                    0 => (false, false, false, sc), // STR / STRB / STRH
                    1 => (true, false, false, sc),  // LDR / LDRB / LDRH
                    2 => (true, true, true, sc),    // LDRSB / LDRSH / LDRSW (64-bit)
                    3 => (true, true, false, sc),   // LDRSB / LDRSH (32-bit)
                    _ => unreachable!(),
                }
            };
            let size_bytes = 1u8 << scale;

            // Unsigned scaled immediate (bit 24 == 1)
            if ((insn >> 24) & 1) != 0 {
                let imm12 = ((insn >> 10) & 0xFFF) as i64;
                return Arm64Op::LoadStore {
                    is_load,
                    is_simd,
                    sign_extend: is_sign_ext,
                    sign_extend_64,
                    size_bytes,
                    rt,
                    rn,
                    offset: imm12 << scale,
                    mode: MemIndexMode::UnsignedOffset,
                };
            }
            // Register offset (bit 24 == 0, bit 21 == 1, [11:10] == 10)
            if ((insn >> 21) & 1) != 0 && ((insn >> 10) & 0x3) == 0b10 {
                let rm = ((insn >> 16) & 0x1F) as u8;
                let option = (insn >> 13) & 0x7;
                let s_bit = ((insn >> 12) & 1) != 0;
                return Arm64Op::LoadStore {
                    is_load,
                    is_simd,
                    sign_extend: is_sign_ext,
                    sign_extend_64,
                    size_bytes,
                    rt,
                    rn,
                    offset: 0,
                    mode: MemIndexMode::RegOffset {
                        rm,
                        extend: decode_extend(option),
                        shift: if s_bit { scale } else { 0 },
                    },
                };
            }
            // Signed unscaled / pre-index / post-index (bit 24 == 0, bit 21 == 0)
            if ((insn >> 21) & 1) == 0 {
                let imm9 = sign_extend(((insn >> 12) & 0x1FF) as u64, 9);
                let idx_bits = (insn >> 10) & 0x3;
                let mode = match idx_bits {
                    0b00 => MemIndexMode::SignedUnscaled,
                    0b01 => MemIndexMode::PostIndex,
                    0b11 => MemIndexMode::PreIndex,
                    _ => return Arm64Op::Unknown(insn),
                };
                return Arm64Op::LoadStore {
                    is_load,
                    is_simd,
                    sign_extend: is_sign_ext,
                    sign_extend_64,
                    size_bytes,
                    rt,
                    rn,
                    offset: imm9,
                    mode,
                };
            }
        }
    }

    // ---- 4. Data Processing - Register ((op0 & 0111) == 0101) ----
    if (op0 & 0b0111) == 0b0101 {
        let sf = ((insn >> 31) & 1) != 0;
        let rd = (insn & 0x1F) as u8;
        let rn = ((insn >> 5) & 0x1F) as u8;
        let rm = ((insn >> 16) & 0x1F) as u8;

        // Logical (shifted register): [28:24] == 01010
        if ((insn >> 24) & 0x1F) == 0b01010 {
            let opc = (insn >> 29) & 0x3;
            let shift = decode_shift((insn >> 22) & 0x3);
            let n_inv = ((insn >> 21) & 1) != 0;
            let amount = ((insn >> 10) & 0x3F) as u8;
            let op = match (opc, n_inv) {
                (0, false) => LogicOp::And,
                (0, true) => LogicOp::Bic,
                (1, false) => LogicOp::Orr,
                (1, true) => LogicOp::Orn,
                (2, false) => LogicOp::Eor,
                (2, true) => LogicOp::Eon,
                (3, false) => LogicOp::Ands,
                _ => LogicOp::Bics,
            };
            return Arm64Op::LogicReg {
                op,
                rd,
                rn,
                rm,
                shift,
                amount,
                is_64: sf,
            };
        }

        // Add/Sub (shifted or extended register): [28:24] == 01011
        if ((insn >> 24) & 0x1F) == 0b01011 {
            let is_sub = ((insn >> 30) & 1) != 0;
            let set_flags = ((insn >> 29) & 1) != 0;
            if ((insn >> 21) & 1) == 0 {
                let shift = decode_shift((insn >> 22) & 0x3);
                let amount = ((insn >> 10) & 0x3F) as u8;
                return Arm64Op::AddReg {
                    rd,
                    rn,
                    rm,
                    shift,
                    amount,
                    is_sub,
                    set_flags,
                    is_64: sf,
                };
            } else {
                let extend = decode_extend((insn >> 13) & 0x7);
                let amount = ((insn >> 10) & 0x7) as u8;
                return Arm64Op::AddExt {
                    rd,
                    rn,
                    rm,
                    extend,
                    amount,
                    is_sub,
                    set_flags,
                    is_64: sf,
                };
            }
        }

        // Add/Sub with carry: [28:21] == 11010000, [15:10] == 0
        if ((insn >> 21) & 0xFF) == 0b1101_0000 && ((insn >> 10) & 0x3F) == 0 {
            let is_sub = ((insn >> 30) & 1) != 0;
            let set_flags = ((insn >> 29) & 1) != 0;
            return Arm64Op::AdcSbc {
                rd,
                rn,
                rm,
                is_sub,
                set_flags,
                is_64: sf,
            };
        }

        // Conditional compare (CCMP / CCMN): [28:21] == 11010010, bit 29 == 1, bit 10 == 0, bit 4 == 0
        if ((insn >> 21) & 0xFF) == 0b1101_0010
            && ((insn >> 29) & 1) == 1
            && ((insn >> 10) & 1) == 0
            && ((insn >> 4) & 1) == 0
        {
            let is_sub = ((insn >> 30) & 1) != 0;
            let is_imm = ((insn >> 11) & 1) != 0;
            let cond = Arm64Cond::from_u32((insn >> 12) & 0xF);
            let nzcv = (insn & 0xF) as u8;
            return Arm64Op::CondCompare {
                is_sub,
                is_imm,
                rn,
                rm_or_imm5: rm,
                cond,
                nzcv,
                is_64: sf,
            };
        }

        // Conditional select: [28:21] == 11010100, bit 29 == 0
        if ((insn >> 21) & 0xFF) == 0b1101_0100 && ((insn >> 29) & 1) == 0 {
            let op_bit = (insn >> 30) & 1;
            let op2 = (insn >> 10) & 0x3;
            let cond = Arm64Cond::from_u32((insn >> 12) & 0xF);
            let op = match (op_bit, op2) {
                (0, 0) => CselOp::Csel,
                (0, 1) => CselOp::Csinc,
                (1, 0) => CselOp::Csinv,
                (1, 1) => CselOp::Csneg,
                _ => return Arm64Op::Unknown(insn),
            };
            return Arm64Op::CondSelect {
                op,
                rd,
                rn,
                rm,
                cond,
                is_64: sf,
            };
        }

        // ARMv8.3 Data-processing (1 source) PAC: PACIA/IB/DA/DB, AUTIA/IB/DA/DB, PACIZ*/AUTIZ*, XPACI/XPACD
        if sf && ((insn >> 21) & 0x3FF) == 0b10_1101_0110 && rm == 1 {
            let opcode = (insn >> 10) & 0x3F;
            if opcode <= 0x11 {
                return Arm64Op::PacOp {
                    rd,
                    is_strip: opcode == 0x10 || opcode == 0x11,
                };
            }
        }

        // Data-processing (1 source): [30:21] == 1011010110, [20:16] == 0
        if ((insn >> 21) & 0x3FF) == 0b10_1101_0110 && rm == 0 {
            let opcode = (insn >> 10) & 0x3F;
            let op = match opcode {
                0b00_0000 => UnaryBitOp::Rbit,
                0b00_0001 => UnaryBitOp::Rev16,
                0b00_0010 => {
                    if sf {
                        UnaryBitOp::Rev32
                    } else {
                        UnaryBitOp::Rev32
                    }
                }
                0b00_0011 => UnaryBitOp::Rev64,
                0b00_0100 => UnaryBitOp::Clz,
                0b00_0101 => UnaryBitOp::Cls,
                _ => return Arm64Op::Unknown(insn),
            };
            return Arm64Op::UnaryBit {
                op,
                rd,
                rn,
                is_64: sf,
            };
        }

        // Data-processing (2 source): [30:21] == 0011010110
        if ((insn >> 21) & 0x3FF) == 0b00_1101_0110 {
            let opcode = (insn >> 10) & 0x3F;
            return match opcode {
                0b00_0010 => Arm64Op::Div {
                    rd,
                    rn,
                    rm,
                    signed: false,
                    is_64: sf,
                },
                0b00_0011 => Arm64Op::Div {
                    rd,
                    rn,
                    rm,
                    signed: true,
                    is_64: sf,
                },
                0b00_1000 => Arm64Op::ShiftVar {
                    rd,
                    rn,
                    rm,
                    shift: ShiftType::Lsl,
                    is_64: sf,
                },
                0b00_1001 => Arm64Op::ShiftVar {
                    rd,
                    rn,
                    rm,
                    shift: ShiftType::Lsr,
                    is_64: sf,
                },
                0b00_1010 => Arm64Op::ShiftVar {
                    rd,
                    rn,
                    rm,
                    shift: ShiftType::Asr,
                    is_64: sf,
                },
                0b00_1011 => Arm64Op::ShiftVar {
                    rd,
                    rn,
                    rm,
                    shift: ShiftType::Ror,
                    is_64: sf,
                },
                _ => Arm64Op::Unknown(insn),
            };
        }

        // Data-processing (3 source): [28:24] == 11011
        if ((insn >> 24) & 0x1F) == 0b11011 && ((insn >> 29) & 0x3) == 0 {
            let op31 = (insn >> 21) & 0x7;
            let o0 = ((insn >> 15) & 1) != 0;
            let ra = ((insn >> 10) & 0x1F) as u8;
            return match (op31, o0) {
                (0b000, is_sub) => Arm64Op::Madd {
                    rd,
                    rn,
                    rm,
                    ra,
                    is_sub,
                    is_64: sf,
                },
                (0b001, is_sub) => Arm64Op::Mull {
                    rd,
                    rn,
                    rm,
                    ra,
                    signed: true,
                    is_sub,
                },
                (0b101, is_sub) => Arm64Op::Mull {
                    rd,
                    rn,
                    rm,
                    ra,
                    signed: false,
                    is_sub,
                },
                (0b010, false) => Arm64Op::Mulh {
                    rd,
                    rn,
                    rm,
                    signed: true,
                },
                (0b110, false) => Arm64Op::Mulh {
                    rd,
                    rn,
                    rm,
                    signed: false,
                },
                _ => Arm64Op::Unknown(insn),
            };
        }
    }

    // ---- 5. NEON & ARMv8 Crypto ((op0 & 0111) == 0111) ----
    if (op0 & 0b0111) == 0b0111 {
        let vd = (insn & 0x1F) as u8;
        let vn = ((insn >> 5) & 0x1F) as u8;
        let vm = ((insn >> 16) & 0x1F) as u8;

        // AES single-round crypto: 0x4E28_4800..0x4E28_7800
        if (insn & 0xFFFF_8C00) == 0x4E28_0800 {
            let opcode = (insn >> 12) & 0x1F;
            let cop = match opcode {
                0b00100 => Some(NeonCryptoOp::Aese),
                0b00101 => Some(NeonCryptoOp::Aesd),
                0b00110 => Some(NeonCryptoOp::Aesmc),
                0b00111 => Some(NeonCryptoOp::Aesimc),
                _ => None,
            };
            if let Some(op) = cop {
                return Arm64Op::NeonCrypto { op, vd, vn, vm: 0 };
            }
        }
        // EOR.16B / AND.16B / ORR.16B
        if (insn & 0xBFE0_FC00) == 0x2E20_1C00 {
            return Arm64Op::NeonCrypto {
                op: NeonCryptoOp::Eor16B,
                vd,
                vn,
                vm,
            };
        }
        if (insn & 0xBFE0_FC00) == 0x0E20_1C00 {
            return Arm64Op::NeonCrypto {
                op: NeonCryptoOp::And16B,
                vd,
                vn,
                vm,
            };
        }
        if (insn & 0xBFE0_FC00) == 0x0EA0_1C00 {
            return Arm64Op::NeonCrypto {
                op: NeonCryptoOp::Orr16B,
                vd,
                vn,
                vm,
            };
        }
        // MOVI Vd.8B / Vd.16B, #imm8 (including #0)
        if (insn & 0xBFF8_FC00) == 0x0F00_E400 {
            let abc = ((insn >> 16) & 0x7) as u8;
            let defgh = ((insn >> 5) & 0x1F) as u8;
            let imm8 = (abc << 5) | defgh;
            let is_128 = ((insn >> 30) & 1) != 0;
            return Arm64Op::NeonMovi16B { vd, imm8, is_128 };
        }
        // MOVI Vd.2D / Vd.4S, #0
        if (insn & 0xBFFF_FC00) == 0x2F00_E400 || (insn & 0xBFFF_FC00) == 0x0F00_0400 {
            return Arm64Op::NeonMoviZero { vd };
        }
        // DUP Vd.8B/16B, Wn
        if (insn & 0xBFFF_FC00) == 0x0E01_0C00 {
            return Arm64Op::NeonDupGpr {
                vd,
                rn: vn,
                elem_bytes: 1,
                is_128: ((insn >> 30) & 1) != 0,
            };
        }
        // DUP Vd.2D, Xn
        if (insn & 0xFFFF_FC00) == 0x4E08_0C00 {
            return Arm64Op::NeonDupGpr {
                vd,
                rn: vn,
                elem_bytes: 8,
                is_128: true,
            };
        }
        // ADD Vd.2D, Vn.2D, Vm.2D
        if (insn & 0xFFE0_FC00) == 0x4EE0_8400 {
            return Arm64Op::NeonAdd2D { vd, vn, vm };
        }
        // FMOV Dd/Sd <-> Xn/Wn
        if (insn & 0xFFFF_FC00) == 0x9E67_0000 {
            return Arm64Op::FmovGpr { rd: vd, rn: vn, to_gpr: false, is_64: true };
        }
        if (insn & 0xFFFF_FC00) == 0x9E66_0000 {
            return Arm64Op::FmovGpr { rd: vd, rn: vn, to_gpr: true, is_64: true };
        }
        if (insn & 0xFFFF_FC00) == 0x1E27_0000 {
            return Arm64Op::FmovGpr { rd: vd, rn: vn, to_gpr: false, is_64: false };
        }
        if (insn & 0xFFFF_FC00) == 0x1E26_0000 {
            return Arm64Op::FmovGpr { rd: vd, rn: vn, to_gpr: true, is_64: false };
        }
        // CNT Vd.8B/16B, Vn.8B/16B and UADDLV Hd, Vn.8B/16B (Clang popcount)
        if (insn & 0xBFFF_FC00) == 0x0E20_5800 {
            return Arm64Op::NeonPopcntStep { vd, vn, is_uaddlv: false };
        }
        if (insn & 0xBFFF_FC00) == 0x2E30_3800 {
            return Arm64Op::NeonPopcntStep { vd, vn, is_uaddlv: true };
        }
        // EXT Vd.8B/16B, Vn, Vm, #imm4
        if (insn & 0xBFE0_8400) == 0x2E00_0000 {
            let is_128 = ((insn >> 30) & 1) != 0;
            let imm4 = ((insn >> 11) & 0xF) as u8;
            if is_128 || imm4 < 8 {
                return Arm64Op::NeonExt { vd, vn, vm, imm4, is_128 };
            }
        }
        // TBL / TBX Vd.8B/16B, {Vn..}, Vm
        if (insn & 0xBFE0_8C00) == 0x0E00_0000 {
            let is_128 = ((insn >> 30) & 1) != 0;
            let len_regs = (((insn >> 13) & 0x3) + 1) as u8;
            let is_tbx = ((insn >> 12) & 1) != 0;
            return Arm64Op::NeonTbl { vd, vn, vm, len_regs, is_tbx, is_128 };
        }
        // NEON REV64 / REV32 / REV16
        if (insn & 0xBF3F_FC00) == 0x0E20_0800
            || (insn & 0xBF3F_FC00) == 0x2E20_0800
            || (insn & 0xBF3F_FC00) == 0x0E20_1800
        {
            let is_128 = ((insn >> 30) & 1) != 0;
            let size_enc = ((insn >> 22) & 0x3) as u8;
            let elem_bits = 8u8 << size_enc;
            let rev_bits = if (insn & 0xBF3F_FC00) == 0x0E20_1800 {
                16
            } else if (insn & 0xBF3F_FC00) == 0x2E20_0800 {
                32
            } else {
                64
            };
            if elem_bits < rev_bits {
                return Arm64Op::NeonRev { vd, vn, rev_bits, elem_bits, is_128 };
            }
        }
    }

    Arm64Op::Unknown(insn)
}

impl fmt::Display for Arm64Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}: {:?}", self.pc, self.op)
    }
}
