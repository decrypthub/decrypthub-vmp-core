//! Comprehensive Rust unit & integration tests for `dh_vmp_native`.

use std::sync::Arc;

use crate::backend::{CpuBackend, Unicorn2Backend};
use crate::decompiler::arm64_decode::{
    decode_arm64, decode_bitmask_immediate, Arm64Cond, Arm64Op, BranchRegKind, CselOp, LogicOp,
    NeonCryptoOp, ShiftType, UnaryBitOp,
};
use crate::decompiler::passes::{mod_inv_pow2, run_all_passes};
use crate::decompiler::specializer::{decompile_bytes, verify_bit_exact, DecompileConfig};
use crate::decompiler::ssa_ir::{BinOp, IrArena, SsaFunction};
use crate::memory::{LayeredMemory, SharedImage, PAGE_SIZE};
use crate::observer::{
    aes128_encrypt_block, aes128_expand_key, aes128_invert_key_schedule, decode_dhdb_binary,
    encode_dhdb_binary, fold_loops_generalized, run_l0_with_boundary, run_l1_with_boundary,
    run_l2_with_boundary, sm4_encrypt_block, sm4_expand_key, sm4_invert_key_schedule, sm4_l,
    sm4_l_inv, sm4_t, solve_pq_aes128_dfa, solve_sm4_dfa, BoundaryManager, EdgeEntry, FoldedToken,
    L1Config, L2Config, AES_SBOX, CALLBACK_CONTINUE, CALLBACK_STOP_OK, CALLBACK_UNHANDLED,
};
use crate::scheduler::{CooperativeScheduler, SigAction, ThreadState, SIGILL, SIGSEGV};
use crate::unicorn_ffi::{
    self, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_PROT_ALL, UC_PROT_READ,
    UC_PROT_WRITE,
};

fn pack_insns(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

#[test]
fn test_arm64_decoder_comprehensive() {
    // ADD X0, X1, #0x123
    let d = decode_arm64(0x1000, 0x9104_8C20);
    assert!(matches!(
        d.op,
        Arm64Op::AddImm {
            rd: 0,
            rn: 1,
            imm: 0x123,
            is_sub: false,
            set_flags: false,
            is_64: true
        }
    ));

    // SUBS X1, X1, #1
    let d = decode_arm64(0x1004, 0xF100_0421);
    assert!(matches!(
        d.op,
        Arm64Op::AddImm {
            rd: 1,
            rn: 1,
            imm: 1,
            is_sub: true,
            set_flags: true,
            is_64: true
        }
    ));

    // EOR X2, X0, X1, LSL #3
    let d = decode_arm64(0x1008, 0xCA01_0C02);
    assert!(matches!(
        d.op,
        Arm64Op::LogicReg {
            op: LogicOp::Eor,
            rd: 2,
            rn: 0,
            rm: 1,
            shift: ShiftType::Lsl,
            amount: 3,
            is_64: true
        }
    ));

    // MOVZ X0, #0x1337, LSL #16 -> 0xD2A266E0
    let d = decode_arm64(0x100C, 0xD2A2_66E0);
    assert!(matches!(
        d.op,
        Arm64Op::Movz {
            rd: 0,
            imm16: 0x1337,
            shift: 16,
            is_64: true
        }
    ));

    // MUL X0, X1, X2 (MADD X0, X1, X2, XZR) -> 0x9B027C20
    let d = decode_arm64(0x1010, 0x9B02_7C20);
    assert!(matches!(
        d.op,
        Arm64Op::Madd {
            rd: 0,
            rn: 1,
            rm: 2,
            ra: 31,
            is_sub: false,
            is_64: true
        }
    ));

    // ADRP X0, #0x2000 from PC=0x401008 -> page(0x401000) + 0x2000 = 0x403000
    // immlo=2 (bits 30:29), immhi=0 -> 0xD0000000
    let d = decode_arm64(0x40_1008, 0xD000_0000);
    assert!(matches!(
        d.op,
        Arm64Op::Adr {
            rd: 0,
            target: 0x40_3000,
            is_page: true
        }
    ));

    // CSEL X0, X1, X2, EQ -> 0x9A820020
    let d = decode_arm64(0x1014, 0x9A82_0020);
    assert!(matches!(
        d.op,
        Arm64Op::CondSelect {
            op: CselOp::Csel,
            rd: 0,
            rn: 1,
            rm: 2,
            cond: Arm64Cond::Eq,
            is_64: true
        }
    ));

    // RET -> 0xD65F03C0
    let d = decode_arm64(0x1018, 0xD65F_03C0);
    assert!(matches!(
        d.op,
        Arm64Op::BranchReg {
            rn: 30,
            kind: BranchRegKind::Ret
        }
    ));

    // REV X0, X1 -> 0xDAC00C20
    let d = decode_arm64(0x101C, 0xDAC0_0C20);
    assert!(matches!(
        d.op,
        Arm64Op::UnaryBit {
            op: UnaryBitOp::Rev64,
            rd: 0,
            rn: 1,
            is_64: true
        }
    ));

    // AESE V0.16B, V1.16B -> 0x4E284820
    let d = decode_arm64(0x1020, 0x4E28_4820);
    assert!(matches!(
        d.op,
        Arm64Op::NeonCrypto {
            op: NeonCryptoOp::Aese,
            vd: 0,
            vn: 1,
            ..
        }
    ));

    // AESMC V0.16B, V0.16B -> 0x4E286800
    let d = decode_arm64(0x1024, 0x4E28_6800);
    assert!(matches!(
        d.op,
        Arm64Op::NeonCrypto {
            op: NeonCryptoOp::Aesmc,
            vd: 0,
            vn: 0,
            ..
        }
    ));

    // EOR V2.16B, V0.16B, V1.16B -> 0x6E211C02
    let d = decode_arm64(0x1028, 0x6E21_1C02);
    assert!(matches!(
        d.op,
        Arm64Op::NeonCrypto {
            op: NeonCryptoOp::Eor16B,
            vd: 2,
            vn: 0,
            vm: 1
        }
    ));

    // Bitmask immediate: AND X0, X0, #0xFF (N=1, immr=0, imms=7)
    assert_eq!(decode_bitmask_immediate(1, 0, 7, true), Some(0xFF));
    // Alternating 0x5555_5555_5555_5555: N=0, imms=0b111100 (esize=2, s=0), immr=0
    assert_eq!(
        decode_bitmask_immediate(0, 0, 0b11_1100, true),
        Some(0x5555_5555_5555_5555)
    );

    // Tier-3 Clang-19 instructions: BTI c, CCMP/CCMN, ADC, MOVI, FMOV, CNT, UADDLV, UDF
    assert!(matches!(decode_arm64(0x1030, 0xD503_245F).op, Arm64Op::Nop)); // bti c
    assert!(matches!(decode_arm64(0x1034, 0x0000_0010).op, Arm64Op::Udf { imm16: 0x10 }));
    assert!(matches!(
        decode_arm64(0x1038, 0xFA41_0804).op,
        Arm64Op::CondCompare { is_sub: true, is_imm: true, rn: 0, rm_or_imm5: 1, nzcv: 4, is_64: true, .. }
    ));
    assert!(matches!(
        decode_arm64(0x103C, 0x9A02_0020).op,
        Arm64Op::AdcSbc { rd: 0, rn: 1, rm: 2, is_sub: false, set_flags: false, is_64: true }
    ));
    assert!(matches!(decode_arm64(0x1040, 0x6F00_E400).op, Arm64Op::NeonMoviZero { vd: 0 }));
    assert!(matches!(decode_arm64(0x1044, 0x9E67_0120).op, Arm64Op::FmovGpr { rd: 0, rn: 9, to_gpr: false, is_64: true }));
    assert!(matches!(decode_arm64(0x1048, 0x0E20_5800).op, Arm64Op::NeonPopcntStep { vd: 0, vn: 0, is_uaddlv: false }));
    assert!(matches!(decode_arm64(0x104C, 0x2E30_3800).op, Arm64Op::NeonPopcntStep { vd: 0, vn: 0, is_uaddlv: true }));
}

#[test]
fn test_arena_hash_consing_and_budget_cap() {
    let mut arena = IrArena::new(300);
    let x = arena.param(64, 0).unwrap();
    let y = arena.param(64, 1).unwrap();
    let a1 = arena.bin(64, BinOp::Add, x, y).unwrap();
    let a2 = arena.bin(64, BinOp::Add, x, y).unwrap();
    assert_eq!(a1, a2, "Hash-consing must deduplicate identical DAG nodes");

    // Exhaust hard node budget circuit breaker cleanly
    let mut hit_cap = false;
    let mut cur = x;
    for i in 1u64..1000 {
        let k = match arena.konst(64, i) {
            Ok(id) => id,
            Err(_) => {
                hit_cap = true;
                break;
            }
        };
        match arena.bin(64, BinOp::Xor, cur, k) {
            Ok(n) => cur = n,
            Err(_) => {
                hit_cap = true;
                break;
            }
        }
    }
    assert!(hit_cap, "IrArena hard budget cap must trigger cleanly");
    assert!(arena.len() <= 300);
}

#[test]
fn test_simba_linear_and_affine_polynomial_deobfuscation() {
    // Test 1: Linear MBA `(x ^ y) + 2 * (x & y)` -> `x + y`
    let mut arena = IrArena::default();
    let x = arena.param(64, 0).unwrap();
    let y = arena.param(64, 1).unwrap();
    let xor = arena.bin(64, BinOp::Xor, x, y).unwrap();
    let and = arena.bin(64, BinOp::And, x, y).unwrap();
    let two = arena.konst(64, 2).unwrap();
    let two_and = arena.bin(64, BinOp::Mul, and, two).unwrap();
    let mba_add = arena.bin(64, BinOp::Add, xor, two_and).unwrap();

    // Test 2: Wrap MBA in distributed invertible affine encoding `a_inv * (a * expr + b) - (a_inv * b)`!
    let a_val = 0x9E37_79B9_7F4A_7C15u64; // odd -> invertible mod 2^64
    let a_inv = mod_inv_pow2(a_val, 64).unwrap();
    assert_eq!(a_val.wrapping_mul(a_inv), 1);
    let b_val = 0x1234_5678_9ABC_DEF0u64;
    let ab_inv = a_inv.wrapping_mul(b_val);

    let ka = arena.konst(64, a_val).unwrap();
    let kb = arena.konst(64, b_val).unwrap();
    let kai = arena.konst(64, a_inv).unwrap();
    let kabi = arena.konst(64, ab_inv).unwrap();
    let enc1 = arena.bin(64, BinOp::Mul, mba_add, ka).unwrap();
    let enc2 = arena.bin(64, BinOp::Add, enc1, kb).unwrap();
    let dec1 = arena.bin(64, BinOp::Mul, enc2, kai).unwrap();
    let dec2 = arena.bin(64, BinOp::Sub, dec1, kabi).unwrap();

    let mut func = SsaFunction {
        name: "mba_affine_test".to_string(),
        entry_pc: 0x1000,
        param_count: 2,
        arena,
        blocks: Vec::new(),
        loops: Vec::new(),
        stores: Vec::new(),
        buffer_params: Vec::new(),
        summary_calls: Vec::new(),
        return_val: Some(dec2),
        structured: Vec::new(),
    };
    let stats = run_all_passes(&mut func).unwrap();
    assert!(
        stats.simba_linear_rewrites >= 1 && stats.simba_affine_poly_rewrites >= 1,
        "Expected both linear SiMBA and affine/poly cancellation, got {:?}",
        stats
    );
    let c = func.emit_c();
    assert!(
        c.contains("(arg0 + arg1)"),
        "Expected simplified `(arg0 + arg1)` in C output, got:\n{}",
        c
    );

    // Verify bit-exact equivalence across 20 random vectors
    let vr = verify_bit_exact(&func, 20, u64::MAX, |args| {
        Ok(args[0].wrapping_add(args[1]))
    });
    assert!(vr.bit_exact, "Bit-exact check failed: {:?}", vr);

    // Test 3: Real Tier-3 Rivest degree-2 permutation polynomial mod 2^32 with 6-step Hensel inverse!
    // P(x) = c0 + c1*x + 16*c2*x^2; P_inv(y): t = y - c0; u = c1_inv*t; 6x u = c1_inv*(t - 16*c2*u^2)
    let mut a2 = IrArena::default();
    let px = a2.param(32, 0).unwrap();
    let py = a2.param(32, 1).unwrap();
    let expr = a2.bin(32, BinOp::Add, px, py).unwrap();
    let c0_v: u32 = 0x1337_BEEF;
    let c1_v: u32 = 0x9E37_79B9; // odd
    let c1_inv_v: u32 = mod_inv_pow2(c1_v as u64, 32).unwrap() as u32;
    let c2_16_v: u32 = 0x0123_4567u32.wrapping_mul(16);
    let kc0 = a2.konst(32, c0_v as u64).unwrap();
    let kc1 = a2.konst(32, c1_v as u64).unwrap();
    let kc1i = a2.konst(32, c1_inv_v as u64).unwrap();
    let kc2 = a2.konst(32, c2_16_v as u64).unwrap();
    let e2 = a2.bin(32, BinOp::Mul, expr, expr).unwrap();
    let t_quad = a2.bin(32, BinOp::Mul, kc2, e2).unwrap();
    let t_lin = a2.bin(32, BinOp::Mul, kc1, expr).unwrap();
    let s1 = a2.bin(32, BinOp::Add, kc0, t_lin).unwrap();
    let y = a2.bin(32, BinOp::Add, s1, t_quad).unwrap();
    // 6-step Hensel inverse lifting
    let t = a2.bin(32, BinOp::Sub, y, kc0).unwrap();
    let mut u = a2.bin(32, BinOp::Mul, kc1i, t).unwrap();
    for _ in 0..6 {
        let u2 = a2.bin(32, BinOp::Mul, u, u).unwrap();
        let q = a2.bin(32, BinOp::Mul, kc2, u2).unwrap();
        let diff = a2.bin(32, BinOp::Sub, t, q).unwrap();
        u = a2.bin(32, BinOp::Mul, kc1i, diff).unwrap();
    }

    let mut f_qpp = SsaFunction {
        name: "hensel6_poly_inv_test".to_string(),
        entry_pc: 0x2000,
        param_count: 2,
        arena: a2,
        blocks: Vec::new(),
        loops: Vec::new(),
        stores: Vec::new(),
        buffer_params: Vec::new(),
        summary_calls: Vec::new(),
        return_val: Some(u),
        structured: Vec::new(),
    };
    let st2 = run_all_passes(&mut f_qpp).unwrap();
    assert!(st2.simba_affine_poly_rewrites >= 1, "Expected Hensel polynomial cancellation, got {:?}", st2);
    let c2 = f_qpp.emit_c();
    assert!(
        c2.contains("return (arg0 + arg1);"),
        "6-step Hensel P_inv(P(arg0+arg1)) must cancel directly to `return (arg0 + arg1);`, got:\n{}",
        c2
    );
    let vr2 = verify_bit_exact(&f_qpp, 20, 0xFFFF_FFFF, |args| {
        Ok((args[0] as u32).wrapping_add(args[1] as u32) as u64)
    });
    assert!(vr2.bit_exact, "Hensel 20-vec bit-exact failed: {:?}", vr2);
}

#[test]
fn test_specializer_mba_and_loop_widening_bit_exact() {
    // 1. ARM64 MBA-obfuscated add(x0, x1):
    //    eor x2, x0, x1          (0xCA010002)
    //    and x3, x0, x1          (0x8A010003)
    //    add x0, x2, x3, lsl #1  (0x8B030440)
    //    ret                     (0xD65F03C0)
    let mba_code = pack_insns(&[0xCA01_0002, 0x8A01_0003, 0x8B03_0440, 0xD65F_03C0]);
    let mut cfg = DecompileConfig::default();
    cfg.name = "deobf_mba_add".to_string();
    cfg.param_count = 2;
    cfg.verify_vectors = 20;
    let rep = decompile_bytes(&mba_code, 0x10_0000, cfg);
    assert!(rep.ok, "decompile failed: {:?}", rep.error);
    assert!(
        rep.c_code.contains("(arg0 + arg1)") || rep.c_code.contains("arg0 + arg1"),
        "Expected deobfuscated add, got:\n{}",
        rep.c_code
    );
    if let Some(v) = &rep.verify {
        assert!(v.bit_exact, "Unicorn 20-vector verification failed: {:?}", v);
        assert_eq!(v.vectors_passed, 20);
    }

    // 2. ARM64 Loop Widening test: sum_loop(x0=step, x1=count):
    //    mov x2, #0              (0xD2800002)
    //  loop (0x200004):
    //    add x2, x2, x0          (0x8B000042)
    //    subs x1, x1, #1         (0xF1000421)
    //    b.ne loop (-8)          (0x54FFFFC1)
    //    mov x0, x2              (0xAA0203E0)
    //    ret                     (0xD65F03C0)
    let loop_code = pack_insns(&[
        0xD280_0002, // mov x2, #0
        0x8B00_0042, // add x2, x2, x0
        0xF100_0421, // subs x1, x1, #1
        0x54FF_FFC1, // b.ne -8
        0xAA02_03E0, // mov x0, x2
        0xD65F_03C0, // ret
    ]);
    let mut lcfg = DecompileConfig::default();
    lcfg.name = "widened_mul_loop".to_string();
    lcfg.param_count = 2;
    lcfg.verify_vectors = 20;
    let lrep = decompile_bytes(&loop_code, 0x20_0000, lcfg);
    assert!(lrep.ok, "loop decompile failed: {:?}", lrep.error);
    assert!(
        lrep.loops_widened >= 1,
        "Expected loop widening to emit >= 1 Phi loop, got 0\nC:\n{}",
        lrep.c_code
    );
    assert!(
        lrep.c_code.contains("while ("),
        "Expected structured `while` loop in C output, got:\n{}",
        lrep.c_code
    );
    if let Some(v) = &lrep.verify {
        assert!(v.bit_exact, "Loop 20-vector bit-exact verification failed: {:?}", v);
        assert_eq!(v.vectors_passed, 20);
    }
}

#[test]
fn test_aes128_dfa_piret_quisquater_exact_key_recovery() {
    // FIPS-197 Appendix B test vector!
    let master_key: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let plaintext: [u8; 16] = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07,
        0x34,
    ];
    let expected_ct: [u8; 16] = [
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b,
        0x32,
    ];

    let clean_ct = aes128_encrypt_block(&plaintext, &master_key);
    assert_eq!(clean_ct, expected_ct);

    // Check key schedule inversion round-trip
    let rks = aes128_expand_key(&master_key);
    assert_eq!(aes128_invert_key_schedule(&rks[10]), master_key);

    // Simulate 2 single-byte faults per column entering Round 9 MixColumns (8 faults total -> ZERO plaintext needed!)
    let fault_encrypt = |fault_pos: usize, fault_xor: u8| -> [u8; 16] {
        let mut s = plaintext;
        for i in 0..16 {
            s[i] ^= rks[0][i];
        }
        for r in 1..=9 {
            for b in &mut s {
                *b = AES_SBOX[*b as usize];
            }
            // ShiftRows
            let t = s;
            s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
            s[2] = t[10]; s[10] = t[2]; s[6] = t[14]; s[14] = t[6];
            s[3] = t[15]; s[15] = t[11]; s[11] = t[7]; s[7] = t[3];
            // Inject fault right BEFORE Round 9 MixColumns!
            if r == 9 {
                s[fault_pos] ^= fault_xor;
            }
            // MixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                use crate::observer::aes_mul;
                s[i] = aes_mul(a0, 2) ^ aes_mul(a1, 3) ^ a2 ^ a3;
                s[i + 1] = a0 ^ aes_mul(a1, 2) ^ aes_mul(a2, 3) ^ a3;
                s[i + 2] = a0 ^ a1 ^ aes_mul(a2, 2) ^ aes_mul(a3, 3);
                s[i + 3] = aes_mul(a0, 3) ^ a1 ^ a2 ^ aes_mul(a3, 2);
            }
            for i in 0..16 {
                s[i] ^= rks[r][i];
            }
        }
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        let t = s;
        s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[10] = t[2]; s[6] = t[14]; s[14] = t[6];
        s[3] = t[15]; s[15] = t[11]; s[11] = t[7]; s[7] = t[3];
        for i in 0..16 {
            s[i] ^= rks[10][i];
        }
        s
    };

    let mut faulted_cts = Vec::new();
    for col in 0..4 {
        faulted_cts.push(fault_encrypt(col * 4, 0x01));
        faulted_cts.push(fault_encrypt(col * 4 + 1, 0xA5));
    }

    // Solve WITHOUT supplying plaintext (pure ciphertext-only Piret-Quisquater!)
    let res = solve_pq_aes128_dfa(&clean_ct, &faulted_cts, None);
    assert!(res.ok, "DFA failed: {:?}", res);
    assert_eq!(res.recovered_k10, Some(rks[10]));
    assert_eq!(res.recovered_k0, Some(master_key));
    assert_eq!(res.valid_faults_per_group, [2, 2, 2, 2]);
}

#[test]
fn test_dhdb_varint_and_generalized_loop_folding() {
    let pcs = vec![0x40_0000, 0x40_0004, 0x40_0010, 0x40_0100];
    let edges = vec![
        EdgeEntry { from_pc: 0x40_0004, to_pc: 0x40_0010, hits: 1000, first_seq: 1, last_seq: 5000 },
        EdgeEntry { from_pc: 0x40_0010, to_pc: 0x40_0004, hits: 999, first_seq: 2, last_seq: 4999 },
    ];
    let blob = encode_dhdb_binary(0x40_0000, &pcs, &edges);
    let (mb, dec_pcs, dec_edges) = decode_dhdb_binary(&blob).unwrap();
    assert_eq!(mb, 0x40_0000);
    assert_eq!(dec_pcs, pcs);
    assert_eq!(dec_edges.len(), 2);
    assert_eq!(dec_edges[0].hits, 1000);
    assert_eq!(dec_edges[1].last_seq, 4999);

    // Generalized loop folding with period = 512 (exceeds legacy 64 cap by 8x!)
    let period = 512usize;
    let pattern: Vec<u64> = (0..period).map(|i| 0x10_0000 + (i as u64) * 4).collect();
    let mut seq = Vec::new();
    seq.push(0x9999);
    for _ in 0..5 {
        seq.extend_from_slice(&pattern);
    }
    seq.push(0x8888);
    let folded = fold_loops_generalized(&seq, 4096);
    assert_eq!(folded.len(), 3);
    assert_eq!(folded[0], FoldedToken::Single(0x9999));
    assert_eq!(
        folded[1],
        FoldedToken::Loop {
            pattern,
            repeat: 5
        }
    );
    assert_eq!(folded[2], FoldedToken::Single(0x8888));
}

#[test]
fn test_cooperative_scheduler_futex_and_signal_dispatcher() {
    if unicorn_ffi::init_unicorn(None).is_err() {
        return; // Skip only if unicorn.dll not present in test env
    }
    let mut backend = Unicorn2Backend::new_arm64(true).unwrap();
    let mut memory = LayeredMemory::new(backend.api(), Arc::new(SharedImage::default()));
    memory.attach_unmapped_hook(&mut backend).unwrap();

    // Shared memory page at 0x30_0000: futex word at +0 = 0, result slot at +8 = 0
    memory
        .map_region(&mut backend, 0x30_0000, PAGE_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        .unwrap();
    // Code page at 0x10_0000
    let code_base = 0x10_0000u64;
    let sentinel = 0x7FFF_8000u64;
    memory
        .map_region(&mut backend, sentinel, PAGE_SIZE, UC_PROT_ALL)
        .unwrap();

    // Thread 0 (0x100000): waits on futex([x0=0x300000], FUTEX_WAIT=0, expected=0), then reads [x0+8] and returns it!
    //   mov x9, x0              (0xAA0003E9)
    //   mov x1, #0              (0xD2800001)  // FUTEX_WAIT
    //   mov x2, #0              (0xD2800002)  // expected = 0
    //   mov x8, #98             (0xD2800C48)  // SYS_futex
    //   svc #0                  (0xD4000001)
    //   ldr x0, [x9, #8]        (0xF9400520)
    //   ret                     (0xD65F03C0)
    let t0_code = pack_insns(&[
        0xAA00_03E9,
        0xD280_0001,
        0xD280_0002,
        0xD280_0C48,
        0xD400_0001,
        0xF940_0520,
        0xD65F_03C0,
    ]);

    // Thread 1 (0x100100): writes 0x4242 to [x0+8], writes 1 to [x0], wakes futex([x0], FUTEX_WAKE=1, 1), returns 77!
    //   mov x9, x0              (0xAA0003E9)
    //   movz x10, #0x4242       (0xD288484A)
    //   str x10, [x9, #8]       (0xF900052A)
    //   mov w11, #1             (0x5280002B)
    //   str w11, [x9]           (0xB900012B)
    //   mov x0, x9              (0xAA0903E0)
    //   mov x1, #1              (0xD2800021)  // FUTEX_WAKE
    //   mov x2, #1              (0xD2800022)  // wake 1
    //   mov x8, #98             (0xD2800C48)  // SYS_futex
    //   svc #0                  (0xD4000001)
    //   mov x0, #77             (0xD28009A0)
    //   ret                     (0xD65F03C0)
    let t1_code = pack_insns(&[
        0xAA00_03E9,
        0xD288_484A,
        0xF900_052A,
        0x5280_002B,
        0xB900_012B,
        0xAA09_03E0,
        0xD280_0021,
        0xD280_0022,
        0xD280_0C48,
        0xD400_0001,
        0xD280_09A0,
        0xD65F_03C0,
    ]);

    // Signal test thread (0x100200): executes UDF #0 (SIGILL) AND reads unmapped 0x99990000 (SIGSEGV)!
    // Handler at 0x100300 advances ucontext->uc_mcontext.pc += 4 and adds 0x100 to ucontext->regs[0]!
    //   mov x0, #0x37           (0xD28006E0)
    //   udf #0                  (0x00000000) -> SIGILL -> handler adds 0x100 to x0 & skips +4!
    //   movz x12, #0x9999, lsl #16 (0xD2B3332C)
    //   ldr x13, [x12]          (0xF940018D) -> SIGSEGV -> handler adds 0x100 to x0 & skips +4!
    //   ret                     (0xD65F03C0) -> returns 0x237!
    let t2_sig_code = pack_insns(&[
        0xD280_06E0,
        0x0000_0000,
        0xD2B3_332C,
        0xF940_018D,
        0xD65F_03C0,
    ]);

    // Signal handler (0x100300): void handler(int sig, siginfo_t *info, ucontext_t *uc)
    //   ldr x9, [x2, #440]      (0xF940DC49)  // uc->uc_mcontext.pc
    //   add x9, x9, #4          (0x91001129)
    //   str x9, [x2, #440]      (0xF900DC49)
    //   ldr x10, [x2, #184]     (0xF9405C4A)  // uc->uc_mcontext.regs[0]
    //   add x10, x10, #0x100    (0x9104014A)
    //   str x10, [x2, #184]     (0xF9005C4A)
    //   ret                     (0xD65F03C0)  // jumps to rt_sigreturn trampoline!
    let handler_code = pack_insns(&[
        0xF940_DC49,
        0x9100_1129,
        0xF900_DC49,
        0xF940_5C4A,
        0x9104_014A,
        0xF900_5C4A,
        0xD65F_03C0,
    ]);

    let mut page = vec![0u8; PAGE_SIZE as usize];
    page[0x000..0x000 + t0_code.len()].copy_from_slice(&t0_code);
    page[0x100..0x100 + t1_code.len()].copy_from_slice(&t1_code);
    page[0x200..0x200 + t2_sig_code.len()].copy_from_slice(&t2_sig_code);
    page[0x300..0x300 + handler_code.len()].copy_from_slice(&handler_code);
    memory
        .map_static_segment(&mut backend, code_base, PAGE_SIZE, UC_PROT_ALL, &page)
        .unwrap();

    // Map thread stacks
    let s0 = memory.mmap.mmap(&mut backend, 0, 0x10000, UC_PROT_READ | UC_PROT_WRITE, false).unwrap();
    let s1 = memory.mmap.mmap(&mut backend, 0, 0x10000, UC_PROT_READ | UC_PROT_WRITE, false).unwrap();
    let s2 = memory.mmap.mmap(&mut backend, 0, 0x10000, UC_PROT_READ | UC_PROT_WRITE, false).unwrap();

    let mut sched = CooperativeScheduler::new(1000);
    sched.signals.register_handler(SIGILL, SigAction { handler: code_base + 0x300, flags: 4, restorer: 0, mask: 0 });
    sched.signals.register_handler(SIGSEGV, SigAction { handler: code_base + 0x300, flags: 4, restorer: 0, mask: 0 });

    sched.spawn_thread(&mut backend, code_base + 0x000, 0x30_0000, s0, 0x10000, 0x7000_0000, sentinel).unwrap();
    sched.spawn_thread(&mut backend, code_base + 0x100, 0x30_0000, s1, 0x10000, 0x7000_1000, sentinel).unwrap();
    sched.spawn_thread(&mut backend, code_base + 0x200, 0, s2, 0x10000, 0x7000_2000, sentinel).unwrap();

    let rep = sched.run_until_done(&mut backend, &mut memory, 100_000).unwrap();
    assert!(rep.completed && !rep.deadlocked, "Scheduler report: {:?}", rep);
    assert_eq!(rep.signals_delivered, 2, "Expected SIGILL + SIGSEGV delivery: {:?}", rep);
    assert_eq!(rep.thread_results[0].1, ThreadState::Exited(0x4242));
    assert_eq!(rep.thread_results[1].1, ThreadState::Exited(77));
    assert_eq!(rep.thread_results[2].1, ThreadState::Exited(0x237));
}

#[test]
fn test_layered_memory_cow_checkpoint_and_demand_paging() {
    if unicorn_ffi::init_unicorn(None).is_err() {
        return;
    }
    let mut backend = Unicorn2Backend::new_arm64(true).unwrap();
    let mut memory = LayeredMemory::new(backend.api(), Arc::new(SharedImage::default()));
    memory.attach_unmapped_hook(&mut backend).unwrap();

    // Demand pager serving BOTH FETCH_UNMAPPED code at 0x55_0000 AND READ_UNMAPPED data at 0x66_0000!
    // Code at 0x55_0000:
    //   ldr x0, [x1]    (0xF9400020)
    //   add x0, x0, #1  (0x91000400)
    //   str x0, [x1]    (0xF9000020)
    //   ret             (0xD65F03C0)
    let lazy_code = pack_insns(&[0xF940_0020, 0x9100_0400, 0xF900_0020, 0xD65F_03C0]);
    memory.set_rust_page_fetcher(0, move |page_va, out| {
        if page_va == 0x55_0000 {
            out[..lazy_code.len()].copy_from_slice(&lazy_code);
            Some(UC_PROT_ALL)
        } else if page_va == 0x66_0000 {
            out[0..8].copy_from_slice(&0x100u64.to_le_bytes());
            Some(UC_PROT_READ | UC_PROT_WRITE)
        } else {
            None
        }
    });

    let sentinel = 0x7FFF_8000u64;
    memory.map_region(&mut backend, sentinel, PAGE_SIZE, UC_PROT_ALL).unwrap();
    memory.map_region(&mut backend, 0x7F00_0000, 0x10000, UC_PROT_READ | UC_PROT_WRITE).unwrap();
    backend.reg_write_u64(UC_ARM64_REG_SP, 0x7F00_F000).unwrap();
    backend.reg_write_u64(UC_ARM64_REG_X30, sentinel).unwrap();
    backend.reg_write_u64(unicorn_ffi::arm64_x_reg(1), 0x66_0000).unwrap();

    // First call triggers FETCH_UNMAPPED (0x55_0000) + READ_UNMAPPED (0x66_0000)!
    backend.emu_start(0x55_0000, sentinel, 0, 100).unwrap();
    assert_eq!(backend.reg_read_u64(UC_ARM64_REG_X0).unwrap(), 0x101);
    let (fetches, _hits, _cached, _budget) = memory.demand_stats();
    assert_eq!(fetches, 2);

    // Capture sparse COW checkpoint, mutate memory + mmap a new region, then restore in < 5ms!
    let (cp_id, _dirty_cnt) = memory.capture_checkpoint(&mut backend).unwrap();
    let dyn_buf = memory.mmap.mmap(&mut backend, 0, 0x4000, UC_PROT_READ | UC_PROT_WRITE, false).unwrap();
    memory.mem_write(&mut backend, dyn_buf, &[0xAA; 64]).unwrap();
    backend.reg_write_u64(UC_ARM64_REG_X30, sentinel).unwrap();
    backend.emu_start(0x55_0000, sentinel, 0, 100).unwrap();
    assert_eq!(backend.reg_read_u64(UC_ARM64_REG_X0).unwrap(), 0x102);

    let rstats = memory.restore_checkpoint(&mut backend, cp_id).unwrap();
    assert!(rstats.elapsed_ms < 50.0, "restore took {} ms", rstats.elapsed_ms);
    assert_eq!(backend.reg_read_u64(UC_ARM64_REG_X0).unwrap(), 0x101);
    assert_eq!(backend.mem_read_u64(0x66_0000).unwrap(), 0x101);
    assert_eq!(rstats.regions_unmapped, 1, "post-checkpoint mmap must be unmapped on restore");
}

#[test]
fn test_sm4_128_dfa_exact_key_recovery() {
    // Verify exact L^-1(L(x)) == x over all 32 GF(2) basis vectors
    for i in 0..32 {
        let basis = 1u32 << i;
        assert_eq!(sm4_l_inv(sm4_l(basis)), basis);
        assert_eq!(sm4_l(sm4_l_inv(basis)), basis);
    }

    // GB/T 32907-2016 Appendix A test vector
    let mk: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let pt = mk;
    let expected_ct: [u8; 16] = [
        0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e, 0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42,
        0x46,
    ];
    let clean_ct = sm4_encrypt_block(&pt, &mk);
    assert_eq!(clean_ct, expected_ct);

    let rks = sm4_expand_key(&mk);
    assert_eq!(sm4_invert_key_schedule(&[rks[28], rks[29], rks[30], rks[31]]), mk);

    // Helper: inject fault XOR `fault_word` into `X[fault_idx]` right after round `fault_idx - 4`!
    let fault_sm4 = |fault_idx: usize, fault_word: u32| -> [u8; 16] {
        let mut x = [0u32; 36];
        for i in 0..4 {
            x[i] = u32::from_be_bytes(pt[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 0..32 {
            x[i + 4] = x[i] ^ sm4_t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rks[i]);
            if i + 4 == fault_idx {
                x[i + 4] ^= fault_word;
            }
        }
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&x[35].to_be_bytes());
        out[4..8].copy_from_slice(&x[34].to_be_bytes());
        out[8..12].copy_from_slice(&x[33].to_be_bytes());
        out[12..16].copy_from_slice(&x[32].to_be_bytes());
        out
    };

    // 1. Single-byte faults across X34, X33, X32, X31 (2 faults per byte -> pure ciphertext-only!)
    let mut single_byte_faults = Vec::new();
    for fidx in [34usize, 33, 32, 31] {
        for byte_pos in 0..4 {
            single_byte_faults.push(fault_sm4(fidx, 0x01u32 << (byte_pos * 8)));
            single_byte_faults.push(fault_sm4(fidx, 0xA5u32 << (byte_pos * 8)));
        }
    }
    let res_sb = solve_sm4_dfa(&clean_ct, &single_byte_faults, None);
    assert!(res_sb.ok, "SM4 single-byte ciphertext-only DFA failed: {:?}", res_sb);
    assert_eq!(res_sb.recovered_mk, Some(mk));
    assert_eq!(res_sb.recovered_rks_28_31, Some([rks[28], rks[29], rks[30], rks[31]]));
    assert_eq!(res_sb.valid_faults_per_round, [8, 8, 8, 8]);

    // 2. Full-word faults (only 3 faults per round = 12 faults total!) + noise + known_pt verify
    let mut word_faults = Vec::new();
    for fidx in [34usize, 33, 32, 31] {
        word_faults.push(fault_sm4(fidx, 0x0102_0408));
        word_faults.push(fault_sm4(fidx, 0xA55A_3CC3));
        word_faults.push(fault_sm4(fidx, 0x5A3C_C3A5));
    }
    // Inject spurious fault on X25 to verify noise tolerance
    word_faults.push(fault_sm4(25, 0x1122_3344));
    let res_w = solve_sm4_dfa(&clean_ct, &word_faults, Some(&pt));
    assert!(res_w.ok, "SM4 word-fault DFA failed: {:?}", res_w);
    assert!(res_w.verified_with_plaintext);
    assert_eq!(res_w.recovered_mk, Some(mk));
}

#[test]
fn test_boundary_syscall_and_stub_callbacks_across_l0_l1_l2() {
    if unicorn_ffi::init_unicorn(None).is_err() {
        return;
    }
    use std::os::raw::{c_int, c_void};

    struct CbCounters {
        seen_imms: Vec<u32>,
        stub_pcs: Vec<u64>,
        helper_va: u64,
    }

    extern "C" fn test_syscall_cb(
        ud: *mut c_void,
        _sid: u64,
        intno: u32,
        svc_imm: u32,
        regs_ptr: *mut u64,
    ) -> c_int {
        let c = unsafe { &mut *(ud as *mut CbCounters) };
        let regs = unsafe { std::slice::from_raw_parts_mut(regs_ptr, 35) };
        assert_eq!(intno, 2);
        c.seen_imms.push(svc_imm);
        if regs[8] == 999 {
            return CALLBACK_UNHANDLED;
        }
        if regs[8] == 888 {
            regs[0] = 0x7777;
            return CALLBACK_STOP_OK;
        }
        // Return x0 = x0 + svc_imm + 10
        regs[0] = regs[0].wrapping_add(svc_imm as u64 + 10);
        CALLBACK_CONTINUE
    }

    extern "C" fn test_stub_cb(
        ud: *mut c_void,
        _sid: u64,
        pc: u64,
        regs_ptr: *mut u64,
    ) -> c_int {
        let c = unsafe { &mut *(ud as *mut CbCounters) };
        let regs = unsafe { std::slice::from_raw_parts_mut(regs_ptr, 35) };
        c.stub_pcs.push(pc);
        match pc & 0xFF {
            0x00 => {
                // Fast RET-slot stub: add 100 to x0 and set pc = lr
                regs[0] = regs[0].wrapping_add(100);
                regs[32] = regs[30];
                CALLBACK_CONTINUE
            }
            0x10 => {
                // Non-RET (NOP) slot stub: add 200 to x0 and set pc = lr
                regs[0] = regs[0].wrapping_add(200);
                regs[32] = regs[30];
                CALLBACK_CONTINUE
            }
            0x20 => {
                // Trampoline jump (`pc = helper_va != lr`, e.g. pthread_once init_routine)
                regs[32] = c.helper_va;
                CALLBACK_CONTINUE
            }
            _ => CALLBACK_UNHANDLED,
        }
    }

    let mut backend = Unicorn2Backend::new_arm64(true).unwrap();
    let mut memory = LayeredMemory::new(backend.api(), Arc::new(SharedImage::default()));
    memory.attach_unmapped_hook(&mut backend).unwrap();
    let mut boundary = BoundaryManager::new(backend.api());

    let code_va = 0x10_0000u64;
    let helper_va = 0x10_0100u64;
    let stub_va = 0x6_0000_0000u64;
    let sentinel = 0x7FFF_8000u64;

    // Main program at 0x100000:
    //   mov x0, #1                (0xD2800020)
    //   mov x8, #1                (0xD2800028)
    //   svc #0                    (0xD4000001) -> x0 = 1 + 0 + 10 = 11
    //   svc #0x80                 (0xD4001001) -> x0 = 11 + 128 + 10 = 149
    //   movz x9, #0x6, lsl #32    (0xD2C000C9) -> 0x6_0000_0000 (RET slot!)
    //   blr x9                    (0xD63F0120) -> x0 = 149 + 100 = 249
    //   add x9, x9, #0x10         (0x91004129) -> 0x6_0000_0010 (NOP slot!)
    //   blr x9                    (0xD63F0120) -> x0 = 249 + 200 = 449
    //   add x9, x9, #0x10         (0x91004129) -> 0x6_0000_0020 (trampoline -> helper_va!)
    //   blr x9                    (0xD63F0120) -> helper adds 500 -> x0 = 949
    //   b sentinel? No, restore LR via stack! Use x19 to save LR.
    let main_code = pack_insns(&[
        0xAA1E_03F3, // mov x19, x30
        0xD280_0020, // mov x0, #1
        0xD280_0028, // mov x8, #1
        0xD400_0001, // svc #0
        0xD400_1001, // svc #0x80
        0xD2C0_00C9, // movz x9, #6, lsl #32
        0xD63F_0120, // blr x9  (stub + 0x00: RET slot)
        0x9100_4129, // add x9, x9, #0x10
        0xD63F_0120, // blr x9  (stub + 0x10: NOP slot)
        0x9100_4129, // add x9, x9, #0x10
        0xD63F_0120, // blr x9  (stub + 0x20: trampoline -> helper_va)
        0xD65F_0260, // ret x19
    ]);
    // Helper at 0x100100: add x0, x0, #500 ; ret
    let helper_code = pack_insns(&[
        0x9107_D000, // add x0, x0, #500
        0xD65F_03C0, // ret
    ]);
    let mut code_page = vec![0u8; PAGE_SIZE as usize];
    code_page[0..main_code.len()].copy_from_slice(&main_code);
    code_page[0x100..0x100 + helper_code.len()].copy_from_slice(&helper_code);
    memory
        .map_static_segment(&mut backend, code_va, PAGE_SIZE, UC_PROT_ALL, &code_page)
        .unwrap();

    // Stub page at 0x6_0000_0000: slot 0x00 has RET, slot 0x10 has NOP, slot 0x20 has NOP
    let mut stub_page = vec![0u8; PAGE_SIZE as usize];
    stub_page[0x00..0x04].copy_from_slice(&0xD65F_03C0u32.to_le_bytes()); // RET
    stub_page[0x10..0x14].copy_from_slice(&0xD503_201Fu32.to_le_bytes()); // NOP
    stub_page[0x20..0x24].copy_from_slice(&0xD503_201Fu32.to_le_bytes()); // NOP
    memory
        .map_static_segment(&mut backend, stub_va, PAGE_SIZE, UC_PROT_ALL, &stub_page)
        .unwrap();
    memory.map_region(&mut backend, sentinel, PAGE_SIZE, UC_PROT_ALL).unwrap();

    let mut counters = Box::new(CbCounters {
        seen_imms: Vec::new(),
        stub_pcs: Vec::new(),
        helper_va,
    });
    let ud = counters.as_mut() as *mut CbCounters as *mut c_void;
    boundary.set_syscall_callback(&mut backend, Some(test_syscall_cb), ud).unwrap();
    boundary
        .set_stub_callback(&mut backend, stub_va, stub_va + 0xFFF, Some(test_stub_cb), ud)
        .unwrap();

    // 1. Verify in L0
    backend.reg_write_u64(UC_ARM64_REG_X30, sentinel).unwrap();
    boundary.begin_run(1, &mut memory, sentinel);
    let r0 = run_l0_with_boundary(&mut backend, Some(&mut boundary), code_va, sentinel, 0, 0);
    let _ = boundary.end_run();
    assert!(r0.ok, "L0 boundary failed: {:?}", r0);
    assert_eq!(r0.return_x0, 949);
    assert_eq!(r0.syscall_callbacks_invoked, 2);
    assert_eq!(r0.stub_callbacks_invoked, 3);
    assert_eq!(counters.seen_imms, vec![0, 0x80]);
    assert_eq!(counters.stub_pcs, vec![stub_va, stub_va + 0x10, stub_va + 0x20]);

    // 2. Verify in L1
    counters.seen_imms.clear();
    counters.stub_pcs.clear();
    backend.reg_write_u64(UC_ARM64_REG_X30, sentinel).unwrap();
    boundary.begin_run(1, &mut memory, sentinel);
    let l1_cfg = L1Config { entry: code_va, until: sentinel, ..L1Config::default() };
    let r1 = run_l1_with_boundary(&mut backend, Some(&mut boundary), &l1_cfg).unwrap();
    let _ = boundary.end_run();
    assert!(r1.ok, "L1 boundary failed: {:?}", r1);
    assert_eq!(r1.return_x0, 949);
    assert_eq!(r1.syscall_callbacks_invoked, 2);
    assert_eq!(r1.stub_callbacks_invoked, 3);

    // 3. Verify in L2
    backend.reg_write_u64(UC_ARM64_REG_X30, sentinel).unwrap();
    boundary.begin_run(1, &mut memory, sentinel);
    let l2_cfg = L2Config { entry: code_va, until: sentinel, ..L2Config::default() };
    let r2 = run_l2_with_boundary(&mut backend, Some(&mut boundary), &l2_cfg).unwrap();
    let _ = boundary.end_run();
    assert!(r2.ok, "L2 boundary failed: {:?}", r2);
    assert_eq!(r2.return_x0, 949);
    assert_eq!(r2.syscall_callbacks_invoked, 2);
    assert_eq!(r2.stub_callbacks_invoked, 3);

    boundary.detach(&mut backend);
}
