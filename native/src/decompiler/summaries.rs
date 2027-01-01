//! Libc & Standard Cryptographic Primitive Function Summaries for the ARM64 SSA Decompiler.
//!
//! Recognizes standard library routines (`memcpy`, `memmove`, `memset`, `strlen`, `strcmp`) and
//! unmodified cryptographic/encoding primitives (`SHA-256`, `MD5`, `SM3`, `HMAC-SHA256`, `CRC32`,
//! `Base64`, `AES-128`, `SM4`) by symbol name or conservative stripped-binary constant
//! fingerprinting, folds them into high-level SSA summary calls instead of exploding thousands
//! of bitwise IR nodes, and provides exact reference implementations for the built-in SSA
//! interpreter, standalone Python emitter & 20-vector Bit-Exact Verifier.

use std::collections::HashMap;

use crate::decompiler::arm64_decode::{decode_arm64, Arm64Op};
use crate::memory::SharedImage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SummaryKind {
    Memcpy,
    Memmove,
    Memset,
    Strlen,
    Strcmp,
    Sha256OneShot,
    Md5OneShot,
    Sm3OneShot,
    HmacSha256OneShot,
    Crc32OneShot,
    Base64Encode,
    Aes128Block,
    Sm4Block,
}

impl SummaryKind {
    pub fn c_name(self) -> &'static str {
        match self {
            SummaryKind::Memcpy => "memcpy",
            SummaryKind::Memmove => "memmove",
            SummaryKind::Memset => "memset",
            SummaryKind::Strlen => "strlen",
            SummaryKind::Strcmp => "strcmp",
            SummaryKind::Sha256OneShot => "dh_sha256",
            SummaryKind::Md5OneShot => "dh_md5",
            SummaryKind::Sm3OneShot => "dh_sm3",
            SummaryKind::HmacSha256OneShot => "dh_hmac_sha256",
            SummaryKind::Crc32OneShot => "dh_crc32",
            SummaryKind::Base64Encode => "dh_base64_encode",
            SummaryKind::Aes128Block => "dh_aes128_encrypt_block",
            SummaryKind::Sm4Block => "dh_sm4_encrypt_block",
        }
    }

    pub fn from_c_name(name: &str) -> Option<Self> {
        match name {
            "dh_sha256" => Some(SummaryKind::Sha256OneShot),
            "dh_md5" => Some(SummaryKind::Md5OneShot),
            "dh_sm3" => Some(SummaryKind::Sm3OneShot),
            "dh_hmac_sha256" => Some(SummaryKind::HmacSha256OneShot),
            "dh_crc32" => Some(SummaryKind::Crc32OneShot),
            "dh_base64_encode" => Some(SummaryKind::Base64Encode),
            "dh_aes128_encrypt_block" => Some(SummaryKind::Aes128Block),
            "dh_sm4_encrypt_block" => Some(SummaryKind::Sm4Block),
            _ => None,
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            SummaryKind::Sha256OneShot
            | SummaryKind::Sm3OneShot
            | SummaryKind::HmacSha256OneShot => 32,
            SummaryKind::Md5OneShot | SummaryKind::Aes128Block | SummaryKind::Sm4Block => 16,
            SummaryKind::Crc32OneShot => 4,
            _ => 0,
        }
    }
}

/// Match a callee PC against known ELF/Mach-O symbol names.
pub fn match_symbol_summary(
    known_symbols: &HashMap<u64, String>,
    target_pc: u64,
) -> Option<SummaryKind> {
    let raw_name = known_symbols.get(&target_pc)?;
    let name = raw_name.trim_start_matches('_').to_ascii_lowercase();
    match name.as_str() {
        "memcpy" | "memcpy_chk" | "aeabi_memcpy" => Some(SummaryKind::Memcpy),
        "memmove" | "memmove_chk" => Some(SummaryKind::Memmove),
        "memset" | "memset_chk" => Some(SummaryKind::Memset),
        "strlen" | "strlen_chk" => Some(SummaryKind::Strlen),
        "strcmp" => Some(SummaryKind::Strcmp),
        "sha256" | "sha256_oneshot" | "dh_sha256" | "cc_sha256" => Some(SummaryKind::Sha256OneShot),
        "md5" | "md5_oneshot" | "dh_md5" | "cc_md5" => Some(SummaryKind::Md5OneShot),
        "sm3" | "sm3_oneshot" | "dh_sm3" | "sm3_hash" => Some(SummaryKind::Sm3OneShot),
        "hmac_sha256" | "dh_hmac_sha256" | "hmac_sha256_oneshot" => {
            Some(SummaryKind::HmacSha256OneShot)
        }
        "dh_crc32" | "crc32_oneshot" | "crc32_ieee" => Some(SummaryKind::Crc32OneShot),
        "base64_encode" | "dh_base64_encode" | "b64_encode" => Some(SummaryKind::Base64Encode),
        "aes128_encrypt_block" | "aes_encrypt_block" | "dh_aes128_encrypt_block" => {
            Some(SummaryKind::Aes128Block)
        }
        "sm4_encrypt_block" | "dh_sm4_encrypt_block" => Some(SummaryKind::Sm4Block),
        _ => None,
    }
}

const SHA256_K_PREFIX: [u32; 4] = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5];
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SM3_IV: [u32; 8] = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
];
const B64_STD_PREFIX: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
const AES_SBOX_PREFIX: [u8; 8] = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5];
const SM4_SBOX_PREFIX: [u8; 8] = [0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7];

fn read_u32_le(img: &SharedImage, va: u64) -> Option<u32> {
    let b = img.read_bytes(va, 4)?;
    Some(u32::from_le_bytes(b[0..4].try_into().ok()?))
}

fn check_sha256_table_at(img: &SharedImage, base: u64) -> bool {
    for off in [0u64, 4, 8, 16, 32] {
        if let Some(b) = img.read_bytes(base.wrapping_add(off), 16) {
            let w0 = u32::from_le_bytes(b[0..4].try_into().unwrap());
            let w1 = u32::from_le_bytes(b[4..8].try_into().unwrap());
            let w2 = u32::from_le_bytes(b[8..12].try_into().unwrap());
            let w3 = u32::from_le_bytes(b[12..16].try_into().unwrap());
            if [w0, w1, w2, w3] == SHA256_K_PREFIX {
                return true;
            }
        }
    }
    false
}

fn check_b64_table_at(img: &SharedImage, base: u64) -> bool {
    if let Some(b) = img.read_bytes(base, 64) {
        return b.starts_with(B64_STD_PREFIX)
            && b[52..64] == *b"0123456789+/";
    }
    false
}

/// Conservative stripped-binary callee detector for standard unmodified crypto/encoding helpers.
/// Never misclassifies modified tables: requires exact standard FIPS/RFC/GB constants.
pub fn detect_stripped_callee_summary(
    img: &SharedImage,
    target_pc: u64,
    known_symbols: &HashMap<u64, String>,
) -> Option<SummaryKind> {
    if let Some(sym_hit) = match_symbol_summary(known_symbols, target_pc) {
        return Some(sym_hit);
    }
    let mut page_regs: HashMap<u8, u64> = HashMap::new();
    let mut saw_sha256_iv_imm = 0u32;
    let mut saw_sha256_k = false;
    let mut saw_md5_iv_imm = 0u32;
    let mut saw_sm3_iv_imm = 0u32;
    let mut saw_sm3_t_imm = 0u32;
    let mut saw_b64_table = false;
    let mut saw_aes_sbox = false;
    let mut saw_sm4_sbox = false;

    for i in 0..280u64 {
        let pc = target_pc.wrapping_add(i * 4);
        let Some(raw) = read_u32_le(img, pc) else {
            break;
        };
        let dec = decode_arm64(pc, raw);
        match dec.op {
            Arm64Op::Adr { rd, target, .. } => {
                page_regs.insert(rd, target);
                if check_sha256_table_at(img, target) {
                    saw_sha256_k = true;
                }
                if check_b64_table_at(img, target) {
                    saw_b64_table = true;
                }
                if let Some(b) = img.read_bytes(target, 8) {
                    if b == AES_SBOX_PREFIX {
                        saw_aes_sbox = true;
                    } else if b == SM4_SBOX_PREFIX {
                        saw_sm4_sbox = true;
                    }
                }
            }
            Arm64Op::LoadStore {
                is_load: true,
                rn,
                offset,
                ..
            } => {
                if let Some(&pg) = page_regs.get(&rn) {
                    let addr = (pg as i64).wrapping_add(offset) as u64;
                    if let Some(b) = img.read_bytes(addr, 16) {
                        let w0 = u32::from_le_bytes(b[0..4].try_into().unwrap());
                        let w1 = u32::from_le_bytes(b[4..8].try_into().unwrap());
                        let w2 = u32::from_le_bytes(b[8..12].try_into().unwrap());
                        let w3 = u32::from_le_bytes(b[12..16].try_into().unwrap());
                        if [w0, w1, w2, w3] == SHA256_K_PREFIX {
                            saw_sha256_k = true;
                        }
                        if [w0, w1, w2, w3] == [SM3_IV[0], SM3_IV[1], SM3_IV[2], SM3_IV[3]]
                            || [w0, w1, w2, w3] == [SM3_IV[4], SM3_IV[5], SM3_IV[6], SM3_IV[7]]
                        {
                            saw_sm3_iv_imm += 8;
                        }
                        if [w0, w1, w2, w3] == [SHA256_IV[0], SHA256_IV[1], SHA256_IV[2], SHA256_IV[3]] {
                            saw_sha256_iv_imm += 8;
                        }
                    }
                }
            }
            Arm64Op::AddImm {
                rd,
                rn,
                imm,
                is_sub: false,
                ..
            } => {
                if let Some(&pg) = page_regs.get(&rn) {
                    let addr = pg.wrapping_add(imm);
                    page_regs.insert(rd, addr);
                    if check_sha256_table_at(img, addr) {
                        saw_sha256_k = true;
                    }
                    if check_b64_table_at(img, addr) {
                        saw_b64_table = true;
                    }
                    if let Some(b) = img.read_bytes(addr, 8) {
                        if b == AES_SBOX_PREFIX {
                            saw_aes_sbox = true;
                        } else if b == SM4_SBOX_PREFIX {
                            saw_sm4_sbox = true;
                        }
                    }
                }
            }
            Arm64Op::Movz { imm16, .. } | Arm64Op::Movk { imm16, .. } => {
                if matches!(imm16, 0x6a09 | 0xe667 | 0xbb67 | 0xae85 | 0x3c6e | 0xf372) {
                    saw_sha256_iv_imm += 1;
                }
                if matches!(imm16, 0x6745 | 0x2301 | 0xefcd | 0xab89 | 0x98ba | 0xdcfe) {
                    saw_md5_iv_imm += 1;
                }
                if matches!(
                    imm16,
                    0x7380 | 0x166f | 0x4914 | 0xb2b9 | 0x1724 | 0x42d7 | 0xda8a | 0x0600 | 0xa96f | 0x30bc
                ) {
                    saw_sm3_iv_imm += 1;
                }
                if matches!(imm16, 0x79cc | 0x4519 | 0x7a87 | 0x9d8a) {
                    saw_sm3_t_imm += 1;
                }
            }
            Arm64Op::BranchReg {
                kind: crate::decompiler::arm64_decode::BranchRegKind::Ret,
                ..
            } => {
                if i >= 8 {
                    break;
                }
            }
            _ => {}
        }
    }
    if saw_sha256_k && saw_sha256_iv_imm >= 4 {
        return Some(SummaryKind::Sha256OneShot);
    }
    if saw_sm3_iv_imm >= 6 && saw_sm3_t_imm >= 2 {
        return Some(SummaryKind::Sm3OneShot);
    }
    if saw_md5_iv_imm >= 6 {
        return Some(SummaryKind::Md5OneShot);
    }
    if saw_b64_table && !saw_sha256_k && saw_sm3_iv_imm < 4 {
        return Some(SummaryKind::Base64Encode);
    }
    let _ = (saw_aes_sbox, saw_sm4_sbox);
    None
}

// ============================================================================
// Built-in Exact Reference Primitives (for SSA Interpreter & 20-Vector Verifier)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Exact FIPS 180-4 SHA-256 digest.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h = SHA256_IV;
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Exact RFC 1321 MD5 digest.
pub fn md5_bytes(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = [0u32; 16];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            m[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Exact GB/T 32905-2016 SM3 cryptographic hash digest.
pub fn sm3_bytes(input: &[u8]) -> [u8; 32] {
    #[inline]
    fn p0(x: u32) -> u32 {
        x ^ x.rotate_left(9) ^ x.rotate_left(17)
    }
    #[inline]
    fn p1(x: u32) -> u32 {
        x ^ x.rotate_left(15) ^ x.rotate_left(23)
    }
    let mut v = SM3_IV;
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 68];
    let mut wp = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for j in 16..68 {
            let x = w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15);
            w[j] = p1(x) ^ w[j - 13].rotate_left(7) ^ w[j - 6];
        }
        for j in 0..64 {
            wp[j] = w[j] ^ w[j + 4];
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = v;
        for j in 0..64u32 {
            let tj = if j < 16 { 0x79cc4519u32 } else { 0x7a879d8au32 };
            let ss1 = a
                .rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(tj.rotate_left(j & 31))
                .rotate_left(7);
            let ss2 = ss1 ^ a.rotate_left(12);
            let (ff, gg) = if j < 16 {
                (a ^ b ^ c, e ^ f ^ g)
            } else {
                ((a & b) | (a & c) | (b & c), (e & f) | ((!e) & g))
            };
            let tt1 = ff.wrapping_add(d).wrapping_add(ss2).wrapping_add(wp[j as usize]);
            let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j as usize]);
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = p0(tt2);
        }
        v[0] ^= a;
        v[1] ^= b;
        v[2] ^= c;
        v[3] ^= d;
        v[4] ^= e;
        v[5] ^= f;
        v[6] ^= g;
        v[7] ^= h;
    }
    let mut out = [0u8; 32];
    for (i, word) in v.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Exact RFC 2104 HMAC-SHA256 (`inputs` encoded as `[u16_le(key_len) || key || msg]`).
pub fn hmac_sha256_packed(packed: &[u8]) -> [u8; 32] {
    if packed.len() < 2 {
        return sha256_bytes(&[]);
    }
    let klen = u16::from_le_bytes([packed[0], packed[1]]) as usize;
    let body = &packed[2..];
    let split = klen.min(body.len());
    let key = &body[..split];
    let msg = &body[split..];

    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k0[..32].copy_from_slice(&kh);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(96);
    for &b in &k0 {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_bytes(&ipad);
    opad.extend_from_slice(&inner);
    sha256_bytes(&opad)
}

/// Exact IEEE 802.3 CRC32 (little-endian 4-byte result).
pub fn crc32_bytes(input: &[u8]) -> [u8; 4] {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in input {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    (!crc).to_le_bytes()
}

/// Exact RFC 4648 Standard Base64 encoder.
pub fn base64_encode_bytes(input: &[u8]) -> Vec<u8> {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3F) as usize]);
        out.push(TBL[((n >> 12) & 0x3F) as usize]);
        out.push(if i + 1 < input.len() { TBL[((n >> 6) & 0x3F) as usize] } else { b'=' });
        out.push(if i + 2 < input.len() { TBL[(n & 0x3F) as usize] } else { b'=' });
        i += 3;
    }
    out
}

/// Exact FIPS-197 single-round AES helpers (used by both `AESE`/`AESMC`/`AESD`/`AESIMC` SIMD lifting & AES-128 summary).
pub const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

pub const AES_INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

#[inline]
fn xtime(a: u8) -> u8 {
    if (a & 0x80) != 0 { (a << 1) ^ 0x1b } else { a << 1 }
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// ARMv8 `AESE Vd.16B, Vn.16B`: `SubBytes(ShiftRows(state ^ key))`.
pub fn arm64_aese(state: [u8; 16], key: [u8; 16]) -> [u8; 16] {
    let mut t = [0u8; 16];
    for i in 0..16 {
        t[i] = state[i] ^ key[i];
    }
    const SR: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = AES_SBOX[t[SR[i]] as usize];
    }
    out
}

/// ARMv8 `AESD Vd.16B, Vn.16B`: `InvSubBytes(InvShiftRows(state ^ key))`.
pub fn arm64_aesd(state: [u8; 16], key: [u8; 16]) -> [u8; 16] {
    let mut t = [0u8; 16];
    for i in 0..16 {
        t[i] = state[i] ^ key[i];
    }
    const ISR: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = AES_INV_SBOX[t[ISR[i]] as usize];
    }
    out
}

/// ARMv8 `AESMC Vd.16B, Vn.16B`: MixColumns.
pub fn arm64_aesmc(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        let t = a0 ^ a1 ^ a2 ^ a3;
        out[i] = a0 ^ t ^ xtime(a0 ^ a1);
        out[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        out[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        out[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
    out
}

/// ARMv8 `AESIMC Vd.16B, Vn.16B`: InvMixColumns.
pub fn arm64_aesimc(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        out[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        out[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        out[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        out[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
    out
}

/// Exact FIPS-197 AES-128 single-block encryption (`packed = key16 || block16`).
pub fn aes128_block_packed(packed: &[u8]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    if packed.len() < 32 {
        return [0u8; 16];
    }
    let mut rks = [[0u8; 16]; 11];
    rks[0].copy_from_slice(&packed[0..16]);
    for r in 1..=10 {
        let prev = rks[r - 1];
        let mut cur = [0u8; 16];
        cur[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ RCON[r - 1];
        cur[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
        cur[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
        cur[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rks[r] = cur;
    }
    let mut st = [0u8; 16];
    st.copy_from_slice(&packed[16..32]);
    for r in 0..9 {
        st = arm64_aesmc(arm64_aese(st, rks[r]));
    }
    st = arm64_aese(st, rks[9]);
    for i in 0..16 {
        st[i] ^= rks[10][i];
    }
    st
}

/// Evaluate a summarized cryptographic/encoding primitive on concrete byte inputs.
pub fn eval_crypto_summary(kind: SummaryKind, inputs: &[u8]) -> Vec<u8> {
    match kind {
        SummaryKind::Sha256OneShot => sha256_bytes(inputs).to_vec(),
        SummaryKind::Md5OneShot => md5_bytes(inputs).to_vec(),
        SummaryKind::Sm3OneShot => sm3_bytes(inputs).to_vec(),
        SummaryKind::HmacSha256OneShot => hmac_sha256_packed(inputs).to_vec(),
        SummaryKind::Crc32OneShot => crc32_bytes(inputs).to_vec(),
        SummaryKind::Base64Encode => base64_encode_bytes(inputs),
        SummaryKind::Aes128Block => aes128_block_packed(inputs).to_vec(),
        _ => Vec::new(),
    }
}
