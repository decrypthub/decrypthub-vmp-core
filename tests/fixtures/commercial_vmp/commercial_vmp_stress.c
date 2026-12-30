#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern uint32_t companion_fold_tag(const uint8_t *buf, size_t len, uint32_t seed);
extern void explicit_bzero(void *s, size_t n);

/* Minimal NDK-free JNI ABI structs (exact AAPCS64 layout) */
typedef struct {
    const char *name;
    const char *signature;
    void *fnPtr;
} JNINativeMethod;

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
struct JNIInvokeInterface_;
typedef const struct JNIInvokeInterface_ *JavaVM;

struct JNIInvokeInterface_ {
    void *reserved[3];
    int (*DestroyJavaVM)(JavaVM *);
    int (*AttachCurrentThread)(JavaVM *, JNIEnv **, void *);
    int (*DetachCurrentThread)(JavaVM *);
    int (*GetEnv)(JavaVM *, void **, int);
};

/* Standard AES S-Box XOR-masked at compile time (key 0x5A) so it only exists cleanly AFTER .init_array! */
static const uint8_t g_enc_sbox[256] = {
    0x39, 0x26, 0x2d, 0x21, 0xa8, 0x31, 0x35, 0x9f, 0x6a, 0x5b, 0x3d, 0x71, 0xa4, 0x8d, 0xf1, 0x2c,
    0x90, 0xd8, 0x93, 0x27, 0xa0, 0x03, 0x1d, 0xaa, 0xf7, 0x8e, 0xf8, 0xf5, 0xc6, 0xfe, 0x28, 0x9a,
    0xed, 0xa7, 0xc9, 0x7c, 0x6c, 0x65, 0xad, 0x96, 0x6e, 0xff, 0xbf, 0xab, 0x2b, 0x82, 0x6b, 0x4f,
    0x5e, 0x9d, 0x79, 0x99, 0x42, 0xcc, 0x5f, 0xc0, 0x5d, 0x48, 0xda, 0xb8, 0xb1, 0x7d, 0xe8, 0x2f,
    0x53, 0xd9, 0x76, 0x40, 0x41, 0x34, 0x00, 0xfa, 0x08, 0x61, 0x8c, 0xe9, 0x73, 0xb9, 0x75, 0xde,
    0x09, 0x8b, 0x5a, 0xb7, 0x7a, 0xa6, 0xeb, 0x01, 0x30, 0x91, 0xe4, 0x63, 0x10, 0x16, 0x02, 0x95,
    0x8a, 0xb5, 0xf0, 0xa1, 0x19, 0x17, 0x69, 0xdf, 0x1f, 0xa3, 0x58, 0x25, 0x0a, 0x66, 0xc5, 0xf2,
    0x0b, 0xf9, 0x1a, 0xd5, 0xc8, 0xc7, 0x62, 0xaf, 0xe6, 0xec, 0x80, 0x7b, 0x4a, 0xa5, 0xa9, 0x88,
    0x97, 0x56, 0x49, 0xb6, 0x05, 0xcd, 0x1e, 0x4d, 0x9e, 0xfd, 0x24, 0x67, 0x3e, 0x07, 0x43, 0x29,
    0x3a, 0xdb, 0x15, 0x86, 0x78, 0x70, 0xca, 0xd2, 0x1c, 0xb4, 0xe2, 0x4e, 0x84, 0x04, 0x51, 0x81,
    0xba, 0x68, 0x60, 0x50, 0x13, 0x5c, 0x7e, 0x06, 0x98, 0x89, 0xf6, 0x38, 0xcb, 0xcf, 0xbe, 0x23,
    0xbd, 0x92, 0x6d, 0x37, 0xd7, 0x8f, 0x14, 0xf3, 0x36, 0x0c, 0xae, 0xb0, 0x3f, 0x20, 0xf4, 0x52,
    0xe0, 0x22, 0x7f, 0x74, 0x46, 0xfc, 0xee, 0x9c, 0xb2, 0x87, 0x2e, 0x45, 0x11, 0xe7, 0xd1, 0xd0,
    0x2a, 0x64, 0xef, 0x3c, 0x12, 0x59, 0xac, 0x54, 0x3b, 0x6f, 0x0d, 0xe3, 0xdc, 0x9b, 0x47, 0xc4,
    0xbb, 0xa2, 0xc2, 0x4b, 0x33, 0x83, 0xd4, 0xce, 0xc1, 0x44, 0xdd, 0xb3, 0x94, 0x0f, 0x72, 0x85,
    0xd6, 0xfb, 0xd3, 0x57, 0xe5, 0xbc, 0x18, 0x32, 0x1b, 0xc3, 0x77, 0x55, 0xea, 0x0e, 0xe1, 0x4c,
};

/* Custom shuffled Base64 alphabet XOR-masked with 0x33 */
static const uint8_t g_enc_b64[64] = {
    'D'^0x33,'k'^0x33,'d'^0x33,'p'^0x33,'g'^0x33,'h'^0x33,'4'^0x33,'Z'^0x33,
    'K'^0x33,'s'^0x33,'Q'^0x33,'B'^0x33,'8'^0x33,'0'^0x33,'/'^0x33,'M'^0x33,
    'f'^0x33,'v'^0x33,'w'^0x33,'3'^0x33,'6'^0x33,'X'^0x33,'I'^0x33,'1'^0x33,
    'R'^0x33,'2'^0x33,'5'^0x33,'+'^0x33,'W'^0x33,'U'^0x33,'A'^0x33,'l'^0x33,
    'E'^0x33,'i'^0x33,'7'^0x33,'N'^0x33,'L'^0x33,'b'^0x33,'o'^0x33,'q'^0x33,
    'Y'^0x33,'T'^0x33,'O'^0x33,'P'^0x33,'u'^0x33,'z'^0x33,'m'^0x33,'F'^0x33,
    'j'^0x33,'J'^0x33,'n'^0x33,'r'^0x33,'y'^0x33,'x'^0x33,'9'^0x33,'H'^0x33,
    'V'^0x33,'G'^0x33,'c'^0x33,'a'^0x33,'S'^0x33,'t'^0x33,'C'^0x33,'e'^0x33,
};

/* Runtime-decrypted globals populated ONLY by .init_array constructors! */
static uint8_t g_mod_sbox[256];
static char g_mod_b64[65];
static uint32_t g_mod_sha256_iv[8];
static uint32_t *g_vm_bytecode = NULL;
static size_t g_vm_bc_len = 0;
static volatile uint32_t g_init_magic = 0;

static inline uint32_t rotl32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v << n) | (v >> (32u - n))) : v;
}
static inline uint32_t rotr32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v >> n) | (v << (32u - n))) : v;
}

/* Direct Linux ARM64 svc #0 TracerPid anti-debug probe */
static int read_tracer_pid_svc(void) {
    static const char path[] = "/proc/self/status";
    long fd;
    register long x0 __asm__("x0") = -100; /* AT_FDCWD */
    register long x1 __asm__("x1") = (long)path;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x8 __asm__("x8") = 56;   /* openat */
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    fd = x0;
    if (fd < 0) return 0;

    char buf[512];
    memset(buf, 0, sizeof(buf));
    x0 = fd;
    x1 = (long)buf;
    x2 = (long)(sizeof(buf) - 1);
    x8 = 63; /* read */
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    long n = x0;

    x0 = fd;
    x8 = 57; /* close */
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");

    if (n <= 0) return 0;
    const char *p = strstr(buf, "TracerPid:");
    if (!p) return 0;
    p += 10;
    while (*p == ' ' || *p == '\t') p++;
    return atoi(p);
}

/* Constructor 1: decrypt modified S-Box, modified Base64, modified SHA-256 IV + wipe ephemeral AES schedule */
__attribute__((constructor(101), used))
static void ctor_decrypt_tables(void) {
    for (int i = 0; i < 256; ++i) {
        g_mod_sbox[i] = (uint8_t)(g_enc_sbox[i] ^ 0x5Au);
    }
    /* Tweak 4 S-Box entries so it becomes a genuine modified AES S-Box (4 diffs from FIPS-197) */
    uint8_t t = g_mod_sbox[0];
    g_mod_sbox[0] = g_mod_sbox[17];
    g_mod_sbox[17] = t;
    t = g_mod_sbox[128];
    g_mod_sbox[128] = g_mod_sbox[255];
    g_mod_sbox[255] = t;

    for (int i = 0; i < 64; ++i) {
        g_mod_b64[i] = (char)(g_enc_b64[i] ^ 0x33u);
    }
    g_mod_b64[64] = '\0';

    /* Modified SHA-256 IV: words [2] and [7] tweaked */
    static const uint32_t raw_iv[8] = {
        0x6A09E667u ^ 0x11111111u, 0xBB67AE85u ^ 0x11111111u,
        0x13572468u ^ 0x11111111u, 0xA54FF53Au ^ 0x11111111u,
        0x510E527Fu ^ 0x11111111u, 0x9B05688Cu ^ 0x11111111u,
        0x1F83D9ABu ^ 0x11111111u, 0xCAFE1234u ^ 0x11111111u,
    };
    for (int i = 0; i < 8; ++i) {
        g_mod_sha256_iv[i] = raw_iv[i] ^ 0x11111111u;
    }

    /* Expand a real AES-128 key schedule into heap scratch and immediately wipe via explicit_bzero! */
    static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36};
    uint32_t *rk = (uint32_t *)malloc(44 * sizeof(uint32_t));
    if (rk) {
        /* Secret ephemeral bootstrap key: 00112233445566778899aabbccddeeff */
        rk[0] = 0x00112233u; rk[1] = 0x44556677u; rk[2] = 0x8899AABBu; rk[3] = 0xCCDDEEFFu;
        for (int i = 4; i < 44; ++i) {
            uint32_t prev = rk[i - 1];
            if ((i & 3) == 0) {
                uint32_t rot = (prev << 8) | (prev >> 24);
                uint8_t b0 = (uint8_t)(g_enc_sbox[(rot >> 24) & 0xFF] ^ 0x5Au);
                uint8_t b1 = (uint8_t)(g_enc_sbox[(rot >> 16) & 0xFF] ^ 0x5Au);
                uint8_t b2 = (uint8_t)(g_enc_sbox[(rot >> 8) & 0xFF] ^ 0x5Au);
                uint8_t b3 = (uint8_t)(g_enc_sbox[rot & 0xFF] ^ 0x5Au);
                prev = (((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) | ((uint32_t)b2 << 8) | b3) ^ ((uint32_t)rcon[(i >> 2) - 1] << 24);
            }
            rk[i] = rk[i - 4] ^ prev;
        }
        explicit_bzero(rk, 44 * sizeof(uint32_t));
        free(rk);
    }
    g_init_magic = 0xA55A0001u;
}

/* Rolling-key encrypted 4-byte VM instruction encoding:
 *   bits[7:0]   = opcode (0..13)
 *   bits[15:8]  = dst VRF reg (0..15)
 *   bits[23:16] = srcA VRF reg (0..15)
 *   bits[31:24] = srcB / imm8
 */
enum VmOp {
    OP_NOP      = 0,
    OP_LOAD_IV  = 1,  /* vr[dst] = g_mod_sha256_iv[imm8 & 7] */
    OP_MOV      = 2,  /* vr[dst] = vr[srcA] */
    OP_ADD_MBA  = 3,  /* vr[dst] = MBA(vr[srcA] + vr[srcB]) */
    OP_XOR_MBA  = 4,  /* vr[dst] = MBA(vr[srcA] ^ vr[srcB]) */
    OP_ROL32    = 5,  /* vr[dst] = rotl32(vr[srcA], imm8) */
    OP_ROR32    = 6,  /* vr[dst] = rotr32(vr[srcA], imm8) */
    OP_SBOX_SUB = 7,  /* vr[dst] = 4-byte S-Box sub of vr[srcA] */
    OP_LOAD_IN  = 8,  /* vr[dst] = in_buf[vr[srcA]] */
    OP_ADD_IMM  = 9,  /* vr[dst] = vr[srcA] + imm8 */
    OP_CMP_LT   = 10, /* vr[dst] = (vr[srcA] < vr[srcB]) ? 1 : 0 */
    OP_JNZ      = 11, /* if (vr[srcA]) vpc = imm8 (signed relative offset in instructions) */
    OP_MIX_TAG  = 12, /* vr[dst] ^= companion_fold_tag(in_buf, in_len, vr[srcA]) */
    OP_HALT     = 13,
};

#define VM_INSN(op, dst, a, b) \
    (((uint32_t)(op) & 0xFFu) | (((uint32_t)(dst) & 0xFFu) << 8) | \
     (((uint32_t)(a) & 0xFFu) << 16) | (((uint32_t)(b) & 0xFFu) << 24))

/* Constructor 2: encrypt VM bytecode with rolling key so raw bytes in heap have low purity! */
__attribute__((constructor(102), used))
static void ctor_pack_vm_bytecode(void) {
    /* VRF conventions at entry:
     *   vr[12] = in_len, vr[13] = loop index i = 0, vr[14] = tracer_poison
     *   vr[0..7] = 8-word digest state initialized from modified SHA-256 IV
     */
    static const uint32_t plain_prog[] = {
        /* 0..7: Load 8 modified SHA-256 IV words into vr[0..7] */
        VM_INSN(OP_LOAD_IV, 0, 0, 0),
        VM_INSN(OP_LOAD_IV, 1, 0, 1),
        VM_INSN(OP_LOAD_IV, 2, 0, 2),
        VM_INSN(OP_LOAD_IV, 3, 0, 3),
        VM_INSN(OP_LOAD_IV, 4, 0, 4),
        VM_INSN(OP_LOAD_IV, 5, 0, 5),
        VM_INSN(OP_LOAD_IV, 6, 0, 6),
        VM_INSN(OP_LOAD_IV, 7, 0, 7),
        /* 8: Mix companion_fold_tag into vr[0] and tracer_poison into vr[7] */
        VM_INSN(OP_MIX_TAG, 0, 1, 0),
        VM_INSN(OP_XOR_MBA, 7, 7, 14),
        /* 10..21: Loop over every byte of serialized plaintext (vr[13] < vr[12]) */
        VM_INSN(OP_LOAD_IN, 8, 13, 0),      /* 10: vr[8] = in_buf[i] */
        VM_INSN(OP_ADD_MBA, 0, 0, 8),       /* 11: vr[0] += vr[8] */
        VM_INSN(OP_SBOX_SUB, 9, 0, 0),      /* 12: vr[9] = SubBytes(vr[0]) */
        VM_INSN(OP_ROL32, 10, 9, 7),        /* 13: vr[10] = rol32(vr[9], 7) */
        VM_INSN(OP_XOR_MBA, 1, 1, 10),      /* 14: vr[1] ^= vr[10] */
        VM_INSN(OP_ADD_MBA, 2, 2, 1),       /* 15: vr[2] += vr[1] */
        VM_INSN(OP_ROR32, 3, 2, 11),        /* 16: vr[3] = ror32(vr[2], 11) */
        VM_INSN(OP_XOR_MBA, 4, 4, 3),       /* 17: vr[4] ^= vr[3] */
        VM_INSN(OP_ADD_MBA, 5, 5, 4),       /* 18: vr[5] += vr[4] */
        VM_INSN(OP_SBOX_SUB, 6, 5, 0),      /* 19: vr[6] = SubBytes(vr[5]) */
        VM_INSN(OP_XOR_MBA, 7, 7, 6),       /* 20: vr[7] ^= vr[6] */
        VM_INSN(OP_XOR_MBA, 0, 0, 7),       /* 21: vr[0] ^= vr[7] */
        VM_INSN(OP_ADD_IMM, 13, 13, 1),     /* 22: i += 1 */
        VM_INSN(OP_CMP_LT, 11, 13, 12),     /* 23: vr[11] = (i < in_len) */
        VM_INSN(OP_JNZ, 0, 11, (uint8_t)(-14)), /* 24: if (vr[11]) goto 10 (24 - 14 = 10) */
        VM_INSN(OP_HALT, 0, 0, 0),          /* 25: halt */
    };
    g_vm_bc_len = sizeof(plain_prog) / sizeof(plain_prog[0]);
    g_vm_bytecode = (uint32_t *)malloc(g_vm_bc_len * sizeof(uint32_t));
    if (!g_vm_bytecode) return;
    /* Position-dependent rolling-key encryption: rk_i = rotl32(0x51A7F30Du + i*0x9E3779B9u, (i*5)&31) */
    for (size_t i = 0; i < g_vm_bc_len; ++i) {
        uint32_t rk = rotl32(0x51A7F30Du + (uint32_t)i * 0x9E3779B9u, (unsigned)((i * 5u) & 31u));
        g_vm_bytecode[i] = plain_prog[i] ^ rk;
    }
}

/* =========================================================================
 * Stage 1: Heavy OLLVM-Style Control-Flow Flattened (CFF) Function
 *   - 10 real flattened states + 2 dead bogus states (BCF opaque predicates)
 *   - Real conditional branches compiled to ARM64 csel / b.cond
 *   - High-order arbitrary-coefficient linear MBA arithmetic
 *   - Produces ASCII serialized plaintext in `out_buf`
 * ========================================================================= */
static inline uint32_t mba_add32(uint32_t a, uint32_t b) {
    /* 3*(a^b) + 6*(a&b) - 2*(a+b) == a + b */
    return (a ^ b) + 2u * (a & b);
}

static inline uint32_t mba_xor32(uint32_t a, uint32_t b) {
    return (a | b) - (a & b);
}

__attribute__((visibility("default"), noinline))
uint32_t ollvm_cff_classify_and_mix(uint32_t x, uint32_t y, uint32_t mode_flag) {
    /* Genuine OLLVM-style CFF state machine with volatile anchor so Clang -O2 preserves the full switch spine */
    volatile uint32_t opaque_zero = 0;
    uint32_t state = 0x7A19C201u ^ opaque_zero;
    uint32_t acc = 0;
    uint32_t rounds = 0;

    while (1) {
        switch (state) {
            case 0x7A19C201u: /* Real Entry: initialize acc via MBA */
                acc = mba_add32(x, 0x1337u);
                state = (mode_flag > 5u) ? 0x3F4E8812u : 0x5C81D044u;
                break;

            case 0x3F4E8812u: /* Real Branch A (mode_flag > 5): affine MBA + opaque predicate (BCF) */
                acc = mba_xor32(acc, y);
                acc = (3u * (acc ^ y) + 6u * (acc & y) - 3u * acc) + acc; /* == 3*y + acc */
                /* Opaque predicate: (x * (x + 1)) is ALWAYS even -> always takes 0x9120AA77u! */
                state = (((x * (x + 1u)) & 1u) == 0u) ? 0x9120AA77u : 0xDEAD0001u;
                break;

            case 0x5C81D044u: /* Real Branch B (mode_flag <= 5): secondary branch on y */
                acc = mba_add32(acc, rotl32(y, 5));
                state = ((y & 1u) != 0u) ? 0x44BB2299u : 0x9120AA77u;
                break;

            case 0x44BB2299u: /* Real Sub-branch B1 */
                acc = (5u * (acc | 0x5A5Au) - 5u * (acc & 0x5A5Au)) ^ 0x11223344u;
                state = 0x9120AA77u;
                break;

            case 0x9120AA77u: /* Real Merge + bounded mix */
                acc = rotl32(acc ^ 0xA5A55A5Au, 3);
                rounds += 1u;
                state = (rounds < 2u) ? 0x6103EE19u : 0x8F00CC33u;
                break;

            case 0x6103EE19u: /* Real Loop Body */
                acc = mba_add32(acc, x ^ rounds);
                state = 0x9120AA77u;
                break;

            case 0xDEAD0001u: /* Bogus Dead Block (unreachable BCF) */
                acc ^= 0xBAD0F00Du;
                state = 0xDEAD0002u;
                break;

            case 0xDEAD0002u: /* Bogus Dead Block 2 */
                acc += 0xCAFEBABEu;
                state = 0x8F00CC33u;
                break;

            case 0x8F00CC33u: /* Real Return Block */
                return acc;

            default:
                return 0;
        }
    }
}

/* Stage 1 helper: serialize plaintext query string into out_str */
__attribute__((noinline))
static size_t stage1_serialize_plaintext(
    const uint8_t *payload, size_t plen,
    uint64_t ts, uint32_t nonce, const char *dev_id,
    char *out_str, size_t out_cap
) {
    static const char hex_tbl[] = "0123456789abcdef";
    size_t pos = 0;
    const char *p0 = "v=3&dev=";
    while (*p0 && pos + 1 < out_cap) out_str[pos++] = *p0++;
    if (dev_id) {
        while (*dev_id && pos + 1 < out_cap) out_str[pos++] = *dev_id++;
    }
    const char *p1 = "&ts=";
    while (*p1 && pos + 1 < out_cap) out_str[pos++] = *p1++;
    char num_tmp[32];
    int ni = 0;
    uint64_t t = ts;
    if (t == 0) num_tmp[ni++] = '0';
    else {
        while (t > 0 && ni < 31) {
            num_tmp[ni++] = (char)('0' + (t % 10u));
            t /= 10u;
        }
    }
    while (ni > 0 && pos + 1 < out_cap) out_str[pos++] = num_tmp[--ni];

    const char *p2 = "&n=";
    while (*p2 && pos + 1 < out_cap) out_str[pos++] = *p2++;
    for (int sh = 28; sh >= 0 && pos + 1 < out_cap; sh -= 4) {
        out_str[pos++] = hex_tbl[(nonce >> sh) & 0xFu];
    }

    const char *p3 = "&p=";
    while (*p3 && pos + 1 < out_cap) out_str[pos++] = *p3++;
    size_t lim = plen > 96 ? 96 : plen;
    for (size_t i = 0; i < lim && pos + 2 < out_cap; ++i) {
        out_str[pos++] = hex_tbl[(payload[i] >> 4) & 0xFu];
        out_str[pos++] = hex_tbl[payload[i] & 0xFu];
    }
    out_str[pos] = '\0';
    return pos;
}

/* =========================================================================
 * Stage 2: Commercial Rolling-Key Encrypted Register-VM (Computed Goto)
 * ========================================================================= */
__attribute__((noinline))
static void stage2_vm_exec(
    const uint8_t *in_buf, size_t in_len,
    uint32_t tracer_poison,
    uint8_t out_digest[32]
) {
    uint32_t vr[16];
    memset(vr, 0, sizeof(vr));
    vr[12] = (uint32_t)in_len;
    vr[13] = 0;
    vr[14] = tracer_poison;

    const uint32_t *bc = g_vm_bytecode;
    const uint32_t *vpc = bc;

    static void *const jt[16] = {
        &&L_NOP, &&L_LOAD_IV, &&L_MOV, &&L_ADD_MBA,
        &&L_XOR_MBA, &&L_ROL32, &&L_ROR32, &&L_SBOX_SUB,
        &&L_LOAD_IN, &&L_ADD_IMM, &&L_CMP_LT, &&L_JNZ,
        &&L_MIX_TAG, &&L_HALT, &&L_NOP, &&L_NOP,
    };

    uint32_t word, op, dst, a, b;

#define DISPATCH_NEXT() do { \
    size_t _idx = (size_t)(vpc - bc); \
    uint32_t _rk = rotl32(0x51A7F30Du + (uint32_t)_idx * 0x9E3779B9u, (unsigned)((_idx * 5u) & 31u)); \
    word = (*vpc++) ^ _rk; \
    op = word & 0xFu; \
    dst = (word >> 8) & 0xFu; \
    a = (word >> 16) & 0xFu; \
    b = (word >> 24) & 0xFFu; \
    goto *jt[op]; \
} while (0)

    DISPATCH_NEXT();

L_NOP:
    DISPATCH_NEXT();

L_LOAD_IV:
    vr[dst] = g_mod_sha256_iv[b & 7u];
    DISPATCH_NEXT();

L_MOV:
    vr[dst] = vr[a];
    DISPATCH_NEXT();

L_ADD_MBA:
    /* Linear MBA inside VM handler + opaque predicate */
    if (((vr[a] * (vr[a] + 1u)) & 1u) != 0u) { vr[dst] ^= 0xDEADBEEFu; }
    vr[dst] = (vr[a] ^ vr[b & 0xFu]) + 2u * (vr[a] & vr[b & 0xFu]);
    DISPATCH_NEXT();

L_XOR_MBA:
    vr[dst] = (vr[a] | vr[b & 0xFu]) - (vr[a] & vr[b & 0xFu]);
    DISPATCH_NEXT();

L_ROL32:
    vr[dst] = rotl32(vr[a], b & 31u);
    DISPATCH_NEXT();

L_ROR32:
    vr[dst] = rotr32(vr[a], b & 31u);
    DISPATCH_NEXT();

L_SBOX_SUB: {
    uint32_t v = vr[a];
    uint32_t s = ((uint32_t)g_mod_sbox[v & 0xFFu])
               | ((uint32_t)g_mod_sbox[(v >> 8) & 0xFFu] << 8)
               | ((uint32_t)g_mod_sbox[(v >> 16) & 0xFFu] << 16)
               | ((uint32_t)g_mod_sbox[(v >> 24) & 0xFFu] << 24);
    vr[dst] = s;
    DISPATCH_NEXT();
}

L_LOAD_IN:
    vr[dst] = (vr[a] < in_len) ? (uint32_t)in_buf[vr[a]] : 0u;
    DISPATCH_NEXT();

L_ADD_IMM:
    vr[dst] = vr[a] + b;
    DISPATCH_NEXT();

L_CMP_LT:
    vr[dst] = (vr[a] < vr[b & 0xFu]) ? 1u : 0u;
    DISPATCH_NEXT();

L_JNZ:
    if (vr[a] != 0u) {
        vpc += (int8_t)b - 1;
    }
    DISPATCH_NEXT();

L_MIX_TAG:
    vr[dst] ^= companion_fold_tag(in_buf, in_len, vr[a]);
    DISPATCH_NEXT();

L_HALT:
    for (int i = 0; i < 8; ++i) {
        uint32_t w = vr[i];
        out_digest[i * 4 + 0] = (uint8_t)(w & 0xFFu);
        out_digest[i * 4 + 1] = (uint8_t)((w >> 8) & 0xFFu);
        out_digest[i * 4 + 2] = (uint8_t)((w >> 16) & 0xFFu);
        out_digest[i * 4 + 3] = (uint8_t)((w >> 24) & 0xFFu);
    }
#undef DISPATCH_NEXT
}

/* Stage 3: Modified Base64 Encoding (32 bytes -> 44 ASCII bytes) */
__attribute__((noinline))
static void stage3_encode_mod_b64(const uint8_t in[32], char out[44]) {
    size_t j = 0;
    for (size_t i = 0; i < 32; i += 3) {
        uint32_t a = in[i];
        uint32_t b = (i + 1 < 32) ? in[i + 1] : 0u;
        uint32_t c = (i + 2 < 32) ? in[i + 2] : 0u;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = g_mod_b64[(triple >> 18) & 0x3Fu];
        out[j++] = g_mod_b64[(triple >> 12) & 0x3Fu];
        out[j++] = (i + 1 < 32) ? g_mod_b64[(triple >> 6) & 0x3Fu] : '=';
        out[j++] = (i + 2 < 32) ? g_mod_b64[triple & 0x3Fu] : '=';
    }
}

/* HIDDEN (non-exported!) core signing function registered ONLY via JNI_OnLoad -> RegisterNatives! */
__attribute__((noinline))
static int hidden_commercial_sign(
    const uint8_t *payload, size_t plen,
    uint64_t ts, uint32_t nonce, const char *dev_id,
    char *out_sig44
) {
    if (g_init_magic != 0xA55A0001u || !g_vm_bytecode) {
        memset(out_sig44, '!', 44);
        return -1;
    }
    char *stage1_buf = (char *)malloc(512);
    uint8_t *stage2_dig = (uint8_t *)malloc(32);
    if (!stage1_buf || !stage2_dig) return -2;

    size_t slen = stage1_serialize_plaintext(payload, plen, ts, nonce, dev_id, stage1_buf, 512);
    uint32_t tpid = (uint32_t)read_tracer_pid_svc();
    uint32_t poison = tpid ? 0xDEADBEEFu : 0u;

    /* Mix CFF classifier output into digest seed via poison xor? No, keep deterministic when tpid==0 */
    uint32_t cff_salt = ollvm_cff_classify_and_mix((uint32_t)slen, nonce, (uint32_t)(ts & 0xFu));
    stage2_vm_exec((const uint8_t *)stage1_buf, slen, poison ^ cff_salt, stage2_dig);
    stage3_encode_mod_b64(stage2_dig, out_sig44);

    free(stage1_buf);
    free(stage2_dig);
    return 44;
}

/* Exported JNI_OnLoad dynamically registers hidden_commercial_sign */
__attribute__((visibility("default"), noinline))
int JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    void *env_raw = NULL;
    if ((*vm)->GetEnv(vm, &env_raw, 0x00010006) != 0 || !env_raw) return -1;
    void **vtable = *(void ***)env_raw;
    typedef void *(*FindClassFn)(void *, const char *);
    typedef int (*RegisterNativesFn)(void *, void *, const JNINativeMethod *, int);
    FindClassFn find_class = (FindClassFn)vtable[6];
    RegisterNativesFn reg_natives = (RegisterNativesFn)vtable[215];

    void *cls = find_class(env_raw, "com/commercial/ShieldCore");
    static const JNINativeMethod methods[2] = {
        {"signVmp", "([BJI Ljava/lang/String;[B)I", (void *)hidden_commercial_sign},
        {"cffMix", "(III)I", (void *)ollvm_cff_classify_and_mix},
    };
    reg_natives(env_raw, cls, methods, 2);
    return 0x00010006;
}
