/*
 * Adversarial Commercial VMP / OLLVM / Crypto Torture Benchmark (ARM64, NDK-26 Clang-17 -O2)
 *
 * Tests 4 hard real-compiler scenarios that break naive analyzers:
 *   1. Dense 14-state Jump-Table OLLVM CFF (`jt_cff_complex`) where Clang lowers the
 *      switch dispatcher to an indirect `adr/ldrb/add/br xN` jump table + opaque predicates + loop.
 *   2. Variable-length (1B / 2B / 5B) Stack-VM (`varlen_stack_vm_mac`) with MBA arithmetic
 *      in handlers and conditional backward loop jump.
 *   3. Real Clang-17 -O2 ABI call chain into 11-argument `CCCrypt` (AES-128-CBC + PKCS7),
 *      `CCHmac` (HMAC-SHA256), `dispatch_once_f` (lazy key init), and `bzero` (ephemeral key wipe).
 *   4. Real Clang-17 -O2 3-variable and 4-variable MBA expressions (`mba_3var_add`, `mba_4var_mix`).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- External Apple/CommonCrypto/GCD symbols (linked with --allow-shlib-undefined) ---- */
extern int CCCrypt(
    uint32_t op,
    uint32_t alg,
    uint32_t options,
    const void *key,
    size_t keyLength,
    const void *iv,
    const void *dataIn,
    size_t dataInLength,
    void *dataOut,
    size_t dataOutAvailable,
    size_t *dataOutMoved);

extern void CCHmac(
    uint32_t algorithm,
    const void *key,
    size_t keyLength,
    const void *data,
    size_t dataLength,
    void *macOut);

extern void dispatch_once_f(int64_t *predicate, void *context, void (*function)(void *));
extern void bzero(void *s, size_t n);

static inline uint32_t rotl32(uint32_t v, unsigned n) {
    n &= 31u;
    return n ? ((v << n) | (v >> (32u - n))) : v;
}

static volatile uint32_t g_opaque_seed = 7u;

/* =========================================================================
 * 1. Dense 14-state Jump-Table OLLVM CFF with Opaque Predicates + Loop
 * ========================================================================= */
__attribute__((noinline, visibility("default")))
uint32_t jt_cff_complex(uint32_t x, uint32_t y, uint32_t sel) {
    uint32_t state = 0u;
    uint32_t acc = x ^ 0x13579BDFu;
    uint32_t cnt = 0u;
    volatile uint32_t guard = g_opaque_seed;

    for (;;) {
        switch (state) {
            case 0:
                acc = (acc + (y ^ 0x2468ACE0u)) ^ rotl32(x, 3);
                state = (sel & 3u) + 1u; /* 4-way branch -> states 1, 2, 3, 4 */
                break;
            case 1:
                acc = (acc * 0x45D9F3Bu) ^ 0x11111111u;
                /* Opaque predicate: guard*(guard+1) is always even -> always goes to 5, never bogus 11 */
                state = (((guard * (guard + 1u)) & 1u) == 0u) ? 5u : 11u;
                break;
            case 2:
                acc = rotl32(acc + y, 7) ^ 0x22222222u;
                state = 6u;
                break;
            case 3:
                acc = ((acc ^ y) + 2u * (acc & y)) ^ 0x33333333u;
                state = 7u;
                break;
            case 4:
                acc = (acc - rotl32(y, 11)) ^ 0x44444444u;
                state = 8u;
                break;
            case 5:
                acc ^= 0x55551234u;
                state = 9u;
                break;
            case 6:
                acc += 0x66665678u;
                state = 9u;
                break;
            case 7:
                acc = rotl32(acc, 13) + 0x77779ABCu;
                state = 9u;
                break;
            case 8:
                acc = (acc ^ 0x8888DEF0u) + x;
                state = 9u;
                break;
            case 9:
                /* Loop header: 3 rounds */
                acc = rotl32(acc ^ (cnt * 0x9E3779B9u), 5);
                cnt += 1u;
                state = (cnt < 3u) ? 10u : 13u;
                break;
            case 10:
                acc = (acc + (x ^ cnt)) ^ (y >> 1);
                state = 9u;
                break;
            case 11:
                /* Bogus dead block 1 (unreachable) */
                acc ^= 0xDEAD1111u;
                state = 12u;
                break;
            case 12:
                /* Bogus dead block 2 (unreachable) */
                acc += 0xDEAD2222u;
                state = 13u;
                break;
            case 13:
                return acc ^ 0xCAFEBABEu;
            default:
                return 0u;
        }
    }
}

/* =========================================================================
 * 2. Variable-Length (1B / 2B / 5B) Stack-VM with MBA Handlers
 * ========================================================================= */
enum StackVmOp {
    SOP_PUSH_U32 = 0x11,   /* 5 bytes: op + u32_le */
    SOP_LOAD_LOC = 0x22,   /* 2 bytes: op + u8 slot */
    SOP_STORE_LOC = 0x33,  /* 2 bytes: op + u8 slot */
    SOP_ADD_MBA = 0x44,    /* 1 byte:  pop b, a; push (a^b) + 2*(a&b) */
    SOP_XOR = 0x55,        /* 1 byte:  pop b, a; push a ^ b */
    SOP_ROL = 0x66,        /* 2 bytes: op + u8 rot; top = rotl32(top, rot) */
    SOP_DUP = 0x77,        /* 1 byte:  duplicate top */
    SOP_SUB = 0x88,        /* 1 byte:  pop b, a; push a - b */
    SOP_JNZ = 0x99,        /* 2 bytes: op + int8 rel_off (relative to next vpc) */
    SOP_HALT = 0xAA,       /* 1 byte:  return top of stack */
};

/* Variable-length bytecode program (total 38 bytes):
 *   loc[0] = seed, loc[1] = rounds (e.g. 6), loc[2] = acc
 *   acc = seed ^ 0x9E3779B9
 *   loop:
 *     acc = rotl32((acc + 0x12345678) ^ loc[0], 7)
 *     rounds = rounds - 1
 *     if (rounds != 0) goto loop
 *   return acc
 */
static const uint8_t g_stack_vm_prog[] = {
    SOP_LOAD_LOC, 0,                                  /* +0  (2B): push loc[0] */
    SOP_PUSH_U32, 0xB9, 0x79, 0x37, 0x9E,             /* +2  (5B): push 0x9E3779B9 */
    SOP_XOR,                                          /* +7  (1B): seed ^ 0x9E3779B9 */
    SOP_STORE_LOC, 2,                                 /* +8  (2B): loc[2] = acc */
    /* LOOP HEADER @ +10 */
    SOP_LOAD_LOC, 2,                                  /* +10 (2B): push acc */
    SOP_PUSH_U32, 0x78, 0x56, 0x34, 0x12,             /* +12 (5B): push 0x12345678 */
    SOP_ADD_MBA,                                      /* +17 (1B): acc + 0x12345678 */
    SOP_LOAD_LOC, 0,                                  /* +18 (2B): push seed */
    SOP_XOR,                                          /* +20 (1B): ^ seed */
    SOP_ROL, 7,                                       /* +21 (2B): rotl32(..., 7) */
    SOP_STORE_LOC, 2,                                 /* +23 (2B): loc[2] = acc */
    SOP_LOAD_LOC, 1,                                  /* +25 (2B): push rounds */
    SOP_PUSH_U32, 1, 0, 0, 0,                         /* +27 (5B): push 1 */
    SOP_SUB,                                          /* +32 (1B): rounds - 1 */
    SOP_DUP,                                          /* +33 (1B): dup new rounds */
    SOP_STORE_LOC, 1,                                 /* +34 (2B): loc[1] = new rounds */
    SOP_JNZ, (uint8_t)(int8_t)(-28),                  /* +36 (2B): next=38, 38-28=10 -> LOOP HEADER! */
    SOP_LOAD_LOC, 2,                                  /* +38 (2B): push acc */
    SOP_HALT,                                         /* +40 (1B): return acc */
};

__attribute__((noinline, visibility("default")))
uint32_t varlen_stack_vm_mac(uint32_t seed, uint32_t rounds) {
    uint64_t vstack[32];
    uint64_t *vsp = vstack;
    uint32_t locals[8] = {seed, rounds ? rounds : 1u, 0, 0, 0, 0, 0, 0};
    const uint8_t *vpc = g_stack_vm_prog;

    static const void *const jtab[16] = {
        &&L_HALT, &&L_PUSH_U32, &&L_LOAD_LOC, &&L_STORE_LOC,
        &&L_ADD_MBA, &&L_XOR, &&L_ROL, &&L_DUP,
        &&L_SUB, &&L_JNZ, &&L_HALT, &&L_HALT,
        &&L_HALT, &&L_HALT, &&L_HALT, &&L_HALT,
    };

#define SV_DISPATCH() do { uint8_t _op = *vpc++; goto *jtab[(_op >> 4) & 0xFu]; } while (0)

    SV_DISPATCH();

L_PUSH_U32: {
    uint32_t imm = (uint32_t)vpc[0] | ((uint32_t)vpc[1] << 8) | ((uint32_t)vpc[2] << 16) | ((uint32_t)vpc[3] << 24);
    vpc += 4;
    *vsp++ = imm;
    SV_DISPATCH();
}
L_LOAD_LOC: {
    uint8_t idx = *vpc++;
    *vsp++ = locals[idx & 7u];
    SV_DISPATCH();
}
L_STORE_LOC: {
    uint8_t idx = *vpc++;
    locals[idx & 7u] = (uint32_t)(*--vsp);
    SV_DISPATCH();
}
L_ADD_MBA: {
    uint64_t b = *--vsp;
    uint64_t a = *--vsp;
    /* MBA obfuscated addition: (a ^ b) + 2*(a & b) */
    uint64_t res = ((a ^ b) + ((a & b) << 1)) & 0xFFFFFFFFu;
    *vsp++ = res;
    SV_DISPATCH();
}
L_XOR: {
    uint64_t b = *--vsp;
    uint64_t a = *--vsp;
    *vsp++ = (a ^ b) & 0xFFFFFFFFu;
    SV_DISPATCH();
}
L_ROL: {
    uint8_t r = *vpc++;
    uint32_t v = (uint32_t)(*--vsp);
    *vsp++ = rotl32(v, r);
    SV_DISPATCH();
}
L_DUP: {
    uint64_t v = vsp[-1];
    *vsp++ = v;
    SV_DISPATCH();
}
L_SUB: {
    uint64_t b = *--vsp;
    uint64_t a = *--vsp;
    *vsp++ = (a - b) & 0xFFFFFFFFu;
    SV_DISPATCH();
}
L_JNZ: {
    int8_t rel = (int8_t)(*vpc++);
    uint64_t cond = *--vsp;
    if (cond != 0u) {
        vpc += rel;
    }
    SV_DISPATCH();
}
L_HALT:
    return (uint32_t)(*--vsp);
}

/* =========================================================================
 * 3. Real Clang-17 -O2 11-arg CCCrypt + CCHmac + dispatch_once_f + bzero
 * ========================================================================= */
static int64_t g_key_once = 0;
static uint8_t g_derived_aes_key[16];
static uint8_t g_derived_hmac_key[16];

static void init_crypto_keys_once(void *ctx) {
    uint8_t seed = ctx ? *(uint8_t *)ctx : 0x42u;
    for (int i = 0; i < 16; ++i) {
        g_derived_aes_key[i] = (uint8_t)((0x10u + i) ^ seed);
        g_derived_hmac_key[i] = (uint8_t)((0xA0u + i) ^ seed);
    }
}

__attribute__((noinline, visibility("default")))
int ios_style_encrypt_then_mac(
    const uint8_t *plain,
    size_t plain_len,
    const uint8_t iv[16],
    uint8_t *ct_out,
    size_t ct_cap,
    size_t *ct_len_out,
    uint8_t mac_out[32])
{
    uint8_t seed = 0x5Au;
    dispatch_once_f(&g_key_once, &seed, init_crypto_keys_once);

    /* Copy key to stack temporary and zeroize after CCCrypt to verify pre-bzero + CCCrypt capture */
    uint8_t local_key[16];
    memcpy(local_key, g_derived_aes_key, 16);

    size_t moved = 0;
    /* kCCEncrypt=0, kCCAlgorithmAES=0, kCCOptionPKCS7Padding=1 */
    int st = CCCrypt(0u, 0u, 1u, local_key, 16u, iv, plain, plain_len, ct_out, ct_cap, &moved);
    bzero(local_key, sizeof(local_key));
    if (st != 0) {
        return st;
    }
    if (ct_len_out) {
        *ct_len_out = moved;
    }
    /* kCCHmacAlgSHA256 = 2 */
    CCHmac(2u, g_derived_hmac_key, 16u, ct_out, moved, mac_out);
    return 0;
}

/* =========================================================================
 * 4. Real Clang-17 -O2 3-Var & 4-Var MBA Identities (volatile barriers prevent Clang pre-folding)
 * ========================================================================= */
__attribute__((noinline, visibility("default")))
uint64_t mba_3var_add(uint64_t x, uint64_t y, uint64_t z) {
    /* True identity: ((x ^ y) + 2*(x & y)) + z  ===  x + y + z, obfuscated with 3 vars */
    uint64_t ab = (x ^ y) + ((x & y) << 1);
    uint64_t res = (ab | z) + (ab & z);
    return res;
}

__attribute__((noinline, visibility("default")))
uint64_t mba_4var_mix(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    /* True identity: (a + b) ^ (c + d) obfuscated via linear MBA on both pairs */
    uint64_t p1 = (a | b) + (a & b);
    uint64_t p2 = (c ^ d) + ((c & d) << 1);
    return (p1 | p2) - (p1 & p2);
}
