#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * Commercial-scale 100M+ instruction multi-phase ARM64 VMP benchmark fixture.
 *
 * 1. `billion_phase_sign`:
 *    - Phase 1 (~60M ARM64 insns at noise_iters=10_000_000): anti-debug / environment spin
 *      in dedicated non-inlined code region; never reads `payload` or writes `out32`.
 *    - Phase 2 (Core signing Register-VM): reads `payload`, runs a direct-threaded VM
 *      producing a 32-byte keyed ARX digest, and writes `out32`.
 *    - Phase 3 (~40M ARM64 insns at noise_iters=10_000_000): post-signing telemetry /
 *      cleanup spin in a third disjoint code region; never touches `payload` or `out32`.
 *
 * 2. `heavy_loop_vmp`:
 *    - Runs a direct-threaded Register-VM with `vm_iters` identical virtual loop cycles
 *      (e.g. 50,000 iterations * 6 VM ops = 300,000 VM dispatches) to validate online
 *      loop folding (`fold_loops=True`) + Virtual CFG / Pseudo-C devirtualization.
 */

static inline uint32_t rotl32(uint32_t x, unsigned r) {
    return (x << (r & 31u)) | (x >> ((32u - r) & 31u));
}

__attribute__((noinline))
static uint32_t phase1_antidebug_spin(uint32_t iters) {
    volatile uint32_t acc = 0x13579BDFu;
    uint32_t state = 0xA5A55A5Au;
    for (uint32_t i = 0; i < iters; ++i) {
        state = state * 1664525u + 1013904223u;
        if (state & 1u) {
            state ^= 0x9E3779B9u;
        }
        acc = state;
    }
    return acc;
}

__attribute__((noinline))
static uint32_t phase3_post_noise_spin(uint32_t iters, uint32_t seed) {
    volatile uint32_t sink = seed ^ 0x2468ACE0u;
    uint32_t s = seed | 1u;
    for (uint32_t i = 0; i < iters; ++i) {
        s ^= (s << 13);
        s ^= (s >> 17);
        if (s & 4u) {
            s += 0x7F4A7C15u;
        }
        sink = s;
    }
    return sink;
}

/* Direct-threaded Register-VM instruction encoding:
 *   bits 0..7   : opcode (0..7)
 *   bits 8..11  : dst vreg (0..15)
 *   bits 12..15 : src vreg (0..15)
 *   bits 16..31 : signed/unsigned 16-bit immediate
 */
enum {
    VOP_MOVI = 0,
    VOP_ADD  = 1,
    VOP_XOR  = 2,
    VOP_ROTL = 3,
    VOP_MULI = 4,
    VOP_SUBI = 5,
    VOP_JNZ  = 6,
    VOP_HALT = 7,
};

#define VINSN(op, dst, src, imm16) \
    ((uint32_t)((op) & 0xFFu) | (((uint32_t)((dst) & 0xFu)) << 8) | \
     (((uint32_t)((src) & 0xFu)) << 12) | (((uint32_t)((uint16_t)(imm16))) << 16))

__attribute__((noinline))
static uint32_t run_register_vm(const uint32_t *code, uint32_t vregs[16]) {
    static const void *const jtab[8] = {
        &&L_MOVI, &&L_ADD, &&L_XOR, &&L_ROTL,
        &&L_MULI, &&L_SUBI, &&L_JNZ, &&L_HALT,
    };
    const uint32_t *vpc = code;
    uint32_t insn;
    uint32_t dst, src, imm;

#define DISPATCH() do { \
    insn = *vpc++; \
    dst = (insn >> 8) & 0xFu; \
    src = (insn >> 12) & 0xFu; \
    imm = insn >> 16; \
    goto *jtab[insn & 7u]; \
} while (0)

    DISPATCH();

L_MOVI:
    vregs[dst] = imm;
    DISPATCH();

L_ADD:
    vregs[dst] = vregs[dst] + vregs[src] + imm;
    DISPATCH();

L_XOR:
    vregs[dst] = (vregs[dst] ^ vregs[src]) ^ imm;
    DISPATCH();

L_ROTL:
    vregs[dst] = rotl32(vregs[dst], (vregs[src] + imm) & 31u);
    DISPATCH();

L_MULI:
    vregs[dst] = vregs[dst] * (imm | 1u);
    DISPATCH();

L_SUBI:
    vregs[dst] = vregs[dst] - imm;
    DISPATCH();

L_JNZ:
    if (vregs[dst] != 0u) {
        int16_t rel = (int16_t)imm;
        vpc += rel;
    }
    DISPATCH();

L_HALT:
    return vregs[0];

#undef DISPATCH
}

__attribute__((visibility("default"), noinline))
uint32_t billion_phase_sign(
    const uint8_t *payload,
    size_t payload_len,
    uint32_t noise_iters,
    uint8_t *out32
) {
    /* Phase 1: heavy anti-debug / environment spin (~60M insns at noise_iters=10M) */
    uint32_t pre_noise = phase1_antidebug_spin(noise_iters);

    /* Phase 2: core signing VMP touching payload -> out32 */
    uint32_t vregs[16];
    memset(vregs, 0, sizeof(vregs));
    uint32_t acc0 = 0x6A09E667u;
    uint32_t acc1 = 0xBB67AE85u;
    uint32_t acc2 = 0x3C6EF372u;
    uint32_t acc3 = 0xA54FF53Au;
    for (size_t i = 0; i < payload_len; ++i) {
        uint32_t b = (uint32_t)payload[i];
        acc0 = rotl32(acc0 ^ (b * 0x01010101u), 5) + 0x9E3779B9u;
        acc1 = (acc1 + b + (uint32_t)i) ^ rotl32(acc0, 11);
        acc2 = rotl32(acc2 + acc1, 7) ^ (b * 0x45D9F3Bu);
        acc3 = (acc3 ^ acc2) + (acc0 >> 3);
    }
    vregs[0] = acc0;
    vregs[1] = acc1;
    vregs[2] = acc2;
    vregs[3] = acc3;
    vregs[4] = 64u; /* 64 VM mixing rounds */

    static const uint32_t prog_sign[] = {
        /* loop body (6 ops): */
        VINSN(VOP_ADD,  0, 1, 0x1357),
        VINSN(VOP_ROTL, 0, 2, 7),
        VINSN(VOP_XOR,  1, 0, 0x2468),
        VINSN(VOP_MULI, 2, 0, 0x9E37),
        VINSN(VOP_XOR,  3, 2, 0x5A5A),
        VINSN(VOP_SUBI, 4, 0, 1),
        VINSN(VOP_JNZ,  4, 0, (uint16_t)(int16_t)(-7)),
        VINSN(VOP_HALT, 0, 0, 0),
    };
    uint32_t vm_ret = run_register_vm(prog_sign, vregs);

    for (int w = 0; w < 8; ++w) {
        uint32_t word = vregs[w & 3] ^ rotl32(vregs[(w + 1) & 3], (unsigned)(w * 3 + 5));
        word += (uint32_t)(w * 0x9E3779B9u);
        out32[w * 4 + 0] = (uint8_t)(word & 0xFFu);
        out32[w * 4 + 1] = (uint8_t)((word >> 8) & 0xFFu);
        out32[w * 4 + 2] = (uint8_t)((word >> 16) & 0xFFu);
        out32[w * 4 + 3] = (uint8_t)((word >> 24) & 0xFFu);
    }

    /* Phase 3: post-signing noise (~40M insns at noise_iters=10M) */
    uint32_t post_noise = phase3_post_noise_spin((noise_iters * 2u) / 3u, pre_noise ^ 0x12345678u);
    return vm_ret ^ (post_noise & 0u);
}

__attribute__((visibility("default"), noinline))
uint32_t heavy_loop_vmp(
    const uint8_t *payload,
    size_t payload_len,
    uint32_t vm_iters,
    uint8_t *out32
) {
    uint32_t vregs[16];
    memset(vregs, 0, sizeof(vregs));
    uint32_t s0 = 0x510E527Fu;
    uint32_t s1 = 0x9B05688Cu;
    for (size_t i = 0; i < payload_len; ++i) {
        s0 = rotl32(s0 ^ payload[i], 3) + 0x1F83D9ABu;
        s1 = (s1 + s0) ^ (uint32_t)(payload[i] * 257u);
    }
    vregs[0] = s0;
    vregs[1] = s1;
    vregs[2] = s0 ^ s1;
    vregs[3] = 0x5BE0CD19u;
    vregs[4] = vm_iters;

    static const uint32_t prog_heavy[] = {
        /* preamble */
        VINSN(VOP_XOR,  0, 3, 0x3311),
        /* repeating 6-op loop body */
        VINSN(VOP_ADD,  0, 1, 0x001D),
        VINSN(VOP_ROTL, 0, 2, 5),
        VINSN(VOP_XOR,  1, 0, 0x00A5),
        VINSN(VOP_ADD,  2, 3, 0x007B),
        VINSN(VOP_SUBI, 4, 0, 1),
        VINSN(VOP_JNZ,  4, 0, (uint16_t)(int16_t)(-6)),
        /* epilogue */
        VINSN(VOP_XOR,  0, 2, 0x7799),
        VINSN(VOP_HALT, 0, 0, 0),
    };
    uint32_t ret = run_register_vm(prog_heavy, vregs);
    for (int w = 0; w < 8; ++w) {
        uint32_t word = vregs[w & 3] ^ (uint32_t)(w * 0x01010101u);
        out32[w * 4 + 0] = (uint8_t)(word & 0xFFu);
        out32[w * 4 + 1] = (uint8_t)((word >> 8) & 0xFFu);
        out32[w * 4 + 2] = (uint8_t)((word >> 16) & 0xFFu);
        out32[w * 4 + 3] = (uint8_t)((word >> 24) & 0xFFu);
    }
    return ret;
}
