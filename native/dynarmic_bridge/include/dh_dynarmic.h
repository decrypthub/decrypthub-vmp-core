#ifndef DH_DYNARMIC_H
#define DH_DYNARMIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
  #ifdef DH_DYNARMIC_EXPORTS
    #define DH_DYN_API __declspec(dllexport)
  #else
    #define DH_DYN_API __declspec(dllimport)
  #endif
#else
  #define DH_DYN_API __attribute__((visibility("default")))
#endif

/** Current C-ABI contract version expected by `dh_vmp_native` Rust loader. */
#define DH_DYNARMIC_ABI_VERSION 1u

/**
 * Unicorn 2.1.4-compatible ARM64 register IDs used by `dh_dyn_reg_read` / `dh_dyn_reg_write`.
 *   X0..X28   = 199..227
 *   X29 (FP)  = 1
 *   X30 (LR)  = 2
 *   NZCV      = 3
 *   SP        = 4
 *   PC        = 260
 *   TPIDR_EL0 = 262
 *
 * `dh_dyn_read_gprs` / `dh_dyn_write_gprs` operate on a flat `uint64_t[35]` array:
 *   [0..30] = X0..X30, [31] = SP, [32] = PC, [33] = NZCV, [34] = TPIDR_EL0.
 */

typedef int (*dh_dyn_svc_cb)(void *user_data, uint32_t swi);
typedef int (*dh_dyn_unmapped_cb)(void *user_data, int is_write, uint64_t addr, uint32_t size);

DH_DYN_API uint32_t dh_dyn_version(void);
DH_DYN_API void *dh_dyn_open(uint32_t flags);
DH_DYN_API void dh_dyn_close(void *eng);

DH_DYN_API int dh_dyn_map(void *eng, uint64_t base, uint64_t size, uint32_t perms);
DH_DYN_API int dh_dyn_unmap(void *eng, uint64_t base, uint64_t size);
DH_DYN_API int dh_dyn_protect(void *eng, uint64_t base, uint64_t size, uint32_t perms);
DH_DYN_API int dh_dyn_mem_read(void *eng, uint64_t addr, uint8_t *out, size_t len);
DH_DYN_API int dh_dyn_mem_write(void *eng, uint64_t addr, const uint8_t *data, size_t len);

DH_DYN_API int dh_dyn_reg_read(void *eng, int reg_id, uint64_t *out_val);
DH_DYN_API int dh_dyn_reg_write(void *eng, int reg_id, uint64_t val);
DH_DYN_API int dh_dyn_read_gprs(void *eng, uint64_t *out_35);
DH_DYN_API int dh_dyn_write_gprs(void *eng, const uint64_t *in_35);

DH_DYN_API int dh_dyn_run(
    void *eng,
    uint64_t begin,
    uint64_t until,
    uint64_t max_insns,
    uint64_t *out_executed
);
DH_DYN_API int dh_dyn_stop(void *eng);
DH_DYN_API int dh_dyn_clear_cache(void *eng, uint64_t begin, uint64_t end);
DH_DYN_API int dh_dyn_set_callbacks(
    void *eng,
    dh_dyn_svc_cb svc_cb,
    dh_dyn_unmapped_cb unmapped_cb,
    void *user_data
);

#ifdef __cplusplus
}
#endif

#endif /* DH_DYNARMIC_H */
