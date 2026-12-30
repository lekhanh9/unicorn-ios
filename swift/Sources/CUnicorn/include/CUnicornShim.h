#ifndef C_UNICORN_SHIM_H
#define C_UNICORN_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <unicorn/unicorn.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Non-variadic uc_hook_add wrappers for Swift */
uc_err uc_swift_hook_add_0(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end);
uc_err uc_swift_hook_add_1(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end, int arg1);
uc_err uc_swift_hook_add_2(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end, int arg1, int arg2);

/* Non-variadic uc_ctl wrappers for Swift */
uc_err uc_swift_ctl_get_mode(uc_engine *uc, int *mode);
uc_err uc_swift_ctl_get_page_size(uc_engine *uc, uint32_t *page_size);
uc_err uc_swift_ctl_set_page_size(uc_engine *uc, uint32_t page_size);
uc_err uc_swift_ctl_get_arch(uc_engine *uc, int *arch);
uc_err uc_swift_ctl_set_cpu_model(uc_engine *uc, int model);
uc_err uc_swift_ctl_flush_tlb(uc_engine *uc);
uc_err uc_swift_ctl_remove_cache(uc_engine *uc, uint64_t addr, uint64_t end);

/* ARM64 thread pointer system register helpers */
uint64_t uc_swift_read_tpidrro_el0(void);
uint64_t uc_swift_read_tpidr_el0(void);

/* 16-argument ARM64 host call trampoline returning x0+x1 */
typedef struct {
    uint64_t x0;
    uint64_t x1;
} uc_swift_ret128_t;

uc_swift_ret128_t uc_swift_call_host_16(
    void *fn,
    uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3,
    uint64_t x4, uint64_t x5, uint64_t x6, uint64_t x7,
    uint64_t s0, uint64_t s1, uint64_t s2, uint64_t s3,
    uint64_t s4, uint64_t s5, uint64_t s6, uint64_t s7);

/* Darwin VM / Mach / Runloop / I-cache / Code-signature helpers */
int uc_swift_mach_vm_region_prot(uint64_t page_base, uint32_t *out_prot);

int uc_swift_run_adid_main_with_jmp(int (*adid_main_fn)(int, char **), int argc, char **argv);
void uc_swift_trigger_runloop_longjmp(void);

int uc_swift_open_with_mode(const char *path, int flags, int mode);
int uc_swift_fcntl_ptr(int fd, int cmd, void *arg);
int uc_swift_attach_codesig(int fd, const void *blob, size_t blob_size);
void uc_swift_icache_invalidate(void *start, size_t len);
int uc_swift_task_audit_token(void *out_audit_token_32bytes);

#ifdef __cplusplus
}
#endif

#endif /* C_UNICORN_SHIM_H */
