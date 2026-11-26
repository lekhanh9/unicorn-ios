#include "CUnicornShim.h"

#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>

extern kern_return_t mach_vm_region(
    vm_map_read_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name);
#endif

static sigjmp_buf g_uc_swift_runloop_env;
static volatile sig_atomic_t g_uc_swift_runloop_active = 0;

uc_err uc_swift_hook_add_0(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end) {
    return uc_hook_add(uc, hh, type, callback, user_data, begin, end);
}

uc_err uc_swift_hook_add_1(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end, int arg1) {
    return uc_hook_add(uc, hh, type, callback, user_data, begin, end, arg1);
}

uc_err uc_swift_hook_add_2(uc_engine *uc, uc_hook *hh, int type, void *callback, void *user_data, uint64_t begin, uint64_t end, int arg1, int arg2) {
    return uc_hook_add(uc, hh, type, callback, user_data, begin, end, arg1, arg2);
}

uc_err uc_swift_ctl_get_mode(uc_engine *uc, int *mode) {
    return uc_ctl_get_mode(uc, mode);
}

uc_err uc_swift_ctl_get_page_size(uc_engine *uc, uint32_t *page_size) {
    return uc_ctl_get_page_size(uc, page_size);
}

uc_err uc_swift_ctl_set_page_size(uc_engine *uc, uint32_t page_size) {
    return uc_ctl_set_page_size(uc, page_size);
}

uc_err uc_swift_ctl_get_arch(uc_engine *uc, int *arch) {
    return uc_ctl_get_arch(uc, arch);
}

uc_err uc_swift_ctl_set_cpu_model(uc_engine *uc, int model) {
    return uc_ctl_set_cpu_model(uc, model);
}

uc_err uc_swift_ctl_flush_tlb(uc_engine *uc) {
    return uc_ctl_flush_tlb(uc);
}

uc_err uc_swift_ctl_remove_cache(uc_engine *uc, uint64_t addr, uint64_t end) {
    return uc_ctl_remove_cache(uc, addr, end);
}

uint64_t uc_swift_read_tpidrro_el0(void) {
#if defined(__aarch64__)
    uint64_t val = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(val));
    return val;
#else
    return 0;
#endif
}

uint64_t uc_swift_read_tpidr_el0(void) {
#if defined(__aarch64__)
    uint64_t val = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(val));
    return val;
#else
    return 0;
#endif
}

typedef uc_swift_ret128_t (*uc_swift_host_fn16_t)(
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t);

uc_swift_ret128_t uc_swift_call_host_16(
    void *fn,
    uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3,
    uint64_t x4, uint64_t x5, uint64_t x6, uint64_t x7,
    uint64_t s0, uint64_t s1, uint64_t s2, uint64_t s3,
    uint64_t s4, uint64_t s5, uint64_t s6, uint64_t s7) {
    if (!fn) {
        uc_swift_ret128_t zero = {0, 0};
        return zero;
    }
    uc_swift_host_fn16_t target = (uc_swift_host_fn16_t)fn;
    return target(x0, x1, x2, x3, x4, x5, x6, x7,
                  s0, s1, s2, s3, s4, s5, s6, s7);
}

int uc_swift_mach_vm_region_prot(uint64_t page_base, uint32_t *out_prot) {
#ifdef __APPLE__
    mach_vm_address_t region_addr = (mach_vm_address_t)page_base;
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj_name = MACH_PORT_NULL;

    kern_return_t kr = mach_vm_region(
        mach_task_self(),
        &region_addr,
        &region_size,
        VM_REGION_BASIC_INFO_64,
        (vm_region_info_t)&info,
        &count,
        &obj_name);

    if (obj_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), obj_name);
    }

    if (kr == KERN_SUCCESS &&
        page_base >= (uint64_t)region_addr &&
        page_base < (uint64_t)region_addr + (uint64_t)region_size &&
        (info.protection & VM_PROT_READ)) {
        if (out_prot) {
            *out_prot = (uint32_t)info.protection;
        }
        return 0;
    }
    if (out_prot) {
        *out_prot = 0;
    }
    return -1;
#else
    (void)page_base;
    if (out_prot) {
        *out_prot = 0;
    }
    return -1;
#endif
}

int uc_swift_run_adid_main_with_jmp(int (*adid_main_fn)(int, char **), int argc, char **argv) {
    if (!adid_main_fn) {
        return -1;
    }
    g_uc_swift_runloop_active = 1;
    if (sigsetjmp(g_uc_swift_runloop_env, 1) == 0) {
        (void)adid_main_fn(argc, argv);
        g_uc_swift_runloop_active = 0;
        return -1;
    }
    g_uc_swift_runloop_active = 0;
    return 0;
}

void uc_swift_trigger_runloop_longjmp(void) {
    if (g_uc_swift_runloop_active) {
        siglongjmp(g_uc_swift_runloop_env, 1);
    }
}

int uc_swift_open_with_mode(const char *path, int flags, int mode) {
    return open(path, flags, (mode_t)mode);
}

int uc_swift_fcntl_ptr(int fd, int cmd, void *arg) {
    return fcntl(fd, cmd, arg);
}

int uc_swift_attach_codesig(int fd, const void *blob, size_t blob_size) {
#ifdef __APPLE__
    if (fd < 0 || !blob || blob_size == 0) {
        return -1;
    }
    fsignatures_t sig;
    memset(&sig, 0, sizeof(sig));
    sig.fs_file_start = 0;
    sig.fs_blob_start = (void *)(uintptr_t)blob;
    sig.fs_blob_size = blob_size;
    return fcntl(fd, F_ADDFILESIGS_RETURN, &sig);
#else
    (void)fd;
    (void)blob;
    (void)blob_size;
    return -1;
#endif
}

void uc_swift_icache_invalidate(void *start, size_t len) {
#ifdef __APPLE__
    if (start && len > 0) {
        sys_icache_invalidate(start, len);
    }
#else
    (void)start;
    (void)len;
#endif
}

int uc_swift_task_audit_token(void *out_audit_token_32bytes) {
    if (!out_audit_token_32bytes) {
        return -1;
    }
#ifdef __APPLE__
    audit_token_t token;
    memset(&token, 0, sizeof(token));
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(
        mach_task_self(),
        TASK_AUDIT_TOKEN,
        (task_info_t)&token,
        &count);
    if (kr != KERN_SUCCESS) {
        memset(&token, 0, sizeof(token));
        token.val[5] = (unsigned int)getpid();
        memcpy(out_audit_token_32bytes, &token, sizeof(token));
        return -1;
    }
    memcpy(out_audit_token_32bytes, &token, sizeof(token));
    return 0;
#else
    memset(out_audit_token_32bytes, 0, 32);
    return -1;
#endif
}
