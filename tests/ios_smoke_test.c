#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unicorn/unicorn.h>

#define CHECK_UC(expr)                                                          \
    do {                                                                        \
        uc_err _err = (expr);                                                   \
        if (_err != UC_ERR_OK) {                                                \
            fprintf(stderr, "FAIL %s:%d: %s -> %s (%d)\n", __FILE__, __LINE__,  \
                    #expr, uc_strerror(_err), _err);                            \
            return 1;                                                           \
        }                                                                       \
    } while (0)

typedef struct {
    bool svc_caught;
    uint32_t svc_intno;
    bool unmapped_caught;
    uint64_t unmapped_addr;
    void *host_page;
    size_t page_size;
} svc_mem_ctx_t;

static void hook_intr(uc_engine *uc, uint32_t intno, void *user_data)
{
    (void)uc;
    svc_mem_ctx_t *ctx = (svc_mem_ctx_t *)user_data;
    ctx->svc_caught = true;
    ctx->svc_intno = intno;
}

static bool hook_mem_unmapped(uc_engine *uc, uc_mem_type type, uint64_t address,
                              int size, int64_t value, void *user_data)
{
    (void)size;
    (void)value;
    svc_mem_ctx_t *ctx = (svc_mem_ctx_t *)user_data;
    uint64_t page_addr = address & ~((uint64_t)ctx->page_size - 1ULL);
    if (type == UC_MEM_READ_UNMAPPED &&
        page_addr == (uint64_t)(uintptr_t)ctx->host_page) {
        ctx->unmapped_caught = true;
        ctx->unmapped_addr = address;
        uc_err err = uc_mem_map_ptr(uc, page_addr, ctx->page_size, UC_PROT_READ,
                                    (void *)(uintptr_t)page_addr);
        return err == UC_ERR_OK;
    }
    return false;
}

static int test_arm64_alu(void)
{
    uc_engine *uc = NULL;
    const uint64_t code_addr = 0x100000;
    /* add x0, x1, x2 */
    const uint8_t code[] = {0x20, 0x00, 0x02, 0x8b};

    CHECK_UC(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    CHECK_UC(uc_mem_map(uc, code_addr, 0x1000, UC_PROT_ALL));
    CHECK_UC(uc_mem_write(uc, code_addr, code, sizeof(code)));

    uint64_t x1 = 0x12340000ULL;
    uint64_t x2 = 0x00005678ULL;
    uint64_t x0 = 0;
    CHECK_UC(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    CHECK_UC(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));

    CHECK_UC(uc_emu_start(uc, code_addr, code_addr + sizeof(code), 0, 0));
    CHECK_UC(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    uc_close(uc);

    if (x0 != 0x12345678ULL) {
        fprintf(stderr, "FAIL test_arm64_alu: x0=0x%llx expected 0x12345678\n",
                (unsigned long long)x0);
        return 1;
    }
    printf("PASS test_arm64_alu (x0=0x%llx)\n", (unsigned long long)x0);
    return 0;
}

static int test_arm64_fp_simd(void)
{
    uc_engine *uc = NULL;
    const uint64_t code_addr = 0x200000;
    /* fmov d0, #1.0; fadd d2, d0, d1 */
    const uint8_t code[] = {
        0x00, 0x10, 0x6e, 0x1e,
        0x02, 0x28, 0x61, 0x1e
    };

    CHECK_UC(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    CHECK_UC(uc_mem_map(uc, code_addr, 0x1000, UC_PROT_ALL));
    CHECK_UC(uc_mem_write(uc, code_addr, code, sizeof(code)));

    uint64_t cpacr = 0;
    CHECK_UC(uc_reg_read(uc, UC_ARM64_REG_CPACR_EL1, &cpacr));
    cpacr |= (3ULL << 20); /* FPEN = 3 */
    CHECK_UC(uc_reg_write(uc, UC_ARM64_REG_CPACR_EL1, &cpacr));

    double d1 = 2.5;
    double d2 = 0.0;
    CHECK_UC(uc_reg_write(uc, UC_ARM64_REG_D1, &d1));

    CHECK_UC(uc_emu_start(uc, code_addr, code_addr + sizeof(code), 0, 0));
    CHECK_UC(uc_reg_read(uc, UC_ARM64_REG_D2, &d2));
    uc_close(uc);

    if (d2 != 3.5) {
        fprintf(stderr, "FAIL test_arm64_fp_simd: d2=%f expected 3.5\n", d2);
        return 1;
    }
    printf("PASS test_arm64_fp_simd (d2=%.1f)\n", d2);
    return 0;
}

static int test_arm64_svc_and_unmapped_1to1(void)
{
    uc_engine *uc = NULL;
    const uint64_t code_addr = 0x300000;
    /* svc #0xad10; ldr x0, [x1] */
    const uint8_t code[] = {
        0x01, 0xa2, 0x15, 0xd4,
        0x20, 0x00, 0x40, 0xf9
    };

    const size_t page_size = 0x4000;
    void *host_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (host_page == MAP_FAILED) {
        perror("mmap host_page");
        return 1;
    }
    const uint64_t expected_val = 0xCAFEBABEDEADBEEFULL;
    *(uint64_t *)host_page = expected_val;

    svc_mem_ctx_t ctx = {
        .svc_caught = false,
        .svc_intno = 0,
        .unmapped_caught = false,
        .unmapped_addr = 0,
        .host_page = host_page,
        .page_size = page_size,
    };

    CHECK_UC(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    CHECK_UC(uc_mem_map(uc, code_addr, page_size, UC_PROT_ALL));
    CHECK_UC(uc_mem_write(uc, code_addr, code, sizeof(code)));

    uc_hook h_intr = 0, h_mem = 0;
    CHECK_UC(uc_hook_add(uc, &h_intr, UC_HOOK_INTR, hook_intr, &ctx, 1, 0));
    CHECK_UC(uc_hook_add(uc, &h_mem, UC_HOOK_MEM_READ_UNMAPPED,
                         hook_mem_unmapped, &ctx, 1, 0));

    uint64_t x1 = (uint64_t)(uintptr_t)host_page;
    uint64_t x0 = 0;
    CHECK_UC(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));

    CHECK_UC(uc_emu_start(uc, code_addr, code_addr + sizeof(code), 0, 0));
    CHECK_UC(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    uc_close(uc);
    munmap(host_page, page_size);

    if (!ctx.svc_caught || !ctx.unmapped_caught || x0 != expected_val) {
        fprintf(stderr,
                "FAIL test_arm64_svc_and_unmapped_1to1: svc=%d (intno=%u) "
                "unmapped=%d x0=0x%llx\n",
                ctx.svc_caught, ctx.svc_intno, ctx.unmapped_caught,
                (unsigned long long)x0);
        return 1;
    }
    printf("PASS test_arm64_svc_and_unmapped_1to1 (intno=%u x0=0x%llx)\n",
           ctx.svc_intno, (unsigned long long)x0);
    return 0;
}

static int test_x86_64_basic(void)
{
    uc_engine *uc = NULL;
    const uint64_t code_addr = 0x100000;
    /* inc eax; add eax, ebx */
    const uint8_t code[] = {0xff, 0xc0, 0x01, 0xd8};

    CHECK_UC(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    CHECK_UC(uc_mem_map(uc, code_addr, 0x1000, UC_PROT_ALL));
    CHECK_UC(uc_mem_write(uc, code_addr, code, sizeof(code)));

    uint32_t eax = 10;
    uint32_t ebx = 31;
    CHECK_UC(uc_reg_write(uc, UC_X86_REG_EAX, &eax));
    CHECK_UC(uc_reg_write(uc, UC_X86_REG_EBX, &ebx));

    CHECK_UC(uc_emu_start(uc, code_addr, code_addr + sizeof(code), 0, 0));
    CHECK_UC(uc_reg_read(uc, UC_X86_REG_EAX, &eax));
    uc_close(uc);

    if (eax != 42) {
        fprintf(stderr, "FAIL test_x86_64_basic: eax=%u expected 42\n", eax);
        return 1;
    }
    printf("PASS test_x86_64_basic (eax=%u)\n", eax);
    return 0;
}

int main(void)
{
    int failed = 0;
    failed |= test_arm64_alu();
    failed |= test_arm64_fp_simd();
    failed |= test_arm64_svc_and_unmapped_1to1();
    if (uc_arch_supported(UC_ARCH_X86)) {
        failed |= test_x86_64_basic();
    } else {
        printf("SKIP test_x86_64_basic (UC_ARCH_X86 not compiled in)\n");
    }
    if (failed) {
        fprintf(stderr, "iOS smoke tests FAILED\n");
        return 1;
    }
    printf("ALL iOS smoke tests PASSED\n");
    return 0;
}
