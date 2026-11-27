/*
 * Apple Silicon APRR functions for JIT handling
 *
 * Copyright (c) 2020 osy
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Credits to: https://siguza.github.io/APRR/
 * Reversed from /usr/lib/system/libsystem_pthread.dylib
 */

#ifndef TCG_APPLE_JIT_H
#define TCG_APPLE_JIT_H

#include "assert.h"
#include "stdint.h"
#include "stdbool.h"
#include "qemu/compiler.h"

#if defined(__APPLE__) && (defined(__arm__) || defined(__aarch64__)) && !defined(CONFIG_TCG_INTERPRETER)

#include <TargetConditionals.h>
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>

static inline bool jit_write_protect_supported(void)
{
#if defined(HAVE_PTHREAD_JIT_PROTECT) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    return pthread_jit_write_protect_supported_np();
#else
    return false;
#endif
}

// Returns the S3_6_c15_c1_5 register's value
// Taken from
// https://stackoverflow.com/questions/70019553/lldb-how-to-read-the-permissions-of-a-memory-region-for-a-thread
// https://blog.svenpeter.dev/posts/m1_sprr_gxf/
// On Github Action (Virtualized environment), this shall always returns 0
static inline uint64_t read_sprr_perm(void)
{
    uint64_t v;
    __asm__ __volatile__("isb sy\n"
                         "mrs %0, S3_6_c15_c1_5\n"
                         : "=r"(v)::"memory");
    return v;
}

QEMU_UNUSED_FUNC static inline uint8_t thread_mask(void)
{
    if (!jit_write_protect_supported()) {
        return 0;
    }
    uint64_t v = read_sprr_perm();

    if (v == 0) {
        return 0;
    } else {
        return (v >> 20) & 3;
    }
}

QEMU_UNUSED_FUNC static inline bool thread_writeable(void)
{
    return thread_mask() == 3;
}

QEMU_UNUSED_FUNC static inline bool thread_executable(void)
{
    return thread_mask() == 1;
}

static inline void assert_executable(bool executable)
{
    if (!jit_write_protect_supported()) {
        return;
    }
    uint64_t v = read_sprr_perm();

    if (!v) {
        assert(executable == thread_executable());
    }
}

#else

QEMU_UNUSED_FUNC static inline bool jit_write_protect_supported(void)
{
    return false;
}

QEMU_UNUSED_FUNC static inline uint8_t thread_mask(void)
{
    return 0;
}

QEMU_UNUSED_FUNC static inline bool thread_writeable(void)
{
    return false;
}

QEMU_UNUSED_FUNC static inline bool thread_executable(void)
{
    return false;
}

static inline void assert_executable(bool executable)
{
    (void)executable;
}

#endif


#if defined(__APPLE__) && (defined(__arm__) || defined(__aarch64__)) && !defined(CONFIG_TCG_INTERPRETER)

/* write protect enable = write disable */
static inline void jit_write_protect(int enabled)
{
#if defined(HAVE_PTHREAD_JIT_PROTECT) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    pthread_jit_write_protect_np(enabled);
#else
    (void)enabled;
#endif
}

static inline bool uc_thread_executable(struct uc_struct *uc)
{
    if (!uc->no_map_jit && jit_write_protect_supported()) {
        return thread_executable();
    }
    return uc->current_executable;
}

static inline void uc_jit_write_protect(struct uc_struct *uc, bool executable)
{
    if (!uc->no_map_jit && jit_write_protect_supported()) {
        jit_write_protect(executable);
    } else if (uc->tcg_buffer && uc->tcg_mprotect_size) {
        mprotect(uc->tcg_buffer, uc->tcg_mprotect_size,
                 executable ? (PROT_READ | PROT_EXEC) : (PROT_READ | PROT_WRITE));
        if (executable && uc->tcg_icache_size) {
            sys_icache_invalidate(uc->tcg_buffer, uc->tcg_icache_size);
        }
    }
    uc->current_executable = executable;
}

static inline void uc_assert_executable(struct uc_struct *uc, bool executable)
{
    if (!uc->no_map_jit && jit_write_protect_supported()) {
        assert_executable(executable);
    }
}

#define JIT_CALLBACK_GUARD(x)                                   \
{                                                               \
    bool executable = uc->current_executable;                   \
    uc_assert_executable(uc, executable);                       \
    x;                                                          \
    if (uc->current_executable != executable ||                 \
        (!uc->no_map_jit && jit_write_protect_supported())) {   \
        uc_jit_write_protect(uc, executable);                   \
    }                                                           \
}

#define JIT_CALLBACK_GUARD_VAR(var, x)                          \
{                                                               \
    bool executable = uc->current_executable;                   \
    uc_assert_executable(uc, executable);                       \
    var = x;                                                    \
    if (uc->current_executable != executable ||                 \
        (!uc->no_map_jit && jit_write_protect_supported())) {   \
        uc_jit_write_protect(uc, executable);                   \
    }                                                           \
}

#else /* defined(__APPLE__) && (defined(__arm__) || defined(__aarch64__)) */

static inline void jit_write_protect(int enabled)
{
    (void)enabled;
}

#define JIT_CALLBACK_GUARD(x) \
{                             \
    (void)uc;                 \
    x;                        \
}

#define JIT_CALLBACK_GUARD_VAR(var, x)  \
{                                       \
    (void)uc;                           \
    var = x;                            \
}

#endif

#endif /* define TCG_APPLE_JIT_H */