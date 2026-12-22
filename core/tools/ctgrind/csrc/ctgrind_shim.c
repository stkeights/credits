/*
 * ==============================================================================================
 * CREDITS (XCR) — Valgrind Memcheck Constant-Time Taint-Analysis Shim (`ctgrind_shim.c`)
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Credits
 * ==============================================================================================
 *
 * Thin C wrapper around `<valgrind/memcheck.h>` client-request macros so `tools/ctgrind`
 * requires zero third-party crates.io dependencies.
 */

#include <stddef.h>
#include <stdint.h>
#include <valgrind/memcheck.h>

void xcr_ctgrind_poison(const void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        (void)VALGRIND_MAKE_MEM_UNDEFINED(ptr, len);
    }
}

void xcr_ctgrind_unpoison(const void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        (void)VALGRIND_MAKE_MEM_DEFINED(ptr, len);
    }
}

uint32_t xcr_ctgrind_running_on_valgrind(void) {
    return (uint32_t)(RUNNING_ON_VALGRIND ? 1u : 0u);
}
