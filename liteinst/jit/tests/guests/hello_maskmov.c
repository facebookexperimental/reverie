/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* The whole guest stays at AVX2. Fbcode's default tuning is wider,
 * and a memset in main shouldn't drag EVEX into a test about VEX
 * masked moves. */
#include <cpuid.h>
#include <immintrin.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Masked integer moves across a page boundary. The mask suppresses
 * faults for masked-off elements, zeroes them on a load and leaves
 * them alone on a store, so moving data inside one buffer wouldn't
 * prove much. Here two pages sit side by side with the second one
 * PROT_NONE, and unaligned loads and stores cross the boundary with
 * only the readable elements masked in.
 *
 * Masks cover none, all, alternating, and elements that differ only
 * in the sign bit, since that's the bit the hardware reads. A 128-bit
 * load also has to zero the upper YMM half, one operand is
 * RIP-relative so the re-encode path runs, and a vector stays live
 * across a syscall exit.
 *
 * `fault` masks an element in the PROT_NONE page instead. Natively
 * the handler prints a marker and exits 42. Translated, the run has
 * to refuse at the delivery stop, because a future change that zeroed
 * or skipped the element shouldn't pass unnoticed. */

static const int32_t rip_src[8] = {10, 20, 30, 40, 50, 60, 70, 80};

static void __attribute__((noreturn, target("no-avx,no-avx2"))) on_segv(int sig) {
    (void)sig;
    if (write(1, "handler\n", 8) != 8) {
        _exit(43);
    }
    _exit(42);
}

static __attribute__((target("avx2"))) uint64_t run_masked(
    char *page,
    long page_size,
    int fault)
{
    uint64_t hash = 1469598103934665603ULL;
    int32_t out32[8];
    int64_t out64[4];
    memset(out32, 0, sizeof(out32));
    memset(out64, 0, sizeof(out64));

    __m256i sign = _mm256_set1_epi32(-1);
    __m256i none = _mm256_setzero_si256();
    __m256i alt = _mm256_setr_epi32(-1, 0, -1, 0, -1, 0, -1, 0);
    /* Sign bit only, and everything but the sign bit. */
    __m256i sign_only = _mm256_set1_epi32(INT32_MIN);
    __m256i no_sign = _mm256_set1_epi32(INT32_MAX);

    /* Cross the boundary: two dwords readable, the rest in PROT_NONE. */
    int32_t *cross = (int32_t *)(page + page_size - 8);
    cross[0] = 111;
    cross[1] = 222;
    __m256i low2 = _mm256_setr_epi32(-1, -1, 0, 0, 0, 0, 0, 0);
    if (fault) {
        volatile __m256i bad = _mm256_maskload_epi32(cross, sign);
        (void)bad;
    }
    _mm256_storeu_si256((__m256i *)out32, _mm256_maskload_epi32(cross, low2));
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }
    _mm256_maskstore_epi32(cross, low2, _mm256_set1_epi32(777));
    hash = (hash ^ (uint32_t)cross[0]) * 1099511628211ULL;
    hash = (hash ^ (uint32_t)cross[1]) * 1099511628211ULL;

    /* One qword readable across the same boundary. */
    int64_t *cross64 = (int64_t *)(page + page_size - 8);
    __m256i low1q = _mm256_setr_epi64x(-1, 0, 0, 0);
    _mm256_storeu_si256(
        (__m256i *)out64, _mm256_maskload_epi64((const long long *)cross64, low1q));
    for (int i = 0; i < 4; i++) {
        hash = (hash ^ (uint64_t)out64[i]) * 1099511628211ULL;
    }
    _mm256_maskstore_epi64(
        (long long *)cross64, low1q, _mm256_set1_epi64x(0x1122334455667788LL));
    hash = (hash ^ (uint64_t)cross64[0]) * 1099511628211ULL;

    /* Inside the page: none, all, alternating, and the sign-bit pair,
     * at both widths and both element sizes. */
    int32_t *src = (int32_t *)(page + 64);
    for (int i = 0; i < 8; i++) {
        src[i] = 1000 + i * 37;
    }
    __m256i masks[5] = {none, sign, alt, sign_only, no_sign};
    for (int m = 0; m < 5; m++) {
        _mm256_storeu_si256((__m256i *)out32, _mm256_maskload_epi32(src, masks[m]));
        for (int i = 0; i < 8; i++) {
            hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
        }
        int32_t dst[8];
        for (int i = 0; i < 8; i++) {
            dst[i] = -5 - i;
        }
        _mm256_maskstore_epi32(dst, masks[m], _mm256_set1_epi32(4242));
        for (int i = 0; i < 8; i++) {
            hash = (hash ^ (uint32_t)dst[i]) * 1099511628211ULL;
        }
        __m256i qmask = _mm256_setr_epi64x(
            (m & 1) ? -1 : 0, (m & 2) ? -1 : 0, -1, 0);
        _mm256_storeu_si256(
            (__m256i *)out64,
            _mm256_maskload_epi64((const long long *)src, qmask));
        for (int i = 0; i < 4; i++) {
            hash = (hash ^ (uint64_t)out64[i]) * 1099511628211ULL;
        }
        int64_t dst64[4] = {-1, -2, -3, -4};
        _mm256_maskstore_epi64(
            (long long *)dst64, qmask, _mm256_set1_epi64x(0x5a5a5a5aLL));
        for (int i = 0; i < 4; i++) {
            hash = (hash ^ (uint64_t)dst64[i]) * 1099511628211ULL;
        }
    }

    /* A 128-bit load zeroes the upper half of the YMM register. This
     * is assembly because a cast's upper half is unspecified in C, so
     * intrinsics couldn't prove the hardware did it. ymm1 starts as
     * all ones and the whole register gets stored. */
    __m128i narrow = _mm_maskload_epi32(src, _mm_setr_epi32(-1, 0, -1, 0));
    __m128i narrow_mask = _mm_setr_epi32(-1, 0, -1, 0);
    __asm__ volatile(
        "vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n\t"
        "vpmaskmovd %[src], %[mask], %%xmm1\n\t"
        "vmovdqu %%ymm1, %[dst]"
        : [dst] "=m"(out32)
        : [src] "m"(*(const int32_t(*)[4])src), [mask] "x"(narrow_mask)
        : "ymm1");
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }
    int32_t dst128[4] = {9, 9, 9, 9};
    _mm_maskstore_epi32(dst128, _mm_setr_epi32(-1, 0, 0, -1), narrow);
    int64_t dst128q[2] = {9, 9};
    _mm_maskstore_epi64(
        (long long *)dst128q,
        _mm_set_epi64x(-1, 0),
        _mm_maskload_epi64((const long long *)src, _mm_set1_epi64x(-1)));
    for (int i = 0; i < 4; i++) {
        hash = (hash ^ (uint32_t)dst128[i]) * 1099511628211ULL;
    }
    hash = (hash ^ (uint64_t)dst128q[0]) * 1099511628211ULL;
    hash = (hash ^ (uint64_t)dst128q[1]) * 1099511628211ULL;

    /* RIP-relative source, so translation has to re-encode it. */
    __m256i rip;
    __asm__ volatile(
        "vpmaskmovd %[src], %[mask], %[dst]"
        : [dst] "=x"(rip)
        : [mask] "x"(alt), [src] "m"(rip_src));
    _mm256_storeu_si256((__m256i *)out32, rip);
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }

    /* A vector kept live across a syscall exit, which is what proves
     * the dispatcher doesn't clobber it. */
    __m256i live = _mm256_maskload_epi32(src, sign);
    __asm__ volatile("" : "+x"(live));
    if (syscall(SYS_getpid) <= 0) {
        return 0;
    }
    __asm__ volatile("" : "+x"(live));
    _mm256_storeu_si256((__m256i *)out32, live);
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }
    /* Lane extraction, upper halves first. Extracting the high 128
     * bits has to zero the destination's upper half, and inserting
     * back has to leave the other half alone, which is where a copied
     * instruction could disagree without anything looking wrong. */
    int32_t both[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    __m128 high;
    __asm__ volatile(
        "vmovdqu %[src], %%ymm0\n\t"
        "vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n\t"
        "vextractf128 $1, %%ymm0, %%xmm1\n\t"
        "vmovdqu %%ymm1, %[dst]\n\t"
        "vmovaps %%xmm1, %[high]"
        : [dst] "=m"(out32), [high] "=x"(high)
        : [src] "m"(both)
        : "ymm0", "ymm1");
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }
    int32_t low[4] = {99, 99, 99, 99};
    __asm__ volatile(
        "vmovdqu %[src], %%ymm0\n\t"
        "vmovdqu %[low], %%xmm1\n\t"
        "vinsertf128 $0, %%xmm1, %%ymm0, %%ymm0\n\t"
        "vmovdqu %%ymm0, %[dst]"
        : [dst] "=m"(out32)
        : [src] "m"(both), [low] "m"(low)
        : "ymm0", "ymm1");
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (uint32_t)out32[i]) * 1099511628211ULL;
    }
    for (int lane = 0; lane < 4; lane++) {
        int value = 0;
        switch (lane) {
            case 0: value = _mm_extract_ps(high, 0); break;
            case 1: value = _mm_extract_ps(high, 1); break;
            case 2: value = _mm_extract_ps(high, 2); break;
            default: value = _mm_extract_ps(high, 3); break;
        }
        hash = (hash ^ (uint32_t)value) * 1099511628211ULL;
    }
    /* The memory form, in the last readable dword before PROT_NONE. */
    int32_t *edge = (int32_t *)(page + page_size - 4);
    __asm__ volatile(
        "vextractps $2, %[src], %[dst]"
        : [dst] "=m"(*edge)
        : [src] "x"(high));
    hash = (hash ^ (uint32_t)*edge) * 1099511628211ULL;
    _mm256_zeroupper();
    return hash;
}

__attribute__((target("no-avx,no-avx2"))) int main(int argc, char **argv) {
    int fault = argc >= 2 && strcmp(argv[1], "fault") == 0;
    /* CPUID alone, deliberately: __builtin_cpu_supports also runs
     * xgetbv, which this envelope refuses as system state. A host
     * whose OS hasn't enabled YMM state faults here instead of
     * skipping, which still fails the test by name. */
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    int avx2 = __get_cpuid(1, &eax, &ebx, &ecx, &edx) &&
        (ecx & bit_OSXSAVE) && (ecx & bit_AVX) &&
        __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx & bit_AVX2);
    if (!avx2) {
        printf("maskmov=no-avx2\n");
        return 9;
    }
    long page_size = sysconf(_SC_PAGESIZE);
    char *page = mmap(
        NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || mprotect(page + page_size, (size_t)page_size, PROT_NONE) != 0) {
        return 2;
    }
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_segv;
    sigemptyset(&act.sa_mask);
    if (sigaction(SIGSEGV, &act, NULL) != 0) {
        return 3;
    }
    if (fault && write(1, "before\n", 7) != 7) {
        return 4;
    }
    uint64_t hash = run_masked(page, page_size, fault);
    printf("maskmov=exercised %016llx\n", (unsigned long long)hash);
    return 0;
}
