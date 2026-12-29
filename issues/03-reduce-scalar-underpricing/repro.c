/* Issue 03 Reproduction:
 * Measures real rs_verify_pooled() execution time for 520-byte-pair REDUCE
 * instructions (mode 5 = HAMMING, mode 2 = L2) and verifies that each 520 B
 * REDUCE consumes exactly 1 tick.
 */
#define _POSIX_C_SOURCE 200809L
#include "register_script.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static bool always_auth(void *user, RsSpan prog, RsSpan ctrl, RsSpan annex) {
    (void)user; (void)prog; (void)ctrl; (void)annex;
    return true;
}

static int bench_reduce(const char *label, const char *mode_name, uint8_t flags, unsigned reps) {
    /* Program layout:
     *   Header (5 B): BUDGET 4,000,000 CU -> 80 80 92 f4 01
     *   CONST r1 (524 B): 21 fd 08 02 <520 bytes>
     *   CONST r2 (524 B): 22 fd 08 02 <520 bytes>
     *   Outer REPEAT 32x (3 B header, 131 B body): 50 1f 83
     *     Inner REPEAT 256x (3 B header, 128 B body): 50 ff 80
     *       32 x REDUCE r0, r1, r2, flags (128 B): 32 x {a0, 01, 02, flags}
     *   Total REDUCE executions per run = 32 * 256 * 32 = 262,144.
     */
    const size_t prog_len = 5 + 524 + 524 + 3 + 3 + 128;
    uint8_t prog[5 + 524 + 524 + 3 + 3 + 128];
    size_t p = 0;

    prog[p++] = 0x80; prog[p++] = 0x80; prog[p++] = 0x92; prog[p++] = 0xf4; prog[p++] = 0x01;

    prog[p++] = 0x21; prog[p++] = 0xfd; prog[p++] = 0x08; prog[p++] = 0x02;
    for (int i = 0; i < 520; ++i) prog[p++] = (uint8_t)(i * 37 + 13);

    prog[p++] = 0x22; prog[p++] = 0xfd; prog[p++] = 0x08; prog[p++] = 0x02;
    for (int i = 0; i < 520; ++i) prog[p++] = (uint8_t)(i * 73 + 29);

    prog[p++] = 0x50; prog[p++] = 0x1f; prog[p++] = 131; /* outer 32x */
    prog[p++] = 0x50; prog[p++] = 0xff; prog[p++] = 128; /* inner 256x */
    for (int i = 0; i < 32; ++i) {
        prog[p++] = 0xa0; /* OP_REDUCE dst=r0 */
        prog[p++] = 0x01; /* lhs = r1 (520 B) */
        prog[p++] = 0x02; /* rhs = r2 (520 B) */
        prog[p++] = flags;
    }
    if (p != prog_len) {
        fprintf(stderr, "FAIL: internal length mismatch\n");
        return 1;
    }

    const uint8_t ctrl[33] = {0xdb};
    const RsSpan items[3] = {{NULL, 0}, {prog, prog_len}, {ctrl, sizeof(ctrl)}};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    RsVerifier v = {0};
    v.authenticate = always_auth;

    /* Warmup + tick-cost verification */
    uint32_t rem = 16000000u;
    RsResult res = {0};
    if (!rs_verify_pooled(ws, &v, items, 3, prog_len, &rem, &res)) {
        fprintf(stderr, "FAIL: %s (%s) rs_verify_pooled rejected\n", label, mode_name);
        rs_workspace_destroy(ws);
        return 1;
    }

    const uint32_t reduce_calls = 32u * 256u * 32u; /* 262,144 */
    /* Overhead besides the 262,144 1-tick REDUCE calls:
     * program load units(1187,8)=149 + 2*(1+65) CONSTs + (1+17) outer REPEAT + 32*(1+16) inner REPEATs = 843 ticks */
    const uint32_t expected_overhead = (uint32_t)((prog_len + 7) / 8) + 2 * (1 + 65) + (1 + 17) + 32 * (1 + 16);
    if (res.spent != reduce_calls + expected_overhead) {
        fprintf(stderr, "FAIL: unexpected ticks spent=%u (expected %u)\n",
                res.spent, reduce_calls + expected_overhead);
        rs_workspace_destroy(ws);
        return 1;
    }

    uint64_t t0 = now_ns();
    for (unsigned i = 0; i < reps; ++i) {
        rem = 16000000u;
        if (!rs_verify_pooled(ws, &v, items, 3, prog_len, &rem, &res)) {
            fprintf(stderr, "FAIL: timed run failed\n");
            rs_workspace_destroy(ws);
            return 1;
        }
    }
    uint64_t elapsed_ns = now_ns() - t0;
    rs_workspace_destroy(ws);

    double total_ticks = (double)reps * (double)res.spent;
    double ns_per_tick = (double)elapsed_ns / total_ticks;
    double block_s = ns_per_tick * 16000000.0 / 1e9;
    printf("  [%s] %-14s : 1 tick / 520B op verified (spent=%u for %u ops) | %6.1f ns/tick -> %5.2fs / 16M-tick block\n",
           label, mode_name, res.spent, reduce_calls, ns_per_tick, block_s);
    return 0;
}

int main(int argc, char **argv) {
    const char *label = argc > 1 ? argv[1] : "default";
    /* mode 5 = HAMMING (flags = 0x80 | (5<<3) | 1 = 0xa9, 2-byte output) */
    /* mode 2 = L2      (flags = 0x80 | (2<<3) | 3 = 0x93, 4-byte output) */
    if (bench_reduce(label, "REDUCE HAMMING", 0xa9, 4) != 0) return 1;
    if (bench_reduce(label, "REDUCE L2",      0x93, 4) != 0) return 1;
    printf("REPRODUCED: Issue 03 (%s) verified.\n", label);
    return 0;
}
