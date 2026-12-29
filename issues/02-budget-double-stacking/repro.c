/* Issue 02 Reproduction:
 * Calls upstream rs_reserve_transaction() and rs_verify_pooled() directly to prove:
 *   Part A: Independent 4M CU block cap stacks a full 16,000,000-tick RegScript
 *           reservation on top of a 3,999,628 WU Tapscript 0xc0 transaction.
 *   Part B: A 0xda input declaring BUDGET 0CU harvests (164 + W) CU from a
 *           non-0xda sibling (program == NULL) in the same transaction.
 *   Part C: A tiny 385 WU unconfirmed 0xda tx declaring BUDGET 4000000CU burns
 *           >15,900,000 ticks before failing at its final VERIFY 0.
 *   Part D: A leaf declaring 4,000,000 CU cannot be spent with an ordinary
 *           second input. A 0xda input declaring 0 CU still fits.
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

int main(void) {
    /* 0xda program header declaring BUDGET 4,000,000 CU (regions=0, routines=0):
     *   first = 0x80 (budget bit set, counts=0)
     *   uleb128(4000000) = 0x80 0x92 0xf4 0x01
     */
    const uint8_t prog_budget_4m[] = {0x80, 0x80, 0x92, 0xf4, 0x01};
    const RsSpan span_4m = {prog_budget_4m, sizeof(prog_budget_4m)};

    /* ---- Part A: Double-stacking block weight (0xc0) + 4M CU (0xda) ---- */
    uint32_t block_cu = RS_BLOCK_COMPUTE_LIMIT; /* 4,000,000 CU */
    uint32_t tx1_ticks = 999, tx2_ticks = 0;

    /* Tx 1: 3,999,628 WU Tapscript 0xc0 tx (e.g. 16 inputs of ~249,800 B witness, program=NULL) */
    RsComputeInput tx1_inputs[16];
    for (int i = 0; i < 16; ++i) {
        tx1_inputs[i].physical_witness_bytes = 249700;
        tx1_inputs[i].program = NULL;
    }
    if (!rs_reserve_transaction(&block_cu, tx1_inputs, 16, &tx1_ticks)) {
        fprintf(stderr, "FAIL: Part A tx1 reservation rejected\n");
        return 1;
    }

    /* Tx 2: 1-in 1-out P2MR depth-1 (33B ctrl) -> P2WPKH tx with 5B prog_budget_4m:
     *   non-witness = 82 B (328 WU); witness = 2 + 1 + 1 + (1+5) + (1+33) = 44 WU -> 372 WU total */
    const size_t tx2_phys_wit = 1 + 1 + (1 + sizeof(prog_budget_4m)) + (1 + 33); /* 42 B */
    const size_t tx2_wu = 82 * 4 + 2 + tx2_phys_wit; /* 372 WU */
    RsComputeInput tx2_inputs[1] = {{tx2_phys_wit, &span_4m}};
    if (!rs_reserve_transaction(&block_cu, tx2_inputs, 1, &tx2_ticks)) {
        fprintf(stderr, "FAIL: Part A tx2 reservation rejected\n");
        return 1;
    }

    printf("[Part A] Double-stacking independent block limits:\n");
    printf("  Tx 1 (16 non-0xda inputs, ~3,999,628 WU): reserved %u ticks, block_cu left = %u\n",
           tx1_ticks, block_cu + tx2_ticks / RS_TICKS_PER_CU);
    printf("  Tx 2 (1 0xda input, %zu WU, BUDGET 4M CU): reserved %u ticks, block_cu left = %u\n",
           tx2_wu, tx2_ticks, block_cu);
    if (tx1_ticks != 0 || tx2_ticks != 16000000u || block_cu != 0) {
        fprintf(stderr, "FAIL: Part A assertions failed\n");
        return 1;
    }

    /* ---- Part B: Unexcluded non-0xda sibling CU harvesting ---- */
    const uint8_t prog_budget_0[] = {0x80, 0x00}; /* BUDGET 0 CU */
    const RsSpan span_0 = {prog_budget_0, sizeof(prog_budget_0)};
    block_cu = RS_BLOCK_COMPUTE_LIMIT;
    uint32_t sibling_ticks = 0;
    RsComputeInput mixed_inputs[2] = {
        {10, &span_0},        /* tiny 0xda input declaring BUDGET 0 CU */
        {3999000, NULL},      /* huge non-0xda (0xc0/v0) sibling witness */
    };
    if (!rs_reserve_transaction(&block_cu, mixed_inputs, 2, &sibling_ticks)) {
        fprintf(stderr, "FAIL: Part B mixed reservation rejected\n");
        return 1;
    }
    const uint32_t expected_sibling_ticks = 4u * (164u + 3999000u); /* 15,996,656 ticks */
    printf("[Part B] Unexcluded non-0xda sibling CU pooling:\n");
    printf("  Input 0 (0xda, BUDGET 0CU) + Input 1 (non-0xda, W=3,999,000 B):\n");
    printf("  rs_reserve_transaction granted %u ticks to the 0xda pool (expected %u)\n",
           sibling_ticks, expected_sibling_ticks);
    if (sibling_ticks != expected_sibling_ticks) {
        fprintf(stderr, "FAIL: Part B assertion failed\n");
        return 1;
    }

    /* ---- Part C: Tiny late-failing mempool CPU transaction ----
     * 18-byte program, 385 WU for a 1-in 1-out P2MR depth-1 tx. The control below
     * differs only in its last VERIFY and reports the ticks spent.
     */
    const uint8_t late_fail_prog[] = {
        0x80, 0x80, 0x92, 0xf4, 0x01,       /* BUDGET 4,000,000 CU */
        0x50, 0x7a, 0x08,                   /* REPEAT 123x, body 8 B */
        0x50, 0xff, 0x05,                   /*   REPEAT 256x, body 5 B */
        0x50, 0xfb, 0x02,                   /*     REPEAT 252x, body 2 B */
        0x52, 0x11,                         /*       VERIFY 1 */
        0x52, 0x10                          /* VERIFY 0 (fails) */
    };
    const uint8_t ctrl[33] = {0xdb}; /* depth-1 P2MR control block (0xda | 1) */
    const RsSpan items[3] = {
        {NULL, 0},
        {late_fail_prog, sizeof(late_fail_prog)},
        {ctrl, sizeof(ctrl)},
    };
    const size_t part_c_phys_wit = 1 + 1 + (1 + sizeof(late_fail_prog)) + (1 + sizeof(ctrl));
    const size_t part_c_wu = 82 * 4 + 2 + part_c_phys_wit;

    block_cu = RS_BLOCK_COMPUTE_LIMIT;
    uint32_t rem_ticks = 0;
    const RsSpan span_late = {late_fail_prog, sizeof(late_fail_prog)};
    RsComputeInput late_in[1] = {{part_c_phys_wit, &span_late}};
    if (!rs_reserve_transaction(&block_cu, late_in, 1, &rem_ticks) || rem_ticks != 16000000u) {
        fprintf(stderr, "FAIL: Part C reservation failed\n");
        return 1;
    }

    RsWorkspace *ws = rs_workspace_create_memory(0);
    RsVerifier v = {0};
    v.authenticate = always_auth;
    RsResult res = {0};

    uint64_t t0 = now_ns();
    bool ok_fail = rs_verify_pooled(ws, &v, items, 3, sizeof(late_fail_prog), &rem_ticks, &res);
    double fail_ms = (double)(now_ns() - t0) / 1e6;

    /* Control check: flip final byte 0x10 -> 0x11 (VERIFY 1) to verify exact ticks burned right before failure */
    uint8_t pass_prog[sizeof(late_fail_prog)];
    memcpy(pass_prog, late_fail_prog, sizeof(late_fail_prog));
    pass_prog[sizeof(pass_prog) - 1] = 0x11;
    const RsSpan items_pass[3] = {{NULL, 0}, {pass_prog, sizeof(pass_prog)}, {ctrl, sizeof(ctrl)}};
    uint32_t rem_pass = 16000000u;
    RsResult res_pass = {0};
    bool ok_pass = rs_verify_pooled(ws, &v, items_pass, 3, sizeof(pass_prog), &rem_pass, &res_pass);
    rs_workspace_destroy(ws);

    printf("[Part C] Late-failing tiny mempool CPU tx:\n");
    printf("  Program size = %zu B (1-in 1-out tx = %zu WU, BUDGET 4,000,000 CU)\n",
           sizeof(late_fail_prog), part_c_wu);
    printf("  Failing tx : ok=%d, remaining_ticks=%u, elapsed=%.2f ms (dispatches=%u prior to VERIFY 0)\n",
           ok_fail, rem_ticks, fail_ms, res_pass.dispatches - 1);
    printf("  Control (+1): ok=%d, spent=%u / 16,000,000 ticks, dispatches=%u\n",
           ok_pass, res_pass.spent, res_pass.dispatches);

    if (ok_fail || rem_ticks != 0 || !ok_pass || res_pass.spent < 15900000u) {
        fprintf(stderr, "FAIL: Part C assertions failed\n");
        return 1;
    }

    /* ---- Part D: Maximal declaration blocks an ordinary second input ---- */
    uint32_t cu = RS_BLOCK_COMPUTE_LIMIT, ticks = 0;
    const RsComputeInput with_fee_input[2] = {{tx2_phys_wit, &span_4m}, {66, NULL}};
    const bool fee_ok = rs_reserve_transaction(&cu, with_fee_input, 2, &ticks);
    cu = RS_BLOCK_COMPUTE_LIMIT;
    const RsComputeInput with_zero_input[2] = {{tx2_phys_wit, &span_4m}, {tx2_phys_wit, &span_0}};
    const bool zero_ok = rs_reserve_transaction(&cu, with_zero_input, 2, &ticks);
    printf("[Part D] A leaf declaring 4,000,000 CU with a second input:\n");
    printf("  Ordinary input (W=66 B): admitted=%d\n", fee_ok);
    printf("  0xda input, BUDGET 0 CU: admitted=%d\n", zero_ok);
    if (fee_ok || !zero_ok) {
        fprintf(stderr, "FAIL: Part D assertions failed\n");
        return 1;
    }
    printf("REPRODUCED: Issue 02 verified.\n");
    return 0;
}
