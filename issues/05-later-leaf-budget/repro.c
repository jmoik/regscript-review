/* Issue 05 Reproduction:
 * One transaction spends a 0xda leaf (input A) and a later RegScript leaf (input B)
 * that uses "the base RegScript rules" (register-script-legacy-hashes.md L31).
 *   Old node: does not know B's leaf version, so B counts as 164 + W (program = NULL).
 *   New node: reads B's BUDGET header. Upstream does not implement such a leaf, so
 *             this is modelled by passing B's program to the same function.
 *   Part A: B declares 1,000 CU. Input A runs out of budget on old nodes only.
 *   Part B: B declares 0 CU. With 300 CU left in the block, only new nodes accept.
 */
#include "register_script.h"
#include <stdio.h>
#include <string.h>

static bool always_auth(void *user, RsSpan prog, RsSpan ctrl, RsSpan annex) {
    (void)user; (void)prog; (void)ctrl; (void)annex;
    return true;
}

/* Witness: item count, empty stream, program (< 253 B), 33-byte control block. */
static size_t witness_bytes(size_t program) { return 1 + 1 + (1 + program) + (1 + 33); }

/* Input A: 4 loops of 256 one-byte moves, 2,060 ticks. */
static const uint8_t prog_a[] = {
    0x00,
    0x50, 0xff, 0x03, 0xb0, 0x15, 0x11,
    0x50, 0xff, 0x03, 0xb0, 0x15, 0x11,
    0x50, 0xff, 0x03, 0xb0, 0x15, 0x11,
    0x50, 0xff, 0x03, 0xb0, 0x15, 0x11
};

static bool reserve(uint32_t *block_cu, RsSpan b, bool upgraded, uint32_t *ticks) {
    const RsSpan a = {prog_a, sizeof(prog_a)};
    const RsComputeInput inputs[2] = {
        {witness_bytes(a.len), &a},
        {witness_bytes(b.len), upgraded ? &b : NULL},
    };
    return rs_reserve_transaction(block_cu, inputs, 2, ticks);
}

static bool run_a(RsWorkspace *ws, uint32_t ticks) {
    const uint8_t ctrl[33] = {0xdb};
    const RsSpan items[3] = {{NULL, 0}, {prog_a, sizeof(prog_a)}, {ctrl, sizeof(ctrl)}};
    RsVerifier v = {0};
    v.authenticate = always_auth;
    return rs_verify_pooled(ws, &v, items, 3, sizeof(prog_a), &ticks, NULL);
}

int main(void) {
    /* RIPEMD160 r0 z"" (b0 10 20) behind a BUDGET header (0x80, ULEB128 amount). */
    const uint8_t b_1000[] = {0x80, 0xe8, 0x07, 0xb0, 0x10, 0x20};
    const uint8_t b_0[] = {0x80, 0x00, 0xb0, 0x10, 0x20};
    const RsSpan more = {b_1000, sizeof(b_1000)}, less = {b_0, sizeof(b_0)};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    if (!ws) { fprintf(stderr, "FAIL: workspace alloc\n"); return 1; }

    bool a_ok[2], block_ok[2];
    uint32_t pool[2] = {0, 0};
    for (int upgraded = 0; upgraded < 2; ++upgraded) {
        uint32_t cu = RS_BLOCK_COMPUTE_LIMIT, unused = 0;
        if (!reserve(&cu, more, upgraded, &pool[upgraded])) {
            fprintf(stderr, "FAIL: Part A reservation rejected\n");
            return 1;
        }
        a_ok[upgraded] = run_a(ws, pool[upgraded]);
        cu = 300;
        block_ok[upgraded] = reserve(&cu, less, upgraded, &unused);
    }
    rs_workspace_destroy(ws);

    printf("[Part A] Later leaf declares BUDGET 1,000 CU:\n");
    printf("  Old node: pool=%u ticks, input A accepted=%d\n", pool[0], a_ok[0]);
    printf("  New node: pool=%u ticks, input A accepted=%d\n", pool[1], a_ok[1]);
    printf("[Part B] Later leaf declares BUDGET 0 CU, 300 CU left in the block:\n");
    printf("  Old node: transaction fits=%d\n", block_ok[0]);
    printf("  New node: transaction fits=%d\n", block_ok[1]);

    if (a_ok[0] || !a_ok[1] || block_ok[0] || !block_ok[1]) {
        fprintf(stderr, "FAIL: Issue 05 assertions failed\n");
        return 1;
    }
    printf("REPRODUCED: Issue 05 verified.\n");
    return 0;
}
