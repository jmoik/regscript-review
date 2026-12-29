/* Design 06 Demonstration:
 *   Part A: Silent-pass exit when VERIFY is omitted after a failing
 *           BIP340SCHNORR or EQUAL instruction.
 *   Part B: A dead-code forward routine call (`IF 0 { CALL f1 }`) inside an
 *           UNCALLED routine `f0` triggers scan-time SUCCESS_MARKER and
 *           unconditionally ACCEPTS a leaf whose MAIN requires a valid
 *           BIP340SCHNORR signature (0 dispatches, 0 signature checks).
 *   Part C: The reserved timelock modes (5a xx, 5b xx) do nothing.
 */
#include "register_script.h"
#include <stdio.h>
#include <string.h>

static bool always_auth(void *user, RsSpan prog, RsSpan ctrl, RsSpan annex) {
    (void)user; (void)prog; (void)ctrl; (void)annex;
    return true;
}

static bool schnorr_always_invalid(void *user, const RsCurve *c, RsSpan pk, RsSpan sig, RsSpan msg, bool *valid) {
    unsigned *calls = (unsigned *)user;
    if (calls) ++(*calls);
    (void)c; (void)pk; (void)sig; (void)msg;
    *valid = false; /* Signature is cryptographically INVALID */
    return true;
}

int main(void) {
    const uint8_t ctrl[33] = {0xdb};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    if (!ws) { fprintf(stderr, "FAIL: workspace alloc\n"); return 1; }

    unsigned sig_calls = 0;
    RsVerifier v = {0};
    v.user = &sig_calls;
    v.authenticate = always_auth;
    v.schnorr = schnorr_always_invalid;

    /* ---- Part A: Silent-pass exit without VERIFY ---- */
    /* A1: LOADCURVE secp256k1; r0 = BIP340SCHNORR(...) [no VERIFY r0] */
    const uint8_t prog_no_verify_sig[] = {
        0x00,                               /* header: 0 regions, 0 routines */
        0x55, 0x00, 0x00,                   /* LOADCURVE secp256k1 */
        0xb0, 0x24, 0x2c, 0x2e, 0x2c        /* r0 = BIP340SCHNORR(32B 0, 64B 0, 32B 0) -> *valid=false */
    };
    const RsSpan items_a1[3] = {{NULL, 0}, {prog_no_verify_sig, sizeof(prog_no_verify_sig)}, {ctrl, sizeof(ctrl)}};
    RsResult res_a1 = {0};
    sig_calls = 0;
    bool ok_a1 = rs_verify(ws, &v, items_a1, 3, &res_a1);
    unsigned a1_calls = sig_calls;

    /* A2: r0 = EQUAL(0, 1) [no VERIFY r0] */
    const uint8_t prog_no_verify_eq[] = {
        0x00,
        0xb0, 0x02, 0x10, 0x11              /* r0 = EQUAL(0x00, 0x01) -> false */
    };
    const RsSpan items_a2[3] = {{NULL, 0}, {prog_no_verify_eq, sizeof(prog_no_verify_eq)}, {ctrl, sizeof(ctrl)}};
    bool ok_a2 = rs_verify(ws, &v, items_a2, 3, NULL);

    printf("[Part A] Silent-pass exit when VERIFY is omitted:\n");
    printf("  BIP340SCHNORR (*valid=false, no VERIFY): accepted=%d (sig_cb_calls=%u, spent=%u)\n",
           ok_a1, a1_calls, res_a1.spent);
    printf("  EQUAL(0, 1)   (result=false, no VERIFY): accepted=%d\n", ok_a2);

    /* ---- Part B: Dead-code forward routine call bypasses signature check in MAIN ----
     * Directory header: 0x10 -> regions=0, routines=2
     * Routine table:
     *   f0: len=6, arity=0 -> uleb32(6*16 + 0) = 0x60
     *   f1: len=2, arity=0 -> uleb32(2*16 + 0) = 0x20
     * Control f0 (6 B): 53 10 02 00 52 11  -> IF 0 { VERIFY 1 }  (dead branch, uncalled)
     * Buggy   f0 (6 B): 53 10 02 00 5c 01  -> IF 0 { CALL f1  }  (dead forward call, uncalled)
     * f1         (2 B): 52 11              -> VERIFY 1
     * MAIN      (10 B): 55 00 00  b0 24 2c 2e 2c  52 00
     *                   LOADCURVE secp256k1; r0 = BIP340SCHNORR(...); VERIFY r0
     */
    const uint8_t prog_b_ctrl[] = {
        0x10, 0x60, 0x20,
        0x53, 0x10, 0x02, 0x00, 0x52, 0x11, /* f0: IF 0 { VERIFY 1 } */
        0x52, 0x11,                         /* f1: VERIFY 1 */
        0x55, 0x00, 0x00,                   /* MAIN: LOADCURVE secp256k1 */
        0xb0, 0x24, 0x2c, 0x2e, 0x2c,       /*       r0 = BIP340SCHNORR(...) (*valid=false) */
        0x52, 0x00                          /*       VERIFY r0 (must reject) */
    };
    uint8_t prog_b_bypass[sizeof(prog_b_ctrl)];
    memcpy(prog_b_bypass, prog_b_ctrl, sizeof(prog_b_ctrl));
    /* Flip dead branch inside uncalled f0 from `VERIFY 1` (52 11) to `CALL f1` (5c 01): */
    prog_b_bypass[7] = 0x5c;
    prog_b_bypass[8] = 0x01;

    const RsSpan items_b_ctrl[3]   = {{NULL, 0}, {prog_b_ctrl, sizeof(prog_b_ctrl)}, {ctrl, sizeof(ctrl)}};
    const RsSpan items_b_bypass[3] = {{NULL, 0}, {prog_b_bypass, sizeof(prog_b_bypass)}, {ctrl, sizeof(ctrl)}};

    RsResult res_b_ctrl = {0}, res_b_bypass = {0};
    sig_calls = 0;
    bool ok_b_ctrl = rs_verify(ws, &v, items_b_ctrl, 3, &res_b_ctrl);
    unsigned ctrl_calls = sig_calls;

    sig_calls = 0;
    bool ok_b_bypass = rs_verify(ws, &v, items_b_bypass, 3, &res_b_bypass);
    unsigned bypass_calls = sig_calls;

    printf("[Part B] Dead-code forward routine call in uncalled f0 bypasses MAIN signature check:\n");
    printf("  Control (f0 has IF 0 { VERIFY 1 }): accepted=%d (sig_cb_calls=%u)\n",
           ok_b_ctrl, ctrl_calls);
    printf("  Bypass  (f0 has IF 0 { CALL f1  }): accepted=%d (sig_cb_calls=%u, dispatches=%u)\n",
           ok_b_bypass, bypass_calls, res_b_bypass.dispatches);

    /* ---- Part C: Reserved timelock modes are no-ops ---- */
    const uint8_t prog_5a[] = {0x00, 0x5a, 0x11}, prog_5b[] = {0x00, 0x5b, 0xff};
    const RsSpan items_5a[3] = {{NULL, 0}, {prog_5a, sizeof(prog_5a)}, {ctrl, sizeof(ctrl)}};
    const RsSpan items_5b[3] = {{NULL, 0}, {prog_5b, sizeof(prog_5b)}, {ctrl, sizeof(ctrl)}};
    const bool ok_5a = rs_verify(ws, &v, items_5a, 3, NULL), ok_5b = rs_verify(ws, &v, items_5b, 3, NULL);
    printf("[Part C] Reserved timelock modes:\n");
    printf("  5a 11: accepted=%d, 5b ff: accepted=%d\n", ok_5a, ok_5b);

    rs_workspace_destroy(ws);

    if (!ok_a1 || a1_calls != 1 || !ok_a2 ||
        ok_b_ctrl || ctrl_calls != 1 ||
        !ok_b_bypass || bypass_calls != 0 || res_b_bypass.dispatches != 0 ||
        !ok_5a || !ok_5b) {
        fprintf(stderr, "FAIL: Design 06 assertions failed\n");
        return 1;
    }
    printf("VERIFIED: Design 06 behaviour demonstrated.\n");
    return 0;
}
