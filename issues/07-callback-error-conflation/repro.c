/* Issue 07 Reproduction:
 * Demonstrates that missing mandatory callbacks and transient host crypto/OOM
 * failures produce outputs bit-for-bit identical to consensus-invalid spends
 * (ok == false, rs_workspace_error(ws) == RS_WORKSPACE_OK, zeroed RsResult,
 * zeroed remaining_ticks).
 */
#include "register_script.h"
#include "openssl_hash.h"
#include <stdio.h>
#include <string.h>

static bool always_auth(void *user, RsSpan prog, RsSpan ctrl, RsSpan annex) {
    (void)user; (void)prog; (void)ctrl; (void)annex;
    return true;
}

static bool dummy_sighash(void *user, uint8_t flag, uint32_t site, uint8_t out[32]) {
    (void)user; (void)flag; (void)site;
    memset(out, 0x42, 32);
    return true;
}

static bool schnorr_valid_false(void *user, const RsCurve *c, RsSpan pk, RsSpan sig, RsSpan msg, bool *valid) {
    (void)user; (void)c; (void)pk; (void)sig; (void)msg;
    *valid = false; /* Mathematical verification succeeded: signature is consensus-invalid */
    return true;
}

static bool schnorr_valid_true(void *user, const RsCurve *c, RsSpan pk, RsSpan sig, RsSpan msg, bool *valid) {
    (void)user; (void)c; (void)pk; (void)sig; (void)msg;
    *valid = true;
    return true;
}

/* Mirrors upstream interpreter/native_curve.c L188-209 (rs_native_schnorr):
 * ignores void *user and returns false on allocation/OpenSSL failure. */
static bool schnorr_transient_oom(void *user, const RsCurve *c, RsSpan pk, RsSpan sig, RsSpan msg, bool *valid) {
    (void)user; (void)c; (void)pk; (void)sig; (void)msg; (void)valid;
    return false;
}

/* Mirrors upstream interpreter/openssl_hash.c L17-23 (rs_openssl_digest):
 * ignores void *user and returns false on OpenSSL failure. */
static bool digest_transient_err(void *user, const RsSpan *parts, size_t count, uint8_t *out) {
    (void)user; (void)parts; (void)count; (void)out;
    return false;
}

int main(void) {
    const uint8_t ctrl[33] = {0xdb};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    if (!ws) { fprintf(stderr, "FAIL: workspace alloc\n"); return 1; }

    /* ---- Part A: Missing mandatory callbacks (NULL) ---- */
    /* Valid HASH program: r0 = SHA256(32 zero bytes) */
    const uint8_t prog_hash[] = {0x00, 0x10, 0x3f, 0x2c};
    const RsSpan items_hash[3] = {{NULL, 0}, {prog_hash, sizeof(prog_hash)}, {ctrl, sizeof(ctrl)}};

    /* Valid SIGHASH program: r0 = SIGHASH(DEFAULT) */
    const uint8_t prog_sighash[] = {0x00, 0xd0, 0x00};
    const RsSpan items_sh[3] = {{NULL, 0}, {prog_sighash, sizeof(prog_sighash)}, {ctrl, sizeof(ctrl)}};

    /* Valid BIP340SCHNORR + VERIFY program */
    const uint8_t prog_sig[] = {
        0x00,                               /* header: 0 regions, 0 routines */
        0x55, 0x00, 0x00,                   /* LOADCURVE secp256k1 */
        0xb0, 0x24, 0x2c, 0x2e, 0x2c,       /* r0 = BIP340SCHNORR(32B 0, 64B 0, 32B 0) */
        0x52, 0x00                          /* VERIFY r0 */
    };
    const RsSpan items_sig[3] = {{NULL, 0}, {prog_sig, sizeof(prog_sig)}, {ctrl, sizeof(ctrl)}};

    RsVerifier v_ctrl = {0};
    v_ctrl.authenticate = always_auth;
    v_ctrl.digest = rs_openssl_digest;
    v_ctrl.sighash = dummy_sighash;
    v_ctrl.schnorr = schnorr_valid_true;

    /* Confirm all three programs are genuinely valid when callbacks are wired */
    if (!rs_verify(ws, &v_ctrl, items_hash, 3, NULL) ||
        !rs_verify(ws, &v_ctrl, items_sh, 3, NULL) ||
        !rs_verify(ws, &v_ctrl, items_sig, 3, NULL)) {
        fprintf(stderr, "FAIL: control valid runs failed\n");
        rs_workspace_destroy(ws);
        return 1;
    }

    RsVerifier v_null = {0};
    v_null.authenticate = always_auth; /* digest, sighash, schnorr all NULL */

    bool ok_null_hash = rs_verify(ws, &v_null, items_hash, 3, NULL);
    RsWorkspaceError err_null_hash = rs_workspace_error(ws);

    bool ok_null_sh = rs_verify(ws, &v_null, items_sh, 3, NULL);
    RsWorkspaceError err_null_sh = rs_workspace_error(ws);

    bool ok_null_sig = rs_verify(ws, &v_null, items_sig, 3, NULL);
    RsWorkspaceError err_null_sig = rs_workspace_error(ws);

    printf("[Part A] Missing mandatory callbacks (NULL):\n");
    printf("  HASH          with digest=NULL  : ok=%d, ws_error=%d (RS_WORKSPACE_OK=%d)\n",
           ok_null_hash, (int)err_null_hash, (int)RS_WORKSPACE_OK);
    printf("  SIGHASH       with sighash=NULL : ok=%d, ws_error=%d (RS_WORKSPACE_OK=%d)\n",
           ok_null_sh, (int)err_null_sh, (int)RS_WORKSPACE_OK);
    printf("  BIP340SCHNORR with schnorr=NULL : ok=%d, ws_error=%d (RS_WORKSPACE_OK=%d)\n",
           ok_null_sig, (int)err_null_sig, (int)RS_WORKSPACE_OK);

    /* ---- Part B: Consensus-invalid signature vs transient host OOM ---- */
    RsVerifier v_bad_sig = v_ctrl;
    v_bad_sig.schnorr = schnorr_valid_false;
    uint32_t rem_bad_sig = 10000;
    RsResult res_bad_sig = {1, 2, 3, 4, 5};
    bool ok_bad_sig = rs_verify_pooled(ws, &v_bad_sig, items_sig, 3, sizeof(prog_sig), &rem_bad_sig, &res_bad_sig);
    RsWorkspaceError err_bad_sig = rs_workspace_error(ws);

    RsVerifier v_oom_sig = v_ctrl;
    v_oom_sig.schnorr = schnorr_transient_oom;
    uint32_t rem_oom_sig = 10000;
    RsResult res_oom_sig = {1, 2, 3, 4, 5};
    bool ok_oom_sig = rs_verify_pooled(ws, &v_oom_sig, items_sig, 3, sizeof(prog_sig), &rem_oom_sig, &res_oom_sig);
    RsWorkspaceError err_oom_sig = rs_workspace_error(ws);

    RsVerifier v_err_hash = v_ctrl;
    v_err_hash.digest = digest_transient_err;
    uint32_t rem_err_hash = 10000;
    RsResult res_err_hash = {1, 2, 3, 4, 5};
    bool ok_err_hash = rs_verify_pooled(ws, &v_err_hash, items_hash, 3, sizeof(prog_hash), &rem_err_hash, &res_err_hash);
    RsWorkspaceError err_err_hash = rs_workspace_error(ws);

    bool identical = (ok_bad_sig == ok_oom_sig) &&
                     (err_bad_sig == err_oom_sig) &&
                     (rem_bad_sig == rem_oom_sig) &&
                     (memcmp(&res_bad_sig, &res_oom_sig, sizeof(RsResult)) == 0);

    printf("[Part B] Consensus-invalid spend vs transient host OOM/crypto failure:\n");
    printf("  Bad signature (valid=false): ok=%d, ws_err=%d, rem=%u, spent=%u\n",
           ok_bad_sig, (int)err_bad_sig, rem_bad_sig, res_bad_sig.spent);
    printf("  Host OOM (schnorr=false)   : ok=%d, ws_err=%d, rem=%u, spent=%u\n",
           ok_oom_sig, (int)err_oom_sig, rem_oom_sig, res_oom_sig.spent);
    printf("  Host err (digest=false)    : ok=%d, ws_err=%d, rem=%u, spent=%u\n",
           ok_err_hash, (int)err_err_hash, rem_err_hash, res_err_hash.spent);
    printf("  Observable states bit-for-bit identical? %s\n", identical ? "YES" : "NO");

    rs_workspace_destroy(ws);

    if (ok_null_hash || err_null_hash != RS_WORKSPACE_OK ||
        ok_null_sh   || err_null_sh   != RS_WORKSPACE_OK ||
        ok_null_sig  || err_null_sig  != RS_WORKSPACE_OK ||
        ok_bad_sig   || ok_oom_sig    || ok_err_hash ||
        !identical) {
        fprintf(stderr, "FAIL: Issue 07 assertions failed\n");
        return 1;
    }
    printf("REPRODUCED: Issue 07 verified.\n");
    return 0;
}
