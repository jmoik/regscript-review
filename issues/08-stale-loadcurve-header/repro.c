/* Issue 08 Reproduction:
 * `b0 23`, which register-curves.md L195 calls the interpreter's LOADCURVE
 * header, is a SUCCESS marker. `55`, the header in the same file's table, works.
 * Each program loads secp256k1 (00 00), then runs `VERIFY` on 0 (0x10) or 1 (0x11).
 */
#include "register_script.h"
#include <stdio.h>

static bool always_auth(void *user, RsSpan prog, RsSpan ctrl, RsSpan annex) {
    (void)user; (void)prog; (void)ctrl; (void)annex;
    return true;
}

static bool run(RsWorkspace *ws, const uint8_t *prog, size_t len, RsResult *res) {
    const uint8_t ctrl[33] = {0xdb};
    const RsSpan items[3] = {{NULL, 0}, {prog, len}, {ctrl, sizeof(ctrl)}};
    RsVerifier v = {0};
    v.authenticate = always_auth;
    return rs_verify(ws, &v, items, 3, res);
}

int main(void) {
    const uint8_t stale_fail[]   = {0x00, 0xb0, 0x23, 0x00, 0x00, 0x52, 0x10}; /* b0 23 00 00; VERIFY 0 */
    const uint8_t current_fail[] = {0x00, 0x55, 0x00, 0x00, 0x52, 0x10};       /* 55 00 00; VERIFY 0 */
    const uint8_t current_pass[] = {0x00, 0x55, 0x00, 0x00, 0x52, 0x11};       /* 55 00 00; VERIFY 1 */
    RsResult stale = {0}, fail = {0}, pass = {0};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    if (!ws) { fprintf(stderr, "FAIL: workspace alloc\n"); return 1; }

    bool ok_stale = run(ws, stale_fail, sizeof(stale_fail), &stale);
    bool ok_fail = run(ws, current_fail, sizeof(current_fail), &fail);
    bool ok_pass = run(ws, current_pass, sizeof(current_pass), &pass);
    rs_workspace_destroy(ws);

    printf("  b0 23, then a failing VERIFY : accepted=%d (dispatches=%u)\n", ok_stale, stale.dispatches);
    printf("  55, then a failing VERIFY    : accepted=%d\n", ok_fail);
    printf("  55, then a passing VERIFY    : accepted=%d (dispatches=%u)\n", ok_pass, pass.dispatches);
    if (!ok_stale || stale.dispatches != 0 || ok_fail || !ok_pass || pass.dispatches != 2) {
        fprintf(stderr, "FAIL: Issue 08 assertions failed\n");
        return 1;
    }
    printf("REPRODUCED: Issue 08 verified.\n");
    return 0;
}
