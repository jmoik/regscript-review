/* Issue 06 C helper:
 * Decodes a compact Zstd P2 item with upstream z16_size() + z16_decode_p2(),
 * reconstructs the decoded program bytes, and executes upstream rs_verify_pooled().
 */
#include "register_script.h"
#include "z16.h"
#include "sha256.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t total;
    bool oob;
} CollectCtx;

static void collect_page(void *arg, size_t offset, const uint8_t *data, size_t len) {
    CollectCtx *c = (CollectCtx *)arg;
    if (offset + len > c->cap) {
        c->oob = true;
        return;
    }
    memcpy(c->buf + offset, data, len);
    c->total += len;
}

typedef bool (*AuthFn)(void *, RsSpan, RsSpan, RsSpan);

static bool digest_cb(void *user, const RsSpan *parts, size_t count, uint8_t *out) {
    (void)user;
    sha256_segments(parts, count, out);
    return true;
}

/* Decode z16 P2 item (selector byte + body), verify decoded size == expected_len,
 * and run rs_verify_pooled on [stream, decoded_prog, ctrl, annex].
 * Returns:
 *   1 if z16_decode_p2 + rs_verify_pooled ACCEPTED
 *   0 if rs_verify_pooled REJECTED
 *  -1 if z16 decoding failed
 *  -2 on allocation error
 */
int issue03_c_decode_and_verify(
    const uint8_t *stream, size_t stream_len,
    const uint8_t *comp_item, size_t comp_len,
    const uint8_t *ctrl, size_t ctrl_len,
    const uint8_t *annex, size_t annex_len,
    uint32_t initial_ticks,
    AuthFn auth_cb,
    uint32_t *out_spent,
    uint32_t *out_dispatches)
{
    if (comp_len < 2 || comp_item[0] != 0x04) return -1;
    const uint8_t *body = comp_item + 1;
    size_t body_len = comp_len - 1;

    size_t decoded_len = 0;
    if (!z16_size(body, body_len, &decoded_len) || decoded_len == 0) return -1;

    uint8_t *decoded = (uint8_t *)malloc(decoded_len);
    uint8_t *slots = (uint8_t *)malloc(131072);
    Z16Workspace *zwork = (Z16Workspace *)malloc(sizeof(Z16Workspace));
    if (!decoded || !slots || !zwork) {
        free(decoded); free(slots); free(zwork);
        return -2;
    }

    CollectCtx ctx = {decoded, decoded_len, 0, false};
    bool dec_ok = z16_decode_p2(zwork, body, body_len, slots, decoded_len, collect_page, &ctx)
               && !ctx.oob && ctx.total == decoded_len;
    free(zwork);
    free(slots);
    if (!dec_ok) {
        free(decoded);
        return -1;
    }

    RsWorkspace *ws = rs_workspace_create_memory(0);
    if (!ws) {
        free(decoded);
        return -2;
    }

    RsVerifier v = {0};
    v.version = 2;
    v.lock_time = 0;
    v.sequence = 0xffffffffu;
    v.authenticate = auth_cb;
    v.digest = digest_cb;

    RsSpan items[4] = {
        {stream, stream_len},
        {decoded, decoded_len},
        {ctrl, ctrl_len},
        {annex, annex_len},
    };
    size_t count = annex_len ? 4 : 3;
    uint32_t rem = initial_ticks;
    RsResult res = {0};
    bool ok = rs_verify_pooled(ws, &v, items, count, comp_len, &rem, &res);

    if (out_spent) *out_spent = res.spent;
    if (out_dispatches) *out_dispatches = res.dispatches;

    rs_workspace_destroy(ws);
    free(decoded);
    return ok ? 1 : 0;
}
