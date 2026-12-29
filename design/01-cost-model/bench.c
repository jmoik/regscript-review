/* Design 01 Benchmark:
 * Measures real per-tick runtime of RegScript opcodes inside upstream
 * rs_verify_pooled() (plus FILL(0), P-521 OpenSSL, and explicit_curve.c),
 * then scales each workload to a 16,000,000-tick block.
 *
 * Build & run (from repo root, after ./verify_all.sh or with REGSCRIPT_DIR set):
 *   cc -std=c11 -O2 -I"$REGSCRIPT_DIR/interpreter" $(pkg-config --cflags openssl) \
 *      design/01-cost-model/bench.c \
 *      "$REGSCRIPT_DIR"/interpreter/{verify,workspace,memory,values,policy,hash,sha256,openssl_hash,explicit_curve}.c \
 *      $(pkg-config --libs openssl) -o /tmp/bench_cost && /tmp/bench_cost
 *
 * Add -U__ARM_NEON on ARM64 to also measure the portable scalar REDUCE path.
 *
 * To also measure the 80,000-check secp256k1 baseline (requires libsecp256k1):
 *   add -DBENCH_SECP256K1 "$REGSCRIPT_DIR"/interpreter/native_curve.c \
 *       "$REGSCRIPT_DIR"/interpreter/generated/curve_kernels.c \
 *       $(pkg-config --cflags --libs libsecp256k1)
 */
#define _POSIX_C_SOURCE 200809L
#include "register_script.h"
#include "openssl_hash.h"
#include "sha256.h"
#include "explicit_curve.h"
#ifdef BENCH_SECP256K1
#include "native_curve.h"
#endif
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static bool always_auth(void *u, RsSpan p, RsSpan c, RsSpan a) {
    (void)u; (void)p; (void)c; (void)a;
    return true;
}

static bool sw_digest(void *u, const RsSpan *parts, size_t count, uint8_t *out) {
    (void)u;
    sha256_segments(parts, count, out);
    return true;
}

static void bench_prog(const char *name, const uint8_t *prog, size_t plen,
                       const uint8_t *stream, size_t slen,
                       const RsVerifier *v, unsigned reps) {
    const uint8_t ctrl[33] = {0xdb};
    const RsSpan items[3] = {{stream, slen}, {prog, plen}, {ctrl, sizeof(ctrl)}};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    RsResult res = {0};
    uint32_t rem = 16000000u;
    if (!rs_verify_pooled(ws, v, items, 3, plen, &rem, &res)) {
        fprintf(stderr, "FAIL: %s rejected\n", name);
        rs_workspace_destroy(ws);
        exit(1);
    }
    uint64_t t0 = now_ns();
    for (unsigned i = 0; i < reps; ++i) {
        rem = 16000000u;
        if (!rs_verify_pooled(ws, v, items, 3, plen, &rem, &res)) {
            fprintf(stderr, "FAIL: %s timed run failed\n", name);
            rs_workspace_destroy(ws);
            exit(1);
        }
    }
    uint64_t dt = now_ns() - t0;
    rs_workspace_destroy(ws);
    double ns_per_tick = (double)dt / ((double)reps * (double)res.spent);
    double blk_s = ns_per_tick * 16000000.0 / 1e9;
    printf("  %-36s | %7u ticks | %6.2f ns/tick | %6.3f s / 16M-tick block\n",
           name, res.spent, ns_per_tick, blk_s);
}

static size_t emit_const520(uint8_t *buf, unsigned dst, uint8_t seed) {
    size_t p = 0;
    buf[p++] = (uint8_t)(0x20 + dst);
    buf[p++] = 0xfd; buf[p++] = 0x08; buf[p++] = 0x02;
    for (int i = 0; i < 520; ++i) buf[p++] = (uint8_t)(i * 37 + seed);
    return p;
}

static size_t emit_const8(uint8_t *buf, unsigned dst, uint8_t val) {
    size_t p = 0;
    buf[p++] = (uint8_t)(0x20 + dst);
    buf[p++] = 0x08;
    for (int i = 0; i < 8; ++i) buf[p++] = (uint8_t)(val + i);
    return p;
}

static size_t emit_loop2(uint8_t *buf, uint8_t ox_last, uint8_t ix_last,
                         const uint8_t *body, uint8_t blen) {
    size_t p = 0;
    buf[p++] = 0x50; buf[p++] = ox_last; buf[p++] = (uint8_t)(blen + 3);
    buf[p++] = 0x50; buf[p++] = ix_last; buf[p++] = blen;
    memcpy(buf + p, body, blen);
    return p + blen;
}

static void bench_fill520k(const RsVerifier *v) {
    /* 19 B program: FILL(0) u8 m0[520000] with cursor c0, then 126 x 4 KiB-strided writes */
    const uint8_t prog[] = {
        0x01, 0x81, 0x30, 0xc0, 0xde, 0x1f,
        0x20, 0x01, 0x01,
        0x50, 0x7d, 0x07,
        0xb0, 0xa6, 0x00, 0xf8, 0x01, 0x80, 0x40
    };
    const uint8_t ctrl[1] = {0xdb};
    const RsSpan items[3] = {{NULL, 0}, {prog, sizeof(prog)}, {ctrl, sizeof(ctrl)}};
    RsWorkspace *ws = rs_workspace_create_memory(0);
    RsResult res = {0};
    if (!rs_verify(ws, v, items, 3, &res)) {
        fprintf(stderr, "FAIL: FILL(0) 520 kB rejected\n");
        rs_workspace_destroy(ws);
        exit(1);
    }
    const int n_inputs = 21273; /* floor(4,000,000 / 188 WU) */
    uint64_t t0 = now_ns();
    for (int i = 0; i < n_inputs; ++i) {
        if (!rs_verify(ws, v, items, 3, NULL)) {
            fprintf(stderr, "FAIL: FILL(0) loop failed\n");
            rs_workspace_destroy(ws);
            exit(1);
        }
    }
    double blk_s = (double)(now_ns() - t0) / 1e9;
    rs_workspace_destroy(ws);
    printf("  %-36s | %7d inputs| %6.2f us/in   | %6.3f s / 4M-WU block\n",
           "FILL(0) 520 kB calloc + 126 pages", n_inputs, blk_s * 1e6 / n_inputs, blk_s);
}

static size_t build_p521_desc(uint8_t out[1 + 6 * 66]) {
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new();
    BIGNUM *gx = BN_new(), *gy = BN_new(), *n = BN_new();
    EC_GROUP_get_curve(g, p, a, b, ctx);
    EC_POINT_get_affine_coordinates(g, EC_GROUP_get0_generator(g), gx, gy, ctx);
    EC_GROUP_get_order(g, n, ctx);
    out[0] = 66;
    BN_bn2binpad(p,  out + 1 + 0 * 66, 66);
    BN_bn2binpad(a,  out + 1 + 1 * 66, 66);
    BN_bn2binpad(b,  out + 1 + 2 * 66, 66);
    BN_bn2binpad(gx, out + 1 + 3 * 66, 66);
    BN_bn2binpad(gy, out + 1 + 4 * 66, 66);
    BN_bn2binpad(n,  out + 1 + 5 * 66, 66);
    BN_free(p); BN_free(a); BN_free(b); BN_free(gx); BN_free(gy); BN_free(n);
    BN_CTX_free(ctx); EC_GROUP_free(g);
    return 1 + 6 * 66;
}

/* Mirrors OpenSSL P-521 verify path in interpreter/native_curve.c L28-67 */
static int p521_verify_openssl(const EC_GROUP *group, EC_POINT *pub, EC_POINT *nonce,
                               BN_CTX *ctx, const uint8_t *key, const uint8_t *sig,
                               const uint8_t msg[32]) {
    const int w = 66;
    const BIGNUM *n = EC_GROUP_get0_order(group), *p = EC_GROUP_get0_field(group);
    BN_CTX_start(ctx);
    BIGNUM *r = BN_CTX_get(ctx), *s = BN_CTX_get(ctx), *e = BN_CTX_get(ctx);
    BIGNUM *x = BN_CTX_get(ctx), *y = BN_CTX_get(ctx);
    BIGNUM *rhs = BN_CTX_get(ctx), *a = BN_CTX_get(ctx), *b = BN_CTX_get(ctx);
    uint8_t ch[66];
    BN_bin2bn(sig, w, r); BN_bin2bn(sig + w, w, s); BN_bin2bn(key, w, x);
    EC_GROUP_get_curve(group, NULL, a, b, ctx);
    BN_mod_sqr(rhs, x, p, ctx);
    BN_mod_add_quick(rhs, rhs, a, p);
    BN_mod_mul(rhs, rhs, x, p, ctx);
    BN_mod_add_quick(rhs, rhs, b, p);
    BN_copy(a, p); BN_add_word(a, 1); BN_rshift(a, a, 2);
    BN_mod_exp_mont(y, rhs, a, p, ctx, NULL);
    BN_mod_sqr(b, y, p, ctx);
    if (BN_cmp(b, rhs) == 0) {
        if (BN_is_odd(y)) BN_sub(y, p, y);
        EC_POINT_set_affine_coordinates(group, pub, x, y, ctx);
        rs_schnorr_challenge(w, sig, key, msg, ch);
        BN_bin2bn(ch, w, e); BN_nnmod(e, e, n, ctx);
        EC_POINT_invert(group, pub, ctx);
        EC_POINT_mul(group, nonce, s, pub, e, ctx);
        if (!EC_POINT_is_at_infinity(group, nonce))
            EC_POINT_get_affine_coordinates(group, nonce, x, y, ctx);
    }
    int ok = BN_cmp(x, r) == 0 && !BN_is_odd(y);
    BN_CTX_end(ctx);
    return ok;
}

static void bench_curves(void) {
    uint8_t desc[1 + 6 * 66];
    size_t dlen = build_p521_desc(desc);
    const uint8_t *pk = desc + 1 + 3 * 66;
    uint8_t sig[132], msg[32];
    memset(sig, 0x11, sizeof(sig)); sig[0] = 0x00; sig[66] = 0x00;
    memset(msg, 0x22, sizeof(msg));

    const int n_open = 400;
    volatile int sink = 0;
    uint64_t t0 = now_ns();
    for (int i = 0; i < n_open; ++i) {
        sig[10] = (uint8_t)i;
        EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_secp521r1);
        BN_CTX *ctx = BN_CTX_new();
        EC_POINT *pub = EC_POINT_new(g), *nonce = EC_POINT_new(g);
        sink ^= p521_verify_openssl(g, pub, nonce, ctx, pk, sig, msg);
        EC_POINT_free(pub); EC_POINT_free(nonce); BN_CTX_free(ctx); EC_GROUP_free(g);
    }
    double us_percall = (double)(now_ns() - t0) / (n_open * 1e3);

    RsSpan sdesc = {desc, dlen}, spk = {pk, 66}, ssig = {sig, 132}, smsg = {msg, 32};
    RsExplicitCurve ec;
    bool valid = false;
    if (!rs_explicit_prepare(&ec, sdesc)) { fprintf(stderr, "FAIL: explicit prep\n"); exit(1); }
    const int n_exp66 = 50;
    t0 = now_ns();
    for (int i = 0; i < n_exp66; ++i) {
        sig[10] = (uint8_t)i;
        if (!rs_explicit_prepare(&ec, sdesc) || !rs_explicit_check(&ec, spk, ssig, smsg, &valid)) {
            fprintf(stderr, "FAIL: explicit w=66\n");
            exit(1);
        }
        sink ^= valid;
    }
    double us_exp66 = (double)(now_ns() - t0) / (n_exp66 * 1e3);

    /* Worst-case explicit curve: w=20, dense p = 3 mod 4 ((p+1)/4 all 1s), dense s */
    const unsigned w20 = 20;
    uint8_t d20[1 + 6 * 20];
    memset(d20, 0, sizeof(d20));
    d20[0] = (uint8_t)w20;
    memset(d20 + 1, 0xff, w20); d20[1 + w20 - 1] = 0xfb; /* p */
    d20[1 + 1 * w20 + w20 - 1] = 1;                      /* a = 1 */
    memset(d20 + 1 + 2 * w20, 0xff, w20); d20[1 + 3 * w20 - 1] = 0xfa; /* b = p - 1 */
    d20[1 + 3 * w20 + w20 - 1] = 2;                      /* Gx = 2 */
    d20[1 + 4 * w20 + w20 - 1] = 3;                      /* Gy = 3 */
    memset(d20 + 1 + 5 * w20, 0xff, w20);                /* order */
    uint8_t k20[20] = {0}; k20[w20 - 1] = 1;             /* key = 1 -> 1^3+1-1 = 1^2 */
    uint8_t s20[40]; memset(s20, 0, w20); memset(s20 + w20, 0xff, w20); s20[2 * w20 - 1] = 0xfe;
    RsSpan sd20 = {d20, sizeof(d20)}, sk20 = {k20, w20}, ss20 = {s20, sizeof(s20)};
    const int n_exp20 = 150;
    t0 = now_ns();
    for (int i = 0; i < n_exp20; ++i) {
        s20[0] = (uint8_t)i;
        if (!rs_explicit_prepare(&ec, sd20) || !rs_explicit_check(&ec, sk20, ss20, smsg, &valid)) {
            fprintf(stderr, "FAIL: explicit w=20\n");
            exit(1);
        }
        sink ^= valid;
    }
    double us_exp20 = (double)(now_ns() - t0) / (n_exp20 * 1e3);
    (void)sink;

    printf("  %-36s | %7d ticks | %6.1f us/op   | %6.3f s / 16M-tick block\n",
           "Named P-521 OpenSSL (per-call)", 3000, us_percall,
           us_percall * (16000000.0 / 3000.0) / 1e6);
    printf("  %-36s | %7d ticks | %6.1f us/op   | %6.3f s / 16M-tick block\n",
           "Explicit w=20 dense p,s (worst)", 3200, us_exp20,
           us_exp20 * (16000000.0 / 3200.0) / 1e6);
    printf("  %-36s | %7d ticks | %6.1f us/op   | %6.3f s (%5.2f s at 3,000)\n",
           "Explicit w=66 P-521 params", 79796, us_exp66,
           us_exp66 * (16000000.0 / 79796.0) / 1e6, us_exp66 * (16000000.0 / 3000.0) / 1e6);

#ifdef BENCH_SECP256K1
    /* BIP 340 test vector 0, verified via upstream native_curve.c + libsecp256k1 */
    const uint8_t secp_pk[32] = {
        0xf9,0x30,0x8a,0x01,0x92,0x58,0xc3,0x10,0x49,0x34,0x4f,0x85,0xf8,0x9d,0x52,0x29,
        0xb5,0x31,0xc8,0x45,0x83,0x6f,0x99,0xb0,0x86,0x01,0xf1,0x13,0xbc,0xe0,0x36,0xf9
    };
    const uint8_t secp_sig[64] = {
        0xe9,0x07,0x83,0x1f,0x80,0x84,0x8d,0x10,0x69,0xa5,0x37,0x1b,0x40,0x24,0x10,0x36,
        0x4b,0xdf,0x1c,0x5f,0x83,0x07,0xb0,0x08,0x4c,0x55,0xf1,0xce,0x2d,0xca,0x82,0x15,
        0x25,0xf6,0x6a,0x4a,0x85,0xea,0x8b,0x71,0xe4,0x82,0xa7,0x4f,0x38,0x2d,0x2c,0xe5,
        0xeb,0xee,0xe8,0xfd,0xb2,0x17,0x2f,0x47,0x7d,0xf4,0x90,0x0d,0x31,0x05,0x36,0xc0
    };
    const uint8_t secp_msg[32] = {0};
    RsCurve secp_desc = {0, 32, {NULL, 0}};
    RsSpan s_pk = {secp_pk, 32}, s_sig = {secp_sig, 64}, s_msg = {secp_msg, 32};
    const int n_secp = 10000;
    t0 = now_ns();
    for (int i = 0; i < n_secp; ++i) {
        if (!rs_native_schnorr(NULL, &secp_desc, s_pk, s_sig, s_msg, &valid) || !valid) {
            fprintf(stderr, "FAIL: secp256k1 verify\n");
            exit(1);
        }
    }
    double us_secp = (double)(now_ns() - t0) / (n_secp * 1e3);
    printf("  %-36s | %7d ticks | %6.2f us/op   | %6.3f s / 16M-tick block (80k)\n",
           "Named secp256k1 (libsecp256k1)", 200, us_secp, us_secp * 80000.0 / 1e6);
#endif
}

int main(void) {
    RsVerifier v_hw = {0}, v_sw = {0};
    v_hw.authenticate = always_auth;
    v_hw.digest = rs_openssl_digest;
    v_hw.chain = rs_openssl_chain;

    v_sw.authenticate = always_auth;
    v_sw.digest = sw_digest;

    const uint8_t hdr4m[5] = {0x80, 0x80, 0x92, 0xf4, 0x01};
    uint8_t prog[4096], body[256];
    size_t p;

    /* Brief spin so CPU frequency scales up before timing the first row. */
    volatile uint64_t warm = 1;
    uint64_t wt = now_ns();
    while (now_ns() - wt < UINT64_C(150000000)) warm = warm * UINT64_C(6364136223846793005) + 1;
    (void)warm;

    printf("=== RegScript opcode costs scaled to a 16,000,000-tick block ===\n");

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const520(prog + p, 1, 13); p += emit_const520(prog + p, 2, 29);
    for (int i = 0; i < 32; ++i) { body[4*i]=0xa0; body[4*i+1]=0x01; body[4*i+2]=0x02; body[4*i+3]=0xa9; }
    p += emit_loop2(prog + p, 31, 255, body, 128);
    bench_prog("REDUCE HAMMING 520 B (1 tick)", prog, p, NULL, 0, &v_hw, 4);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const520(prog + p, 1, 13); p += emit_const520(prog + p, 2, 29);
    for (int i = 0; i < 32; ++i) { body[4*i]=0xa0; body[4*i+1]=0x01; body[4*i+2]=0x02; body[4*i+3]=0x93; }
    p += emit_loop2(prog + p, 31, 255, body, 128);
    bench_prog("REDUCE L2 520 B (1 tick)", prog, p, NULL, 0, &v_hw, 4);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const8(prog + p, 1, 1); p += emit_const8(prog + p, 2, 7);
    for (int i = 0; i < 32; ++i) { body[4*i]=0xb0; body[4*i+1]=0x04; body[4*i+2]=0x01; body[4*i+3]=0x02; }
    p += emit_loop2(prog + p, 31, 255, body, 128);
    bench_prog("ADD (64-bit, 1 tick)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const8(prog + p, 1, 1); p += emit_const8(prog + p, 2, 7);
    for (int i = 0; i < 32; ++i) { body[4*i]=0xb0; body[4*i+1]=0xb3; body[4*i+2]=0x01; body[4*i+3]=0x02; }
    p += emit_loop2(prog + p, 31, 255, body, 128);
    bench_prog("MUL (64x64->128, 2 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const8(prog + p, 1, 1); p += emit_const8(prog + p, 2, 7);
    for (int i = 0; i < 20; ++i) {
        body[7*i+0]=0xb0; body[7*i+1]=0x0c; body[7*i+2]=0x03;
        body[7*i+3]=0x01; body[7*i+4]=0x02; body[7*i+5]=0x01; body[7*i+6]=0x02;
    }
    p += emit_loop2(prog + p, 31, 255, body, 140);
    bench_prog("MULADD (64x64+64+64, 3 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const520(prog + p, 1, 11);
    for (int i = 0; i < 32; ++i) { body[3*i]=0xb0; body[3*i+1]=0x15; body[3*i+2]=0x01; }
    p += emit_loop2(prog + p, 3, 255, body, 96);
    bench_prog("MOVE 520 B (66 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const520(prog + p, 1, 11); p += emit_const520(prog + p, 2, 23);
    for (int i = 0; i < 32; ++i) { body[4*i]=0xb0; body[4*i+1]=0x25; body[4*i+2]=0x01; body[4*i+3]=0x02; }
    p += emit_loop2(prog + p, 1, 255, body, 128);
    bench_prog("XOR 520 B x 520 B (131 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    p += emit_const520(prog + p, 1, 11);
    prog[p++] = 0xb1; prog[p++] = 0x60;
    for (int i = 0; i < 32; ++i) { body[3*i]=0xb0; body[3*i+1]=0x40; body[3*i+2]=0x00; }
    p += emit_loop2(prog + p, 3, 255, body, 96);
    bench_prog("BREAD 520 B (66 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0;
    prog[p++] = 0x81; prog[p++] = 0x80; prog[p++] = 0x92; prog[p++] = 0xf4; prog[p++] = 0x01;
    prog[p++] = 0x88; prog[p++] = 0x30;
    prog[p++] = 0xe8; prog[p++] = 0xfb; prog[p++] = 0x03;
    prog[p++] = 0x50; prog[p++] = 0xff; prog[p++] = 14;
    prog[p++] = 0xb0; prog[p++] = 0x40; prog[p++] = 0xf8; prog[p++] = 0x02; prog[p++] = 0x00;
    prog[p++] = 0x50; prog[p++] = 0x7f; prog[p++] = 6;
    prog[p++] = 0xb0; prog[p++] = 0x40; prog[p++] = 0xf8; prog[p++] = 0x01; prog[p++] = 0xe8; prog[p++] = 0x07;
    bench_prog("BREAD 8 B strided 520 kB (2 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0;
    prog[p++] = 0x88; prog[p++] = 0x80; prog[p++] = 0x92; prog[p++] = 0xf4; prog[p++] = 0x01;
    prog[p++] = 0x23; prog[p++] = 0x52; prog[p++] = 0x11;
    size_t bp = 0;
    for (int c = 0; c < 4; ++c) {
        body[bp++] = 0x5c; body[bp++] = 0x00;
        for (int a = 0; a < 3; ++a) {
            body[bp++] = 0x00; body[bp++] = 0x08;
            for (int k = 0; k < 8; ++k) body[bp++] = (uint8_t)(a + k);
        }
    }
    p += emit_loop2(prog + p, 15, 255, body, (uint8_t)bp);
    bench_prog("CALL 3x8B args + VERIFY 1 (9 ticks)", prog, p, NULL, 0, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    for (int i = 0; i < 16; ++i) {
        body[6*i+0]=0xe0; body[6*i+1]=0x2c; body[6*i+2]=0x10;
        body[6*i+3]=0xff; body[6*i+4]=0x1f; body[6*i+5]=0x00;
    }
    p += emit_loop2(prog + p, 0, 127, body, 96);
    bench_prog("CHAIN 255x1blk (OpenSSL SHA)", prog, p, NULL, 0, &v_hw, 5);
    bench_prog("CHAIN 255x1blk (portable sha256.c)", prog, p, NULL, 0, &v_sw, 2);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    for (int i = 0; i < 16; ++i) {
        body[6*i+0]=0x10; body[6*i+1]=0x9f;
        body[6*i+2]=0x21; body[6*i+3]=0x21; body[6*i+4]=0x21; body[6*i+5]=0x21;
    }
    p += emit_loop2(prog + p, 3, 255, body, 96);
    bench_prog("HASH 1024 B (OpenSSL SHA)", prog, p, NULL, 0, &v_hw, 5);
    bench_prog("HASH 1024 B (portable sha256.c)", prog, p, NULL, 0, &v_sw, 2);

    const size_t n_chunks = 4096;
    uint8_t *stream_read = malloc(n_chunks * 255);
    uint8_t *stream_arg  = malloc(n_chunks * 258);
    memset(stream_read, 0x42, n_chunks * 255);
    for (size_t i = 0; i < n_chunks; ++i) {
        stream_arg[i*258 + 0] = 0xfd; stream_arg[i*258 + 1] = 255; stream_arg[i*258 + 2] = 0;
        memset(stream_arg + i*258 + 3, 0x42, 255);
    }
    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    body[0] = 0x00; body[1] = 0xff;
    p += emit_loop2(prog + p, 15, 255, body, 2);
    bench_prog("READ 255 B (1 tick)", prog, p, stream_read, n_chunks * 255, &v_hw, 20);

    p = 0; memcpy(prog + p, hdr4m, 5); p += 5;
    body[0] = 0xb0; body[1] = 0x01;
    p += emit_loop2(prog + p, 15, 255, body, 2);
    bench_prog("ARG 255 B (33 ticks)", prog, p, stream_arg, n_chunks * 258, &v_hw, 20);

    free(stream_read);
    free(stream_arg);

    bench_fill520k(&v_hw);
    bench_curves();
    return 0;
}
