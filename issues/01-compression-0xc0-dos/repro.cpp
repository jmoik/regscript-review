/* Issue 01 Reproduction:
 * Pre-dispatch 16x compression (p2mr-program-compression.md) amplifies
 * Tapscript (0xc0) non-sigop hashing work by ~16x.
 *
 * Verified directly against:
 *   - Upstream RegScript z16_size() and z16_decode_p2() (p2mr-program-compression/z16.c)
 *   - Bitcoin Core's CRIPEMD160 implementation (src/crypto/ripemd160.cpp)
 *   - Direct OpenSSL SHA256_Init/Update/Final (hardware SHA on ARMv8/x86-SHA)
 *   - Upstream portable C sha256_segments() (interpreter/sha256.c, no SHA ISA)
 *
 * Does NOT assemble a full attack block; encodes and verifies ONE 3,995,664 B
 * Tapscript 0xc0 script and calculates exact single-block totals.
 */
#define _POSIX_C_SOURCE 200809L
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/sha.h>
#include <zstd.h>

extern "C" {
#include "z16.h"
#include "sha256.h"
}

static uint64_t now_ns() {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

/* ---- Exact Bitcoin Core CRIPEMD160 (src/crypto/ripemd160.cpp) ---- */
static inline uint32_t ReadLE32(const unsigned char *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}
static inline void WriteLE32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void WriteLE64(unsigned char *p, uint64_t v) { memcpy(p, &v, 8); }

namespace core_ripemd160 {
static inline uint32_t f1(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
static inline uint32_t f2(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static inline uint32_t f3(uint32_t x, uint32_t y, uint32_t z) { return (x | ~y) ^ z; }
static inline uint32_t f4(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
static inline uint32_t f5(uint32_t x, uint32_t y, uint32_t z) { return x ^ (y | ~z); }
static inline uint32_t rol(uint32_t x, int i) { return (x << i) | (x >> (32 - i)); }
static inline void Round(uint32_t& a, uint32_t /*b*/, uint32_t& c, uint32_t /*d*/, uint32_t e, uint32_t f, uint32_t x, uint32_t k, int r) {
    a = rol(a + f + x + k, r) + e;
    c = rol(c, 10);
}
static inline void R11(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f1(b, c, d), x, 0, r); }
static inline void R21(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f2(b, c, d), x, 0x5A827999ul, r); }
static inline void R31(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f3(b, c, d), x, 0x6ED9EBA1ul, r); }
static inline void R41(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f4(b, c, d), x, 0x8F1BBCDCul, r); }
static inline void R51(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f5(b, c, d), x, 0xA953FD4Eul, r); }
static inline void R12(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f5(b, c, d), x, 0x50A28BE6ul, r); }
static inline void R22(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f4(b, c, d), x, 0x5C4DD124ul, r); }
static inline void R32(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f3(b, c, d), x, 0x6D703EF3ul, r); }
static inline void R42(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f2(b, c, d), x, 0x7A6D76E9ul, r); }
static inline void R52(uint32_t& a, uint32_t b, uint32_t& c, uint32_t d, uint32_t e, uint32_t x, int r) { Round(a, b, c, d, e, f1(b, c, d), x, 0, r); }

static void Transform(uint32_t* s, const unsigned char* chunk) {
    uint32_t a1 = s[0], b1 = s[1], c1 = s[2], d1 = s[3], e1 = s[4];
    uint32_t a2 = a1, b2 = b1, c2 = c1, d2 = d1, e2 = e1;
    uint32_t w0 = ReadLE32(chunk + 0), w1 = ReadLE32(chunk + 4), w2 = ReadLE32(chunk + 8), w3 = ReadLE32(chunk + 12);
    uint32_t w4 = ReadLE32(chunk + 16), w5 = ReadLE32(chunk + 20), w6 = ReadLE32(chunk + 24), w7 = ReadLE32(chunk + 28);
    uint32_t w8 = ReadLE32(chunk + 32), w9 = ReadLE32(chunk + 36), w10 = ReadLE32(chunk + 40), w11 = ReadLE32(chunk + 44);
    uint32_t w12 = ReadLE32(chunk + 48), w13 = ReadLE32(chunk + 52), w14 = ReadLE32(chunk + 56), w15 = ReadLE32(chunk + 60);

    R11(a1,b1,c1,d1,e1,w0,11);  R12(a2,b2,c2,d2,e2,w5,8);
    R11(e1,a1,b1,c1,d1,w1,14);  R12(e2,a2,b2,c2,d2,w14,9);
    R11(d1,e1,a1,b1,c1,w2,15);  R12(d2,e2,a2,b2,c2,w7,9);
    R11(c1,d1,e1,a1,b1,w3,12);  R12(c2,d2,e2,a2,b2,w0,11);
    R11(b1,c1,d1,e1,a1,w4,5);   R12(b2,c2,d2,e2,a2,w9,13);
    R11(a1,b1,c1,d1,e1,w5,8);   R12(a2,b2,c2,d2,e2,w2,15);
    R11(e1,a1,b1,c1,d1,w6,7);   R12(e2,a2,b2,c2,d2,w11,15);
    R11(d1,e1,a1,b1,c1,w7,9);   R12(d2,e2,a2,b2,c2,w4,5);
    R11(c1,d1,e1,a1,b1,w8,11);  R12(c2,d2,e2,a2,b2,w13,7);
    R11(b1,c1,d1,e1,a1,w9,13);  R12(b2,c2,d2,e2,a2,w6,7);
    R11(a1,b1,c1,d1,e1,w10,14); R12(a2,b2,c2,d2,e2,w15,8);
    R11(e1,a1,b1,c1,d1,w11,15); R12(e2,a2,b2,c2,d2,w8,11);
    R11(d1,e1,a1,b1,c1,w12,6);  R12(d2,e2,a2,b2,c2,w1,14);
    R11(c1,d1,e1,a1,b1,w13,7);  R12(c2,d2,e2,a2,b2,w10,14);
    R11(b1,c1,d1,e1,a1,w14,9);  R12(b2,c2,d2,e2,a2,w3,12);
    R11(a1,b1,c1,d1,e1,w15,8);  R12(a2,b2,c2,d2,e2,w12,6);

    R21(e1,a1,b1,c1,d1,w7,7);   R22(e2,a2,b2,c2,d2,w6,9);
    R21(d1,e1,a1,b1,c1,w4,6);   R22(d2,e2,a2,b2,c2,w11,13);
    R21(c1,d1,e1,a1,b1,w13,8);  R22(c2,d2,e2,a2,b2,w3,15);
    R21(b1,c1,d1,e1,a1,w1,13);  R22(b2,c2,d2,e2,a2,w7,7);
    R21(a1,b1,c1,d1,e1,w10,11); R22(a2,b2,c2,d2,e2,w0,12);
    R21(e1,a1,b1,c1,d1,w6,9);   R22(e2,a2,b2,c2,d2,w13,8);
    R21(d1,e1,a1,b1,c1,w15,7);  R22(d2,e2,a2,b2,c2,w5,9);
    R21(c1,d1,e1,a1,b1,w3,15);  R22(c2,d2,e2,a2,b2,w10,11);
    R21(b1,c1,d1,e1,a1,w12,7);  R22(b2,c2,d2,e2,a2,w14,7);
    R21(a1,b1,c1,d1,e1,w0,12);  R22(a2,b2,c2,d2,e2,w15,7);
    R21(e1,a1,b1,c1,d1,w9,15);  R22(e2,a2,b2,c2,d2,w8,12);
    R21(d1,e1,a1,b1,c1,w5,9);   R22(d2,e2,a2,b2,c2,w12,7);
    R21(c1,d1,e1,a1,b1,w2,11);  R22(c2,d2,e2,a2,b2,w4,6);
    R21(b1,c1,d1,e1,a1,w14,7);  R22(b2,c2,d2,e2,a2,w9,15);
    R21(a1,b1,c1,d1,e1,w11,13); R22(a2,b2,c2,d2,e2,w1,13);
    R21(e1,a1,b1,c1,d1,w8,12);  R22(e2,a2,b2,c2,d2,w2,11);

    R31(d1,e1,a1,b1,c1,w3,11);  R32(d2,e2,a2,b2,c2,w15,9);
    R31(c1,d1,e1,a1,b1,w10,13); R32(c2,d2,e2,a2,b2,w5,7);
    R31(b1,c1,d1,e1,a1,w14,6);  R32(b2,c2,d2,e2,a2,w1,15);
    R31(a1,b1,c1,d1,e1,w4,7);   R32(a2,b2,c2,d2,e2,w3,11);
    R31(e1,a1,b1,c1,d1,w9,14);  R32(e2,a2,b2,c2,d2,w7,8);
    R31(d1,e1,a1,b1,c1,w15,9);  R32(d2,e2,a2,b2,c2,w14,6);
    R31(c1,d1,e1,a1,b1,w8,13);  R32(c2,d2,e2,a2,b2,w6,6);
    R31(b1,c1,d1,e1,a1,w1,15);  R32(b2,c2,d2,e2,a2,w9,14);
    R31(a1,b1,c1,d1,e1,w2,14);  R32(a2,b2,c2,d2,e2,w11,12);
    R31(e1,a1,b1,c1,d1,w7,8);   R32(e2,a2,b2,c2,d2,w8,13);
    R31(d1,e1,a1,b1,c1,w0,13);  R32(d2,e2,a2,b2,c2,w12,5);
    R31(c1,d1,e1,a1,b1,w6,6);   R32(c2,d2,e2,a2,b2,w2,14);
    R31(b1,c1,d1,e1,a1,w13,5);  R32(b2,c2,d2,e2,a2,w10,13);
    R31(a1,b1,c1,d1,e1,w11,12); R32(a2,b2,c2,d2,e2,w0,13);
    R31(e1,a1,b1,c1,d1,w5,7);   R32(e2,a2,b2,c2,d2,w4,7);
    R31(d1,e1,a1,b1,c1,w12,5);  R32(d2,e2,a2,b2,c2,w13,5);

    R41(c1,d1,e1,a1,b1,w1,11);  R42(c2,d2,e2,a2,b2,w8,15);
    R41(b1,c1,d1,e1,a1,w9,12);  R42(b2,c2,d2,e2,a2,w6,5);
    R41(a1,b1,c1,d1,e1,w11,14); R42(a2,b2,c2,d2,e2,w4,8);
    R41(e1,a1,b1,c1,d1,w10,15); R42(e2,a2,b2,c2,d2,w1,11);
    R41(d1,e1,a1,b1,c1,w0,14);  R42(d2,e2,a2,b2,c2,w3,14);
    R41(c1,d1,e1,a1,b1,w8,15);  R42(c2,d2,e2,a2,b2,w11,14);
    R41(b1,c1,d1,e1,a1,w12,9);  R42(b2,c2,d2,e2,a2,w15,6);
    R41(a1,b1,c1,d1,e1,w4,8);   R42(a2,b2,c2,d2,e2,w0,14);
    R41(e1,a1,b1,c1,d1,w13,9);  R42(e2,a2,b2,c2,d2,w5,6);
    R41(d1,e1,a1,b1,c1,w3,14);  R42(d2,e2,a2,b2,c2,w12,9);
    R41(c1,d1,e1,a1,b1,w7,5);   R42(c2,d2,e2,a2,b2,w2,12);
    R41(b1,c1,d1,e1,a1,w15,6);  R42(b2,c2,d2,e2,a2,w13,9);
    R41(a1,b1,c1,d1,e1,w14,8);  R42(a2,b2,c2,d2,e2,w9,12);
    R41(e1,a1,b1,c1,d1,w5,6);   R42(e2,a2,b2,c2,d2,w7,5);
    R41(d1,e1,a1,b1,c1,w6,5);   R42(d2,e2,a2,b2,c2,w10,15);
    R41(c1,d1,e1,a1,b1,w2,12);  R42(c2,d2,e2,a2,b2,w14,8);

    R51(b1,c1,d1,e1,a1,w4,9);   R52(b2,c2,d2,e2,a2,w12,8);
    R51(a1,b1,c1,d1,e1,w0,15);  R52(a2,b2,c2,d2,e2,w15,5);
    R51(e1,a1,b1,c1,d1,w5,5);   R52(e2,a2,b2,c2,d2,w10,12);
    R51(d1,e1,a1,b1,c1,w9,11);  R52(d2,e2,a2,b2,c2,w4,9);
    R51(c1,d1,e1,a1,b1,w7,6);   R52(c2,d2,e2,a2,b2,w1,12);
    R51(b1,c1,d1,e1,a1,w12,8);  R52(b2,c2,d2,e2,a2,w5,5);
    R51(a1,b1,c1,d1,e1,w2,13);  R52(a2,b2,c2,d2,e2,w8,14);
    R51(e1,a1,b1,c1,d1,w10,12); R52(e2,a2,b2,c2,d2,w7,6);
    R51(d1,e1,a1,b1,c1,w14,5);  R52(d2,e2,a2,b2,c2,w6,8);
    R51(c1,d1,e1,a1,b1,w1,12);  R52(c2,d2,e2,a2,b2,w2,13);
    R51(b1,c1,d1,e1,a1,w3,13);  R52(b2,c2,d2,e2,a2,w13,6);
    R51(a1,b1,c1,d1,e1,w8,14);  R52(a2,b2,c2,d2,e2,w14,5);
    R51(e1,a1,b1,c1,d1,w11,11); R52(e2,a2,b2,c2,d2,w0,15);
    R51(d1,e1,a1,b1,c1,w6,8);   R52(d2,e2,a2,b2,c2,w3,13);
    R51(c1,d1,e1,a1,b1,w15,5);  R52(c2,d2,e2,a2,b2,w9,11);
    R51(b1,c1,d1,e1,a1,w13,6);  R52(b2,c2,d2,e2,a2,w11,11);

    uint32_t t = s[0];
    s[0] = s[1] + c1 + d2;
    s[1] = s[2] + d1 + e2;
    s[2] = s[3] + e1 + a2;
    s[3] = s[4] + a1 + b2;
    s[4] = t + b1 + c2;
}

struct CRIPEMD160 {
    uint32_t s[5];
    unsigned char buf[64];
    uint64_t bytes{0};
    CRIPEMD160() { s[0]=0x67452301ul; s[1]=0xEFCDAB89ul; s[2]=0x98BADCFEul; s[3]=0x10325476ul; s[4]=0xC3D2E1F0ul; }
    void Write(const unsigned char* data, size_t len) {
        const unsigned char* end = data + len;
        size_t bufsize = bytes % 64;
        if (bufsize && bufsize + len >= 64) {
            memcpy(buf + bufsize, data, 64 - bufsize);
            bytes += 64 - bufsize; data += 64 - bufsize;
            Transform(s, buf); bufsize = 0;
        }
        while (end - data >= 64) { Transform(s, data); bytes += 64; data += 64; }
        if (end > data) { memcpy(buf + bufsize, data, end - data); bytes += end - data; }
    }
    void Finalize(unsigned char hash[20]) {
        static const unsigned char pad[64] = {0x80};
        unsigned char sizedesc[8];
        WriteLE64(sizedesc, bytes << 3);
        Write(pad, 1 + ((119 - (bytes % 64)) % 64));
        Write(sizedesc, 8);
        for (int i = 0; i < 5; ++i) WriteLE32(hash + 4*i, s[i]);
    }
};
} // namespace core_ripemd160

struct VerifyCtx {
    const uint8_t *expected;
    size_t total;
    bool mismatch;
};

static void verify_page(void *arg, size_t offset, const uint8_t *data, size_t len) {
    VerifyCtx *v = (VerifyCtx*)arg;
    if (memcmp(v->expected + offset, data, len) != 0) v->mismatch = true;
    v->total += len;
}

int main() {
    /* 1. Benchmark Bitcoin Core CRIPEMD160(520B), OpenSSL HASH256(520B), and portable sha256.c */
    uint8_t buf[520], out[32];
    memset(buf, 0xab, sizeof(buf));
    const int N = 100000;
    volatile uint8_t sink = 0;

    uint64_t t0 = now_ns();
    for (int i = 0; i < N; ++i) {
        buf[0] = (uint8_t)i;
        core_ripemd160::CRIPEMD160 h;
        h.Write(buf, 520);
        h.Finalize(out);
        sink ^= out[0];
    }
    double ns_rmd = (double)(now_ns() - t0) / N;

    SHA256_CTX sctx;
    t0 = now_ns();
    for (int i = 0; i < N; ++i) {
        buf[0] = (uint8_t)i;
        SHA256_Init(&sctx); SHA256_Update(&sctx, buf, 520); SHA256_Final(out, &sctx);
        SHA256_Init(&sctx); SHA256_Update(&sctx, out, 32);  SHA256_Final(out, &sctx);
        sink ^= out[0];
    }
    double ns_h256_hw = (double)(now_ns() - t0) / N;

    RsSpan sp520 = {buf, 520}, sp32 = {out, 32};
    t0 = now_ns();
    for (int i = 0; i < N / 4; ++i) {
        buf[0] = (uint8_t)i;
        sha256_segments(&sp520, 1, out);
        sha256_segments(&sp32, 1, out);
        sink ^= out[0];
    }
    double ns_h256_sw = (double)(now_ns() - t0) / (N / 4);

    /* 2. Construct ONE valid 3,995,664 B Tapscript 0xc0 script:
     *    470 x 520B initial stack items -> 470 * 523 = 245,810 B (no annex, cleanstack = OP_1)
     *    Script: 570,775 x (OP_3DUP OP_RIPEMD160 OP_DROP OP_RIPEMD160 OP_DROP OP_RIPEMD160 OP_DROP)
     *            + 235 x OP_2DROP + OP_1 + 3 x OP_NOP = 3,995,664 B exact.
     */
    const size_t D = 3995664;
    std::vector<uint8_t> script(D);
    const uint8_t pat[7] = {0x6f, 0xa6, 0x75, 0xa6, 0x75, 0xa6, 0x75};
    size_t pos = 0;
    for (size_t i = 0; i < 570775; ++i) {
        memcpy(script.data() + pos, pat, 7);
        pos += 7;
    }
    for (size_t i = 0; i < 235; ++i) script[pos++] = 0x6d; /* OP_2DROP */
    script[pos++] = 0x51; /* OP_1 */
    script[pos++] = 0x61; /* OP_NOP */
    script[pos++] = 0x61; /* OP_NOP */
    script[pos++] = 0x61; /* OP_NOP */
    if (pos != D) { fprintf(stderr, "FAIL: script len mismatch %zu != %zu\n", pos, D); return 1; }

    /* Compress using libzstd windowLog=14 (exact p2mr-program-compression.md P2 parameters) */
    std::vector<uint8_t> zbuf(ZSTD_compressBound(D));
    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, 20);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, 14);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, 1);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 0);
    size_t zlen = ZSTD_compress2(cctx, zbuf.data(), zbuf.size(), script.data(), D);
    ZSTD_freeCCtx(cctx);
    if (ZSTD_isError(zlen)) { fprintf(stderr, "FAIL: zstd error\n"); return 1; }

    /* Strip Zstd frame header */
    uint8_t fhd = zbuf[4];
    size_t hdr = 5 + ((fhd & 0x20) ? 0 : 1);
    static const size_t fcs_sz[4] = {0, 2, 4, 8};
    size_t fcs_flag = (fhd >> 6) & 3;
    hdr += (fcs_flag == 0 && (fhd & 0x20)) ? 1 : fcs_sz[fcs_flag];
    size_t payload_len = zlen - hdr;

    /* Assemble z16 body: CompactSize(D) || rotating P2 schedule || raw zstd blocks */
    size_t n_pages = (D + 2047) / 2048;
    size_t t_bytes = (6 * (n_pages - 64) + 7) / 8;
    std::vector<uint8_t> body(5 + t_bytes + payload_len, 0);
    body[0] = 0xfe;
    body[1] = (uint8_t)(D & 0xff); body[2] = (uint8_t)((D >> 8) & 0xff);
    body[3] = (uint8_t)((D >> 16) & 0xff); body[4] = (uint8_t)((D >> 24) & 0xff);
    for (size_t i = 64; i < n_pages; ++i) {
        unsigned slot = (unsigned)(i & 63);
        size_t bit = 6 * (i - 64);
        body[5 + bit / 8] |= (uint8_t)(slot << (bit % 8));
        if ((bit % 8) > 2) body[5 + bit / 8 + 1] |= (uint8_t)(slot >> (8 - (bit % 8)));
    }
    memcpy(body.data() + 5 + t_bytes, zbuf.data() + hdr, payload_len);

    size_t decoded_sz = 0;
    Z16Workspace work;
    std::vector<uint8_t> slots(131072);
    VerifyCtx vctx = {script.data(), 0, false};
    bool ok = z16_size(body.data(), body.size(), &decoded_sz) && decoded_sz == D
           && z16_decode_p2(&work, body.data(), body.size(), slots.data(), D, verify_page, &vctx)
           && !vctx.mismatch && vctx.total == D;

    size_t item_len = 1 + body.size(); /* selector 0x04 + body */
    /* Physical witness W: 470 x 520B stack items + compressed item X + 33B depth-1 control block */
    size_t w_phys = 3 /* CompactSize(472) */ + 470 * (3 + 520) + (3 + item_len) + (1 + 33);
    size_t tx_non_wit_wu = (size_t)(10 + 16 * 41 + 43) * 4;
    size_t tx_wit_wu = 2 + 16 * w_phys;
    size_t tx_total_wu = tx_non_wit_wu + tx_wit_wu;

    /* Standard <= 400,000 WU tx option: 10 standard txs x 2 inputs each (with 359 x 520B stack items -> W=191,647 B, D=3,066,352 B -> 2*191,647 + 4*(10+82+43) + 2 = 383,836 WU <= 400,000 WU) */
    double ops_today = (4000000.0 - 4000.0) / 7.0 * 3.0;
    double ops_16x   = 16.0 * (570775.0 * 3.0);

    printf("Decoded Tapscript 0xc0 D   : %zu B\n", D);
    printf("Compressed item X (P2)     : %zu B (zstd=%zu B + schedule=%zu B + 6 B) [%.0fx raw]\n",
           item_len, payload_len, t_bytes, (double)D / item_len);
    printf("z16_decode_p2 check        : %s (%zu / %zu B exact match)\n",
           ok ? "PASS" : "FAIL", vctx.total, D);
    printf("Physical witness W (1 in)  : %zu B (16*W = %zu >= D = %zu, NO annex)\n",
           w_phys, 16 * w_phys, D);
    printf("16-input tx weight         : %zu WU (non-witness %zu + witness %zu <= 4,000,000 WU)\n",
           tx_total_wu, tx_non_wit_wu, tx_wit_wu);
    printf("OP_RIPEMD160(520B) / block : %.2fM today vs %.2fM compressed (%.2fx amplification)\n",
           ops_today / 1e6, ops_16x / 1e6, ops_16x / ops_today);
    printf("Single-thread block time on this CPU (-O2):\n");
    printf("  Core CRIPEMD160(520B)    : %6.1f ns/op -> %5.2fs today  |  %5.2fs compressed (16x)\n",
           ns_rmd, ops_today * ns_rmd / 1e9, ops_16x * ns_rmd / 1e9);
    printf("  OpenSSL HASH256(520B)    : %6.1f ns/op -> %5.2fs today  |  %5.2fs compressed (16x)\n",
           ns_h256_hw, ops_today * ns_h256_hw / 1e9, ops_16x * ns_h256_hw / 1e9);
    printf("  Portable sha256.c (noHW) : %6.1f ns/op -> %5.2fs today  |  %5.2fs compressed (16x)\n",
           ns_h256_sw, ops_today * ns_h256_sw / 1e9, ops_16x * ns_h256_sw / 1e9);

    (void)sink;
    if (!ok || 16 * w_phys < D || tx_total_wu > 4000000 || (ops_16x / ops_today) < 15.9) {
        fprintf(stderr, "FAIL: Issue 01 assertion failed\n");
        return 1;
    }
    printf("REPRODUCED: Issue 01 verified.\n");
    return 0;
}
