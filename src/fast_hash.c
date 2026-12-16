/*
 * fast_hash.c — Exact FIPS 180-4 SHA-256 + RIPEMD-160 + Bitcoin Script tapscript CHECKSIG parser
 * with OpenMP batch acceleration for Stage 03a (first-reveal table).
 *
 * Compiled on demand to data/work/fast_hash.so via:
 *   gcc -O3 -march=native -fopenmp -shared -fPIC src/fast_hash.c -o data/work/fast_hash.so
 * Self-tested against Python hashlib on every run before touching chain data.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <omp.h>

static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static inline uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }

/* ---------- SHA-256 (FIPS 180-4) ---------- */
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[4*i] << 24) | ((uint32_t)block[4*i+1] << 16) |
               ((uint32_t)block[4*i+2] << 8) | ((uint32_t)block[4*i+3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=state[0], b=state[1], c=state[2], d=state[3], e=state[4], f=state[5], g=state[6], h=state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t pos = 0;
    while (pos + 64 <= len) {
        sha256_compress(st, data + pos);
        pos += 64;
    }
    uint8_t tail[128];
    size_t rem = len - pos;
    memset(tail, 0, sizeof(tail));
    if (rem) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80;
    size_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) tail[pad_len - 1 - i] = (uint8_t)(bitlen >> (8 * i));
    sha256_compress(st, tail);
    if (pad_len == 128) sha256_compress(st, tail + 64);
    for (int i = 0; i < 8; ++i) {
        out[4*i]   = (uint8_t)(st[i] >> 24);
        out[4*i+1] = (uint8_t)(st[i] >> 16);
        out[4*i+2] = (uint8_t)(st[i] >> 8);
        out[4*i+3] = (uint8_t)(st[i]);
    }
}

/* ---------- RIPEMD-160 ---------- */
static const uint8_t RMD_RL[80] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
    3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
    1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
    4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
};
static const uint8_t RMD_RR[80] = {
    5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
    6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
    15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
    8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
    12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
};
static const uint8_t RMD_SL[80] = {
    11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
    7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
    11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
    11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
    9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
};
static const uint8_t RMD_SR[80] = {
    8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
    9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
    9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
    15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
    8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
};

static inline uint32_t rmd_f(int j, uint32_t x, uint32_t y, uint32_t z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | ((~x) & z);
    if (j < 48) return (x | (~y)) ^ z;
    if (j < 64) return (x & z) | (y & (~z));
    return x ^ (y | (~z));
}

static inline uint32_t rmd_kl(int j) {
    if (j < 16) return 0x00000000u;
    if (j < 32) return 0x5a827999u;
    if (j < 48) return 0x6ed9eba1u;
    if (j < 64) return 0x8f1bbcdcu;
    return 0xa953fd4eu;
}

static inline uint32_t rmd_kr(int j) {
    if (j < 16) return 0x50a28be6u;
    if (j < 32) return 0x5c4dd124u;
    if (j < 48) return 0x6d703ef3u;
    if (j < 64) return 0x7a6d76e9u;
    return 0x00000000u;
}

static inline void ripemd160_compress(uint32_t st[5], const uint8_t block[64]) {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) {
        x[i] = ((uint32_t)block[4*i]) | ((uint32_t)block[4*i+1] << 8) |
               ((uint32_t)block[4*i+2] << 16) | ((uint32_t)block[4*i+3] << 24);
    }
    uint32_t al=st[0], bl=st[1], cl=st[2], dl=st[3], el=st[4];
    uint32_t ar=st[0], br=st[1], cr=st[2], dr=st[3], er=st[4];
    for (int j = 0; j < 80; ++j) {
        uint32_t tl = rotl32(al + rmd_f(j, bl, cl, dl) + x[RMD_RL[j]] + rmd_kl(j), RMD_SL[j]) + el;
        al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;

        uint32_t tr = rotl32(ar + rmd_f(79 - j, br, cr, dr) + x[RMD_RR[j]] + rmd_kr(j), RMD_SR[j]) + er;
        ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }
    uint32_t t = st[1] + cl + dr;
    st[1] = st[2] + dl + er;
    st[2] = st[3] + el + ar;
    st[3] = st[4] + al + br;
    st[4] = st[0] + bl + cr;
    st[0] = t;
}

static void ripemd160_32(const uint8_t in32[32], uint8_t out20[20]) {
    uint32_t st[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    uint8_t blk[64];
    memset(blk, 0, 64);
    memcpy(blk, in32, 32);
    blk[32] = 0x80;
    /* 32 bytes = 256 bits = 0x0100 little-endian at offset 56 */
    blk[56] = 0x00; blk[57] = 0x01;
    ripemd160_compress(st, blk);
    for (int i = 0; i < 5; ++i) {
        out20[4*i]   = (uint8_t)(st[i]);
        out20[4*i+1] = (uint8_t)(st[i] >> 8);
        out20[4*i+2] = (uint8_t)(st[i] >> 16);
        out20[4*i+3] = (uint8_t)(st[i] >> 24);
    }
}

static inline void hash160_bytes(const uint8_t *data, size_t len, uint8_t out20[20]) {
    uint8_t sha[32];
    sha256_bytes(data, len, sha);
    ripemd160_32(sha, out20);
}

/* ---------- Exported OpenMP batch routines ---------- */

void hash160_var_batch(
    const uint8_t *data,
    const int64_t *offsets,
    size_t n,
    uint8_t *out20,
    int n_threads
) {
    #pragma omp parallel for schedule(static) num_threads(n_threads)
    for (size_t i = 0; i < n; ++i) {
        int64_t s = offsets[i], e = offsets[i + 1];
        hash160_bytes(data + s, (size_t)(e - s), out20 + i * 20);
    }
}

void xonly_to_0203_h160_batch(
    const uint8_t *in32,
    size_t n,
    uint8_t *out20_even,
    uint8_t *out20_odd,
    int n_threads
) {
    #pragma omp parallel for schedule(static) num_threads(n_threads)
    for (size_t i = 0; i < n; ++i) {
        uint8_t buf[33];
        memcpy(buf + 1, in32 + i * 32, 32);
        buf[0] = 0x02;
        hash160_bytes(buf, 33, out20_even + i * 20);
        buf[0] = 0x03;
        hash160_bytes(buf, 33, out20_odd + i * 20);
    }
}

void p2sh_p2wpkh_wrap_batch(
    const uint8_t *in20,
    size_t n,
    uint8_t *out20,
    int n_threads
) {
    #pragma omp parallel for schedule(static) num_threads(n_threads)
    for (size_t i = 0; i < n; ++i) {
        uint8_t buf[22];
        buf[0] = 0x00;
        buf[1] = 0x14;
        memcpy(buf + 2, in20 + i * 20, 20);
        hash160_bytes(buf, 22, out20 + i * 20);
    }
}

void script_cross_hashes_batch(
    const uint8_t *data,
    const int64_t *offsets,
    const uint8_t *is_sha256,
    size_t n,
    uint8_t *out_h20_raw,
    uint8_t *out_h20_wrap,
    uint8_t *out_h32,
    int n_threads
) {
    #pragma omp parallel for schedule(static) num_threads(n_threads)
    for (size_t i = 0; i < n; ++i) {
        int64_t s = offsets[i], e = offsets[i + 1];
        size_t len = (size_t)(e - s);
        const uint8_t *ptr = data + s;
        uint8_t *h32 = out_h32 + i * 32;
        uint8_t *h20_raw = out_h20_raw + i * 20;
        uint8_t *h20_wrap = out_h20_wrap + i * 20;
        if (is_sha256[i]) {
            if (len == 32) {
                memcpy(h32, ptr, 32);
            } else {
                memset(h32, 0, 32);
            }
            memset(h20_raw, 0, 20);
        } else {
            sha256_bytes(ptr, len, h32);
            ripemd160_32(h32, h20_raw);
        }
        uint8_t wbuf[34];
        wbuf[0] = 0x00;
        wbuf[1] = 0x20;
        memcpy(wbuf + 2, h32, 32);
        hash160_bytes(wbuf, 34, h20_wrap);
    }
}

/*
 * Parse tapscript bytes and extract every 32-byte data push immediately followed by
 * OP_CHECKSIG (0xac), OP_CHECKSIGVERIFY (0xad), or OP_CHECKSIGADD (0xba).
 * Returns total keys emitted (or negative if max_out exceeded).
 */
int64_t extract_checksig_xkeys_batch(
    const uint8_t *data,
    const int64_t *offsets,
    size_t n,
    int32_t *out_row_idx,
    uint8_t *out_x32,
    int64_t max_out
) {
    int64_t count = 0;
    for (size_t row = 0; row < n; ++row) {
        const uint8_t *s = data + offsets[row];
        size_t len = (size_t)(offsets[row + 1] - offsets[row]);
        size_t i = 0;
        while (i < len) {
            uint8_t op = s[i++];
            size_t push_len = 0;
            int is_push = 0;
            if (op >= 1 && op <= 75) {
                push_len = op;
                is_push = 1;
            } else if (op == 76) {
                if (i + 1 > len) break;
                push_len = s[i++];
                is_push = 1;
            } else if (op == 77) {
                if (i + 2 > len) break;
                push_len = (size_t)s[i] | ((size_t)s[i + 1] << 8);
                i += 2;
                is_push = 1;
            } else if (op == 78) {
                if (i + 4 > len) break;
                push_len = (size_t)s[i] | ((size_t)s[i + 1] << 8) |
                           ((size_t)s[i + 2] << 16) | ((size_t)s[i + 3] << 24);
                i += 4;
                is_push = 1;
            }
            if (is_push) {
                if (i + push_len > len) break;
                if (push_len == 32 && (i + 32) < len) {
                    uint8_t nxt = s[i + 32];
                    if (nxt == 0xac || nxt == 0xad || nxt == 0xba) {
                        if (count >= max_out) return -1;
                        out_row_idx[count] = (int32_t)row;
                        memcpy(out_x32 + count * 32, s + i, 32);
                        count++;
                    }
                }
                i += push_len;
            }
        }
    }
    return count;
}
