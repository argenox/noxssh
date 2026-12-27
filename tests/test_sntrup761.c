/* Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * sntrup761 unit tests. The implementation is included directly so internal
 * arithmetic can be checked: exhaustive modular reduction, the sorting network,
 * the radix encodings (and their exact byte lengths), both polynomial
 * inversions (by multiplying back), short-polynomial weight, and KEM
 * round trips with implicit rejection. Interoperability with an independent
 * implementation is covered by the OpenSSH sntrup761x25519-sha512 tests.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Rename the public entry points so they do not clash with libnetnox_ssh. */
#define noxssh_sntrup761_keygen test_sntrup761_keygen
#define noxssh_sntrup761_enc test_sntrup761_enc
#define noxssh_sntrup761_dec test_sntrup761_dec
#include "../common/noxssh_sntrup761.c"

static int g_failures = 0;
#define CHECK(cond) do { \
    if(!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); g_failures++; } \
} while(0)

/* Deterministic xorshift generator for reproducible test inputs. */
static uint64_t g_state = 0x9E3779B97F4A7C15ull;
static uint32_t rnd32(void)
{
    g_state ^= g_state << 13;
    g_state ^= g_state >> 7;
    g_state ^= g_state << 17;
    return (uint32_t)(g_state >> 16);
}

static int32_t ref_mod(int32_t x, int32_t m)
{
    int32_t r = x % m;
    if(r < 0) {
        r += m;
    }
    if(r > (m - 1) / 2) {
        r -= m;
    }
    return r;
}

static void test_freeze(void)
{
    int32_t x = 0;
    int bad_q = 0;
    int bad_3 = 0;

    for(x = -(1 << 25); x <= (1 << 25); x++) {
        if(Fq_freeze(x) != ref_mod(x, SNTRUP_Q)) {
            bad_q++;
        }
        if(F3_freeze(x) != ref_mod(x, 3)) {
            bad_3++;
        }
    }
    CHECK(bad_q == 0);
    CHECK(bad_3 == 0);
}

static int cmp_u32(const void * a, const void * b)
{
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static void test_sort(void)
{
    uint32_t a[SNTRUP_SORT_N];
    uint32_t b[SNTRUP_SORT_N];
    int round = 0;
    int i = 0;

    for(round = 0; round < 50; round++) {
        for(i = 0; i < SNTRUP_SORT_N; i++) {
            /* Include duplicates and extremes. */
            a[i] = (round % 5 == 0) ? (rnd32() & 7u) : rnd32();
            if(i % 97 == 0) {
                a[i] = 0xFFFFFFFFu;
            }
            if(i % 89 == 0) {
                a[i] = 0u;
            }
        }
        memcpy(b, a, sizeof(a));
        u32_sort(a);
        qsort(b, SNTRUP_SORT_N, sizeof(uint32_t), cmp_u32);
        CHECK(memcmp(a, b, sizeof(a)) == 0);
    }
}

static void random_small(small * s)
{
    int i = 0;
    for(i = 0; i < SNTRUP_P; i++) {
        s[i] = (small)((int)(rnd32() % 3u) - 1);
    }
}

static void test_encodings(void)
{
    uint16_t R[SNTRUP_P];
    uint16_t M[SNTRUP_P];
    uint8_t buf[2 * RQ_BYTES];
    Fq a[SNTRUP_P];
    Fq b[SNTRUP_P];
    small s[SNTRUP_P];
    small t[SNTRUP_P];
    uint8_t sbuf[SMALL_BYTES];
    int round = 0;
    int i = 0;

    /* Byte lengths fixed by the specification. */
    for(i = 0; i < SNTRUP_P; i++) {
        R[i] = (uint16_t)(SNTRUP_Q - 1);
        M[i] = SNTRUP_Q;
    }
    CHECK(Encode(buf, R, M, SNTRUP_P) == RQ_BYTES);
    CHECK(Decode(R, buf, M, SNTRUP_P) == RQ_BYTES);
    for(i = 0; i < SNTRUP_P; i++) {
        R[i] = 0u;
        M[i] = SNTRUP_ROUNDED_M;
    }
    CHECK(Encode(buf, R, M, SNTRUP_P) == ROUNDED_BYTES);
    CHECK(Decode(R, buf, M, SNTRUP_P) == ROUNDED_BYTES);

    for(round = 0; round < 200; round++) {
        for(i = 0; i < SNTRUP_P; i++) {
            a[i] = (Fq)((int32_t)(rnd32() % SNTRUP_Q) - SNTRUP_Q12);
        }
        if(round == 0) {
            for(i = 0; i < SNTRUP_P; i++) a[i] = -SNTRUP_Q12;
        }
        if(round == 1) {
            for(i = 0; i < SNTRUP_P; i++) a[i] = SNTRUP_Q12;
        }
        Rq_encode(buf, a);
        Rq_decode(b, buf);
        CHECK(memcmp(a, b, sizeof(a)) == 0);

        for(i = 0; i < SNTRUP_P; i++) {
            a[i] = (Fq)(3 * (int32_t)(rnd32() % SNTRUP_ROUNDED_M) - SNTRUP_Q12);
        }
        Rounded_encode(buf, a);
        Rounded_decode(b, buf);
        CHECK(memcmp(a, b, sizeof(a)) == 0);

        random_small(s);
        Small_encode(sbuf, s);
        Small_decode(t, sbuf);
        CHECK(memcmp(s, t, sizeof(s)) == 0);
    }
}

static void test_inverses(void)
{
    small g[SNTRUP_P];
    small ginv[SNTRUP_P];
    small prod3[SNTRUP_P];
    small f[SNTRUP_P];
    Fq finv[SNTRUP_P];
    Fq prodq[SNTRUP_P];
    int invertible = 0;
    int round = 0;
    int i = 0;

    for(round = 0; round < 12; round++) {
        random_small(g);
        if(R3_recip(ginv, g) == 0) {
            int ok = 1;
            invertible++;
            R3_mult(prod3, g, ginv);
            for(i = 0; i < SNTRUP_P; i++) {
                ok &= (prod3[i] == ((i == 0) ? 1 : 0));
            }
            CHECK(ok);
        }
    }
    CHECK(invertible > 0);
    memset(g, 0, sizeof(g));
    CHECK(R3_recip(ginv, g) != 0);          /* zero is not invertible */

    for(round = 0; round < 6; round++) {
        int ok = 1;
        CHECK(Short_random(f) == NETNOX_RETURN_SUCCESS);
        CHECK(Weightw_mask(f) == 0);
        CHECK(Rq_recip3(finv, f) == 0);
        Rq_mult_small(prodq, finv, f);       /* finv = 1/(3f), so 3 * finv * f = 1 */
        for(i = 0; i < SNTRUP_P; i++) {
            ok &= (Fq_freeze(3 * (int32_t)prodq[i]) == ((i == 0) ? 1 : 0));
        }
        CHECK(ok);
    }
}

static void test_short(void)
{
    small f[SNTRUP_P];
    int round = 0;
    int i = 0;
    long positives = 0;
    long negatives = 0;

    for(round = 0; round < 20; round++) {
        int weight = 0;
        int range_ok = 1;
        CHECK(Short_random(f) == NETNOX_RETURN_SUCCESS);
        for(i = 0; i < SNTRUP_P; i++) {
            range_ok &= (f[i] >= -1 && f[i] <= 1);
            weight += (f[i] != 0);
            positives += (f[i] == 1);
            negatives += (f[i] == -1);
        }
        CHECK(range_ok);
        CHECK(weight == SNTRUP_W);
    }
    /* Signs are balanced (loose bound: 20 * 286 coefficients). */
    CHECK(positives > 2400 && negatives > 2400);
}

static void test_kem(void)
{
    uint8_t pk[NOXSSH_SNTRUP761_PK_LEN];
    uint8_t sk[NOXSSH_SNTRUP761_SK_LEN];
    uint8_t ct[NOXSSH_SNTRUP761_CT_LEN];
    uint8_t ss_e[NOXSSH_SNTRUP761_SS_LEN];
    uint8_t ss_d[NOXSSH_SNTRUP761_SS_LEN];
    uint8_t ss_bad[NOXSSH_SNTRUP761_SS_LEN];
    uint8_t ss_bad2[NOXSSH_SNTRUP761_SS_LEN];
    int round = 0;

    for(round = 0; round < 8; round++) {
        CHECK(test_sntrup761_keygen(pk, sk) == NETNOX_RETURN_SUCCESS);
        CHECK(memcmp(sk + SECRETKEYS_BYTES, pk, sizeof(pk)) == 0);
        CHECK(test_sntrup761_enc(ct, ss_e, pk) == NETNOX_RETURN_SUCCESS);
        CHECK(test_sntrup761_dec(ss_d, ct, sk) == NETNOX_RETURN_SUCCESS);
        CHECK(memcmp(ss_e, ss_d, sizeof(ss_e)) == 0);

        /* Tamper with the rounded part, then with the confirmation hash. */
        ct[round * 37] ^= 0x01u;
        CHECK(test_sntrup761_dec(ss_bad, ct, sk) == NETNOX_RETURN_SUCCESS);
        CHECK(memcmp(ss_bad, ss_e, sizeof(ss_e)) != 0);
        CHECK(test_sntrup761_dec(ss_bad2, ct, sk) == NETNOX_RETURN_SUCCESS);
        CHECK(memcmp(ss_bad, ss_bad2, sizeof(ss_bad)) == 0);   /* deterministic rejection */
        ct[round * 37] ^= 0x01u;
        ct[ROUNDED_BYTES + round] ^= 0x80u;
        CHECK(test_sntrup761_dec(ss_bad, ct, sk) == NETNOX_RETURN_SUCCESS);
        CHECK(memcmp(ss_bad, ss_e, sizeof(ss_e)) != 0);
    }
}

int main(void)
{
    test_freeze();
    test_sort();
    test_encodings();
    test_inverses();
    test_short();
    test_kem();
    if(g_failures != 0) {
        fprintf(stderr, "test_sntrup761: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_sntrup761: all checks passed\n");
    return 0;
}
