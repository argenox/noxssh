/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* This program is free software: you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation, either version 2 of the License, or
* (at your option) any later version.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxssh_sntrup761.c
* Summary: Streamlined NTRU Prime sntrup761 key encapsulation
*
*/

/**
 * @file noxssh_sntrup761.c
 * @brief sntrup761 KEM: Streamlined NTRU Prime (Bernstein, Chuengsatiansup,
 *        Lange, van Vredendaal), round 3 parameters p=761, q=4591, w=286.
 *
 * Structure follows the specification's reference algorithms:
 *   KeyGen: g small and invertible in R/3, f short, h = g / (3f) in R/q.
 *   Encap:  r short, c = Round(h * r), confirm = HashConfirm(r, pk),
 *           K = HashSession(1, r, c || confirm).
 *   Decap:  r' = Decrypt(c), re-encrypt and compare in constant time;
 *           on mismatch K = HashSession(0, rho, c || confirm).
 * All hashes are SHA-512 truncated to 32 bytes with a one-byte prefix.
 */

#include <string.h>

#include "noxssh_sntrup761.h"
#include "noxssh_kex.h"

#include "../noxtls/noxtls-lib/mdigest/noxtls_sha.h"
#include "../noxtls/noxtls-lib/mdigest/noxtls_hash.h"
#include "../noxtls/noxtls-lib/drbg/noxtls_drbg.h"

#if !defined(NOXTLS_FEATURE_SHA512) || !NOXTLS_FEATURE_SHA512
#error "sntrup761 needs NoxTLS built with SHA-512 (NOXTLS_CFG_FEATURE_SHA512=ON)"
#endif

#define SNTRUP_P (761)
#define SNTRUP_Q (4591)
#define SNTRUP_W (286)
#define SNTRUP_Q12 ((SNTRUP_Q - 1) / 2)          /* 2295 */
#define SNTRUP_ROUNDED_M ((SNTRUP_Q + 2) / 3)    /* 1531 */

#define SMALL_BYTES ((SNTRUP_P + 3) / 4)         /* 191 */
#define RQ_BYTES (1158)
#define ROUNDED_BYTES (1007)
#define HASH_BYTES (32)
#define INPUTS_BYTES SMALL_BYTES
#define SECRETKEYS_BYTES (2 * SMALL_BYTES)       /* f || 1/g */
#define CT_BYTES (ROUNDED_BYTES + HASH_BYTES)    /* 1039 */

/* Padded size for the constant-time sorting network. */
#define SNTRUP_SORT_N (1024)

typedef int8_t small;
typedef int16_t Fq;

/* Random source; tests may replace it with a deterministic generator. */
static netnox_return_t sntrup_default_randombytes(uint8_t * out, uint32_t len);
static netnox_return_t (*g_sntrup_randombytes)(uint8_t *, uint32_t) = sntrup_default_randombytes;

static netnox_return_t sntrup_default_randombytes(uint8_t * out, uint32_t len)
{
    drbg_state_t drbg;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t done = 0u;

    rc = drbg_instantiate(&drbg, DRBG_AES256, NULL, 0u, NULL, 0u, NULL, 0u);
    while(rc == NOXTLS_RETURN_SUCCESS && done < len) {
        uint32_t chunk = len - done;
        if(chunk > DRBG_MAX_BITS_PER_REQUEST / 8u) {
            chunk = DRBG_MAX_BITS_PER_REQUEST / 8u;
        }
        rc = drbg_generate(&drbg, out + done, chunk * 8u, NULL, 0u);
        done += chunk;
    }
    noxssh_secure_zero(&drbg, sizeof(drbg));
    return (rc == NOXTLS_RETURN_SUCCESS) ? NETNOX_RETURN_SUCCESS : NETNOX_RETURN_FAILED;
}

/* ------------------------------------------------------------------------ */
/* Constant-time helpers                                                     */

/** @brief -1 when x != 0, else 0 (x within int32 range, not INT32_MIN). */
static int32_t ct_nonzero_mask(int32_t x)
{
    uint32_t u = (uint32_t)x;
    return -(int32_t)((u | (0u - u)) >> 31);
}

/** @brief -1 when x < 0, else 0. */
static int32_t ct_negative_mask(int32_t x)
{
    return -(int32_t)((uint32_t)x >> 31);
}

/**
 * @brief x mod q as a centred representative in [-q12, q12].
 *
 * Valid for |x| < 2^30 (callers stay below 2^25). Multiplication by a
 * reciprocal approximates the quotient; masked corrections finish exactly.
 */
static Fq Fq_freeze(int32_t x)
{
    int32_t t = (int32_t)(((int64_t)x * 935519) >> 32);
    int32_t r = x - t * SNTRUP_Q;
    r += SNTRUP_Q & ct_negative_mask(r);
    r += SNTRUP_Q & ct_negative_mask(r);
    r -= SNTRUP_Q & ~ct_negative_mask(r - SNTRUP_Q);
    r -= SNTRUP_Q & ~ct_negative_mask(r - SNTRUP_Q);
    /* r in [0, q): map (q12, q) to negative values. */
    r -= SNTRUP_Q & ct_negative_mask(SNTRUP_Q12 - r);
    return (Fq)r;
}

/** @brief x mod 3 as -1, 0 or 1. Valid for |x| < 2^30. */
static small F3_freeze(int32_t x)
{
    int32_t t = (int32_t)(((int64_t)x * 1431655766) >> 32);
    int32_t r = x - t * 3;
    r += 3 & ct_negative_mask(r);
    r += 3 & ct_negative_mask(r);
    r -= 3 & ~ct_negative_mask(r - 3);
    r -= 3 & ~ct_negative_mask(r - 3);
    r -= 3 & ct_negative_mask(1 - r);
    return (small)r;
}

/** @brief Constant-time compare-exchange: afterwards *a <= *b. */
static void u32_minmax(uint32_t * a, uint32_t * b)
{
    uint64_t d = (uint64_t)*b - (uint64_t)*a;
    uint32_t mask = 0u - (uint32_t)(d >> 63);   /* all ones when *b < *a */
    uint32_t t = (*a ^ *b) & mask;
    *a ^= t;
    *b ^= t;
}

/** @brief Bitonic sorting network on SNTRUP_SORT_N words (data-independent schedule). */
static void u32_sort(uint32_t * x)
{
    uint32_t k = 0u;
    uint32_t j = 0u;
    uint32_t i = 0u;

    for(k = 2u; k <= SNTRUP_SORT_N; k <<= 1) {
        for(j = k >> 1; j > 0u; j >>= 1) {
            for(i = 0u; i < SNTRUP_SORT_N; i++) {
                uint32_t l = i ^ j;
                if(l > i) {
                    if((i & k) == 0u) {
                        u32_minmax(&x[i], &x[l]);
                    } else {
                        u32_minmax(&x[l], &x[i]);
                    }
                }
            }
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Polynomial arithmetic in R = Z[x]/(x^p - x - 1)                           */

/** @brief h = f * g in R/q, f in R/q, g small. */
static void Rq_mult_small(Fq * h, const Fq * f, const small * g)
{
    int32_t fg[SNTRUP_P + SNTRUP_P - 1];
    int i = 0;
    int j = 0;

    for(i = 0; i < SNTRUP_P + SNTRUP_P - 1; i++) {
        fg[i] = 0;
    }
    for(i = 0; i < SNTRUP_P; i++) {
        int32_t fi = f[i];
        for(j = 0; j < SNTRUP_P; j++) {
            fg[i + j] += fi * (int32_t)g[j];   /* |sum| <= p * q12 < 2^21 */
        }
    }
    for(i = 0; i < SNTRUP_P + SNTRUP_P - 1; i++) {
        fg[i] = Fq_freeze(fg[i]);
    }
    /* x^p = x + 1 */
    for(i = SNTRUP_P + SNTRUP_P - 2; i >= SNTRUP_P; i--) {
        fg[i - SNTRUP_P] = Fq_freeze(fg[i - SNTRUP_P] + fg[i]);
        fg[i - SNTRUP_P + 1] = Fq_freeze(fg[i - SNTRUP_P + 1] + fg[i]);
    }
    for(i = 0; i < SNTRUP_P; i++) {
        h[i] = (Fq)fg[i];
    }
}

/** @brief h = f * g in R/3. */
static void R3_mult(small * h, const small * f, const small * g)
{
    int32_t fg[SNTRUP_P + SNTRUP_P - 1];
    int i = 0;
    int j = 0;

    for(i = 0; i < SNTRUP_P + SNTRUP_P - 1; i++) {
        fg[i] = 0;
    }
    for(i = 0; i < SNTRUP_P; i++) {
        int32_t fi = f[i];
        for(j = 0; j < SNTRUP_P; j++) {
            fg[i + j] += fi * (int32_t)g[j];
        }
    }
    for(i = 0; i < SNTRUP_P + SNTRUP_P - 1; i++) {
        fg[i] = F3_freeze(fg[i]);
    }
    for(i = SNTRUP_P + SNTRUP_P - 2; i >= SNTRUP_P; i--) {
        fg[i - SNTRUP_P] = F3_freeze(fg[i - SNTRUP_P] + fg[i]);
        fg[i - SNTRUP_P + 1] = F3_freeze(fg[i - SNTRUP_P + 1] + fg[i]);
    }
    for(i = 0; i < SNTRUP_P; i++) {
        h[i] = (small)fg[i];
    }
}

/** @brief 1/a in Z/q by exponentiation a^(q-2). */
static Fq Fq_recip(Fq a1)
{
    int i = 1;
    Fq ai = a1;

    while(i < SNTRUP_Q - 2) {
        ai = Fq_freeze((int32_t)a1 * (int32_t)ai);
        i += 1;
    }
    return ai;
}

/**
 * @brief out = 1/in in R/3 (constant-time divstep inversion).
 * @return 0 when in is invertible, -1 otherwise.
 */
static int R3_recip(small * out, const small * in)
{
    small f[SNTRUP_P + 1], g[SNTRUP_P + 1], v[SNTRUP_P + 1], r[SNTRUP_P + 1];
    int i = 0;
    int loop = 0;
    int32_t delta = 1;
    int32_t sign = 0;
    int32_t swap = 0;
    int32_t t = 0;

    for(i = 0; i < SNTRUP_P + 1; i++) {
        v[i] = 0;
        r[i] = 0;
        f[i] = 0;
    }
    r[0] = 1;
    f[0] = 1;
    f[SNTRUP_P - 1] = -1;
    f[SNTRUP_P] = -1;
    for(i = 0; i < SNTRUP_P; i++) {
        g[SNTRUP_P - 1 - i] = in[i];
    }
    g[SNTRUP_P] = 0;

    for(loop = 0; loop < 2 * SNTRUP_P - 1; loop++) {
        for(i = SNTRUP_P; i > 0; i--) {
            v[i] = v[i - 1];
        }
        v[0] = 0;

        sign = -(int32_t)g[0] * (int32_t)f[0];
        swap = ct_negative_mask(-delta) & ct_nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;

        for(i = 0; i < SNTRUP_P + 1; i++) {
            t = swap & ((int32_t)f[i] ^ (int32_t)g[i]);
            f[i] = (small)((int32_t)f[i] ^ t);
            g[i] = (small)((int32_t)g[i] ^ t);
            t = swap & ((int32_t)v[i] ^ (int32_t)r[i]);
            v[i] = (small)((int32_t)v[i] ^ t);
            r[i] = (small)((int32_t)r[i] ^ t);
        }
        for(i = 0; i < SNTRUP_P + 1; i++) {
            g[i] = F3_freeze((int32_t)g[i] + sign * (int32_t)f[i]);
        }
        for(i = 0; i < SNTRUP_P + 1; i++) {
            r[i] = F3_freeze((int32_t)r[i] + sign * (int32_t)v[i]);
        }
        for(i = 0; i < SNTRUP_P; i++) {
            g[i] = g[i + 1];
        }
        g[SNTRUP_P] = 0;
    }

    sign = f[0];
    for(i = 0; i < SNTRUP_P; i++) {
        out[i] = (small)(sign * (int32_t)v[SNTRUP_P - 1 - i]);
    }
    t = ct_nonzero_mask(delta);
    noxssh_secure_zero(f, sizeof(f));
    noxssh_secure_zero(g, sizeof(g));
    noxssh_secure_zero(v, sizeof(v));
    noxssh_secure_zero(r, sizeof(r));
    return (int)t;
}

/**
 * @brief out = 1/(3 * in) in R/q (constant-time divstep inversion).
 * @return 0 when invertible, -1 otherwise.
 */
static int Rq_recip3(Fq * out, const small * in)
{
    Fq f[SNTRUP_P + 1], g[SNTRUP_P + 1], v[SNTRUP_P + 1], r[SNTRUP_P + 1];
    int i = 0;
    int loop = 0;
    int32_t delta = 1;
    int32_t swap = 0;
    int32_t t = 0;
    int32_t f0 = 0;
    int32_t g0 = 0;
    Fq scale = 0;

    for(i = 0; i < SNTRUP_P + 1; i++) {
        v[i] = 0;
        r[i] = 0;
        f[i] = 0;
    }
    r[0] = Fq_recip(3);
    f[0] = 1;
    f[SNTRUP_P - 1] = -1;
    f[SNTRUP_P] = -1;
    for(i = 0; i < SNTRUP_P; i++) {
        g[SNTRUP_P - 1 - i] = in[i];
    }
    g[SNTRUP_P] = 0;

    for(loop = 0; loop < 2 * SNTRUP_P - 1; loop++) {
        for(i = SNTRUP_P; i > 0; i--) {
            v[i] = v[i - 1];
        }
        v[0] = 0;

        swap = ct_negative_mask(-delta) & ct_nonzero_mask(g[0]);
        delta ^= swap & (delta ^ -delta);
        delta += 1;

        for(i = 0; i < SNTRUP_P + 1; i++) {
            t = swap & ((int32_t)f[i] ^ (int32_t)g[i]);
            f[i] = (Fq)((int32_t)f[i] ^ t);
            g[i] = (Fq)((int32_t)g[i] ^ t);
            t = swap & ((int32_t)v[i] ^ (int32_t)r[i]);
            v[i] = (Fq)((int32_t)v[i] ^ t);
            r[i] = (Fq)((int32_t)r[i] ^ t);
        }

        f0 = f[0];
        g0 = g[0];
        for(i = 0; i < SNTRUP_P + 1; i++) {
            g[i] = Fq_freeze(f0 * (int32_t)g[i] - g0 * (int32_t)f[i]);
        }
        for(i = 0; i < SNTRUP_P + 1; i++) {
            r[i] = Fq_freeze(f0 * (int32_t)r[i] - g0 * (int32_t)v[i]);
        }
        for(i = 0; i < SNTRUP_P; i++) {
            g[i] = g[i + 1];
        }
        g[SNTRUP_P] = 0;
    }

    scale = Fq_recip(f[0]);
    for(i = 0; i < SNTRUP_P; i++) {
        out[i] = Fq_freeze((int32_t)scale * (int32_t)v[SNTRUP_P - 1 - i]);
    }
    t = ct_nonzero_mask(delta);
    noxssh_secure_zero(f, sizeof(f));
    noxssh_secure_zero(g, sizeof(g));
    noxssh_secure_zero(v, sizeof(v));
    noxssh_secure_zero(r, sizeof(r));
    return (int)t;
}

/** @brief -1 unless r has exactly w nonzero coefficients. */
static int32_t Weightw_mask(const small * r)
{
    int32_t weight = 0;
    int i = 0;

    for(i = 0; i < SNTRUP_P; i++) {
        weight += (int32_t)(r[i] & 1);
    }
    return ct_nonzero_mask(weight - SNTRUP_W);
}

/* ------------------------------------------------------------------------ */
/* Encodings                                                                 */

/** @brief Four ternary coefficients per byte (value + 1 in two bits). */
static void Small_encode(uint8_t * s, const small * f)
{
    int i = 0;

    for(i = 0; i < SNTRUP_P / 4; i++) {
        uint8_t x = (uint8_t)(f[0] + 1);
        x = (uint8_t)(x + ((f[1] + 1) << 2));
        x = (uint8_t)(x + ((f[2] + 1) << 4));
        x = (uint8_t)(x + ((f[3] + 1) << 6));
        *s++ = x;
        f += 4;
    }
    *s = (uint8_t)(f[0] + 1);
}

static void Small_decode(small * f, const uint8_t * s)
{
    int i = 0;

    for(i = 0; i < SNTRUP_P / 4; i++) {
        uint8_t x = *s++;
        *f++ = (small)((x & 3) - 1);
        x >>= 2;
        *f++ = (small)((x & 3) - 1);
        x >>= 2;
        *f++ = (small)((x & 3) - 1);
        x >>= 2;
        *f++ = (small)((x & 3) - 1);
    }
    *f = (small)((*s & 3) - 1);
}

/**
 * @brief Mixed-radix encoding of R[i] in [0, M[i]) (M[i] < 16384), the
 *        specification's Encode(). Returns the number of bytes written.
 */
static uint32_t Encode(uint8_t * out, const uint16_t * R, const uint16_t * M, int len)
{
    uint16_t R2[(SNTRUP_P + 1) / 2];
    uint16_t M2[(SNTRUP_P + 1) / 2] = {0};
    uint32_t written = 0u;
    int i = 0;

    if(len == 1) {
        uint32_t r = R[0];
        uint32_t m = M[0];
        while(m > 1u) {
            out[written++] = (uint8_t)r;
            r >>= 8;
            m = (m + 255u) >> 8;
        }
        return written;
    }
    for(i = 0; i < len - 1; i += 2) {
        uint32_t m0 = M[i];
        uint32_t r = R[i] + R[i + 1] * m0;
        uint32_t m = M[i + 1] * m0;
        while(m >= 16384u) {
            out[written++] = (uint8_t)r;
            r >>= 8;
            m = (m + 255u) >> 8;
        }
        R2[i / 2] = (uint16_t)r;
        M2[i / 2] = (uint16_t)m;
    }
    if(i < len) {
        R2[i / 2] = R[i];
        M2[i / 2] = M[i];
    }
    return written + Encode(out + written, R2, M2, (len + 1) / 2);
}

/** @brief Inverse of Encode(). Returns the number of bytes consumed. */
static uint32_t Decode(uint16_t * out, const uint8_t * S, const uint16_t * M, int len)
{
    uint16_t R2[(SNTRUP_P + 1) / 2];
    uint16_t M2[(SNTRUP_P + 1) / 2] = {0};
    uint16_t bottomr[SNTRUP_P / 2];
    uint32_t bottomt[SNTRUP_P / 2];
    uint32_t used = 0u;
    int i = 0;

    if(len == 1) {
        if(M[0] == 1u) {
            out[0] = 0u;
        } else if(M[0] <= 256u) {
            out[0] = (uint16_t)(S[0] % M[0]);
            used = 1u;
        } else {
            out[0] = (uint16_t)(((uint32_t)S[0] + ((uint32_t)S[1] << 8)) % M[0]);
            used = 2u;
        }
        return used;
    }
    for(i = 0; i < len - 1; i += 2) {
        uint32_t m = (uint32_t)M[i] * (uint32_t)M[i + 1];
        if(m > 256u * 16383u) {
            bottomt[i / 2] = 256u * 256u;
            bottomr[i / 2] = (uint16_t)(S[used] + 256u * S[used + 1u]);
            used += 2u;
            M2[i / 2] = (uint16_t)((((m + 255u) >> 8) + 255u) >> 8);
        } else if(m >= 16384u) {
            bottomt[i / 2] = 256u;
            bottomr[i / 2] = S[used];
            used += 1u;
            M2[i / 2] = (uint16_t)((m + 255u) >> 8);
        } else {
            bottomt[i / 2] = 1u;
            bottomr[i / 2] = 0u;
            M2[i / 2] = (uint16_t)m;
        }
    }
    if(i < len) {
        M2[i / 2] = M[i];
    }
    used += Decode(R2, S + used, M2, (len + 1) / 2);
    for(i = 0; i < len - 1; i += 2) {
        uint32_t r = bottomr[i / 2] + bottomt[i / 2] * (uint32_t)R2[i / 2];
        out[i] = (uint16_t)(r % M[i]);
        out[i + 1] = (uint16_t)((r / M[i]) % M[i + 1]); /* reduction only matters for invalid input */
    }
    if(i < len) {
        out[i] = R2[i / 2];
    }
    return used;
}

static void Rq_encode(uint8_t * s, const Fq * r)
{
    uint16_t R[SNTRUP_P];
    uint16_t M[SNTRUP_P];
    int i = 0;

    for(i = 0; i < SNTRUP_P; i++) {
        R[i] = (uint16_t)(r[i] + SNTRUP_Q12);
        M[i] = SNTRUP_Q;
    }
    (void)Encode(s, R, M, SNTRUP_P);
}

static void Rq_decode(Fq * r, const uint8_t * s)
{
    uint16_t R[SNTRUP_P];
    uint16_t M[SNTRUP_P];
    int i = 0;

    for(i = 0; i < SNTRUP_P; i++) {
        M[i] = SNTRUP_Q;
    }
    (void)Decode(R, s, M, SNTRUP_P);
    for(i = 0; i < SNTRUP_P; i++) {
        r[i] = (Fq)((int32_t)R[i] - SNTRUP_Q12);
    }
}

/** @brief Rounded polynomial (coefficients multiple of 3): encode (r + q12) / 3. */
static void Rounded_encode(uint8_t * s, const Fq * r)
{
    uint16_t R[SNTRUP_P];
    uint16_t M[SNTRUP_P];
    int i = 0;

    for(i = 0; i < SNTRUP_P; i++) {
        R[i] = (uint16_t)((((int32_t)r[i] + SNTRUP_Q12) * 10923) >> 15);
        M[i] = SNTRUP_ROUNDED_M;
    }
    (void)Encode(s, R, M, SNTRUP_P);
}

static void Rounded_decode(Fq * r, const uint8_t * s)
{
    uint16_t R[SNTRUP_P];
    uint16_t M[SNTRUP_P];
    int i = 0;

    for(i = 0; i < SNTRUP_P; i++) {
        M[i] = SNTRUP_ROUNDED_M;
    }
    (void)Decode(R, s, M, SNTRUP_P);
    for(i = 0; i < SNTRUP_P; i++) {
        r[i] = (Fq)((int32_t)R[i] * 3 - SNTRUP_Q12);
    }
}

/* ------------------------------------------------------------------------ */
/* Hashing                                                                   */

/** @brief out = SHA-512(b || in)[0..32). */
static netnox_return_t Hash_prefix(uint8_t out[HASH_BYTES], int b, const uint8_t * in, uint32_t inlen)
{
    noxtls_sha_ctx_t ctx;
    uint8_t digest[64];
    uint8_t prefix = (uint8_t)b;
    int ok = (noxtls_sha_init(&ctx, NOXTLS_HASH_SHA_512) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_update(&ctx, &prefix, 1u) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_update(&ctx, in, inlen) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_finish(&ctx, digest) == NOXTLS_RETURN_SUCCESS);

    if(ok) {
        memcpy(out, digest, HASH_BYTES);
    }
    noxssh_secure_zero(digest, sizeof(digest));
    noxssh_secure_zero(&ctx, sizeof(ctx));
    return ok ? NETNOX_RETURN_SUCCESS : NETNOX_RETURN_FAILED;
}

/** @brief h = Hash_prefix(2, Hash_prefix(3, r_enc) || cache), cache = Hash_prefix(4, pk). */
static netnox_return_t HashConfirm(uint8_t * h, const uint8_t * r_enc, const uint8_t * cache)
{
    uint8_t x[HASH_BYTES * 2];
    netnox_return_t rc = Hash_prefix(x, 3, r_enc, INPUTS_BYTES);

    if(rc == NETNOX_RETURN_SUCCESS) {
        memcpy(x + HASH_BYTES, cache, HASH_BYTES);
        rc = Hash_prefix(h, 2, x, (uint32_t)sizeof(x));
    }
    noxssh_secure_zero(x, sizeof(x));
    return rc;
}

/** @brief k = Hash_prefix(b, Hash_prefix(3, y) || z), z = ciphertext with confirmation. */
static netnox_return_t HashSession(uint8_t * k, int b, const uint8_t * y, const uint8_t * z)
{
    uint8_t x[HASH_BYTES + CT_BYTES];
    netnox_return_t rc = Hash_prefix(x, 3, y, INPUTS_BYTES);

    if(rc == NETNOX_RETURN_SUCCESS) {
        memcpy(x + HASH_BYTES, z, CT_BYTES);
        rc = Hash_prefix(k, b, x, (uint32_t)sizeof(x));
    }
    noxssh_secure_zero(x, HASH_BYTES);
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Core scheme                                                               */

/** @brief Uniform small polynomial (each coefficient -1, 0, 1). */
static netnox_return_t Small_random(small * out)
{
    uint8_t buf[4 * SNTRUP_P];
    int i = 0;

    if(g_sntrup_randombytes(buf, (uint32_t)sizeof(buf)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    for(i = 0; i < SNTRUP_P; i++) {
        uint32_t x = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        out[i] = (small)((int32_t)(((x & 0x3fffffffu) * 3u) >> 30) - 1);
    }
    noxssh_secure_zero(buf, sizeof(buf));
    return NETNOX_RETURN_SUCCESS;
}

/** @brief Random short polynomial: exactly w coefficients +-1, positions from a constant-time sort. */
static netnox_return_t Short_random(small * out)
{
    uint32_t L[SNTRUP_SORT_N];
    uint8_t buf[4 * SNTRUP_P];
    int i = 0;

    if(g_sntrup_randombytes(buf, (uint32_t)sizeof(buf)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    for(i = 0; i < SNTRUP_P; i++) {
        uint32_t x = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        /* First w entries end in 00 or 10 (-> -1/+1), the rest in 01 (-> 0). */
        L[i] = (i < SNTRUP_W) ? (x & ~(uint32_t)1u) : ((x & ~(uint32_t)3u) | 1u);
    }
    for(i = SNTRUP_P; i < SNTRUP_SORT_N; i++) {
        L[i] = 0xFFFFFFFFu;   /* sorts after every real entry (all are <= 0xFFFFFFFE) */
    }
    u32_sort(L);
    for(i = 0; i < SNTRUP_P; i++) {
        out[i] = (small)((int32_t)(L[i] & 3u) - 1);
    }
    noxssh_secure_zero(buf, sizeof(buf));
    noxssh_secure_zero(L, sizeof(L));
    return NETNOX_RETURN_SUCCESS;
}

/** @brief c = Round(h * r). */
static void Encrypt(Fq * c, const small * r, const Fq * h)
{
    Fq hr[SNTRUP_P];
    int i = 0;

    Rq_mult_small(hr, h, r);
    for(i = 0; i < SNTRUP_P; i++) {
        c[i] = (Fq)(hr[i] - F3_freeze(hr[i]));
    }
}

/** @brief r = Decrypt(c) with secret f and 1/g mod 3; a fixed short value on failure. */
static void Decrypt(small * r, const Fq * c, const small * f, const small * ginv)
{
    Fq cf[SNTRUP_P];
    small e[SNTRUP_P];
    small ev[SNTRUP_P];
    int32_t mask = 0;
    int i = 0;

    Rq_mult_small(cf, c, f);
    for(i = 0; i < SNTRUP_P; i++) {
        e[i] = F3_freeze(Fq_freeze(3 * (int32_t)cf[i]));
    }
    R3_mult(ev, e, ginv);
    mask = Weightw_mask(ev);
    for(i = 0; i < SNTRUP_W; i++) {
        r[i] = (small)((((int32_t)ev[i] ^ 1) & ~mask) ^ 1);
    }
    for(i = SNTRUP_W; i < SNTRUP_P; i++) {
        r[i] = (small)((int32_t)ev[i] & ~mask);
    }
    noxssh_secure_zero(cf, sizeof(cf));
    noxssh_secure_zero(e, sizeof(e));
    noxssh_secure_zero(ev, sizeof(ev));
}

/** @brief c_out = Rounded_encode(Encrypt(r, pk)) || HashConfirm(r, cache); r_enc = Small_encode(r). */
static netnox_return_t Hide(uint8_t * c_out, uint8_t * r_enc, const small * r, const uint8_t * pk, const uint8_t * cache)
{
    Fq h[SNTRUP_P];
    Fq c[SNTRUP_P];

    Small_encode(r_enc, r);
    Rq_decode(h, pk);
    Encrypt(c, r, h);
    Rounded_encode(c_out, c);
    return HashConfirm(c_out + ROUNDED_BYTES, r_enc, cache);
}

netnox_return_t noxssh_sntrup761_keygen(uint8_t pk[NOXSSH_SNTRUP761_PK_LEN],
                                        uint8_t sk[NOXSSH_SNTRUP761_SK_LEN])
{
    small g[SNTRUP_P];
    small ginv[SNTRUP_P];
    small f[SNTRUP_P];
    Fq finv[SNTRUP_P];
    Fq h[SNTRUP_P];
    netnox_return_t rc = NETNOX_RETURN_FAILED;
    int tries = 0;

    if(pk == NULL || sk == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    /* g must be invertible mod 3; about 2/3 of small polynomials are. */
    for(tries = 0; tries < 64; tries++) {
        if(Small_random(g) != NETNOX_RETURN_SUCCESS) {
            goto out;
        }
        if(R3_recip(ginv, g) == 0) {
            break;
        }
    }
    if(tries == 64 || Short_random(f) != NETNOX_RETURN_SUCCESS) {
        goto out;
    }
    (void)Rq_recip3(finv, f);   /* R/q is a field: a nonzero f is always invertible */
    Rq_mult_small(h, finv, g);  /* h = g / (3f) */

    Rq_encode(pk, h);
    Small_encode(sk, f);
    Small_encode(sk + SMALL_BYTES, ginv);
    memcpy(sk + SECRETKEYS_BYTES, pk, NOXSSH_SNTRUP761_PK_LEN);
    /* rho: secret value for implicit rejection, then cache = Hash_prefix(4, pk). */
    if(g_sntrup_randombytes(sk + SECRETKEYS_BYTES + NOXSSH_SNTRUP761_PK_LEN, INPUTS_BYTES) != NETNOX_RETURN_SUCCESS) {
        goto out;
    }
    rc = Hash_prefix(sk + SECRETKEYS_BYTES + NOXSSH_SNTRUP761_PK_LEN + INPUTS_BYTES, 4, pk, NOXSSH_SNTRUP761_PK_LEN);
out:
    noxssh_secure_zero(g, sizeof(g));
    noxssh_secure_zero(ginv, sizeof(ginv));
    noxssh_secure_zero(f, sizeof(f));
    noxssh_secure_zero(finv, sizeof(finv));
    if(rc != NETNOX_RETURN_SUCCESS) {
        noxssh_secure_zero(sk, NOXSSH_SNTRUP761_SK_LEN);
    }
    return rc;
}

netnox_return_t noxssh_sntrup761_enc(uint8_t ct[NOXSSH_SNTRUP761_CT_LEN],
                                     uint8_t ss[NOXSSH_SNTRUP761_SS_LEN],
                                     const uint8_t pk[NOXSSH_SNTRUP761_PK_LEN])
{
    small r[SNTRUP_P];
    uint8_t r_enc[INPUTS_BYTES];
    uint8_t cache[HASH_BYTES];
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(ct == NULL || ss == NULL || pk == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(Hash_prefix(cache, 4, pk, NOXSSH_SNTRUP761_PK_LEN) == NETNOX_RETURN_SUCCESS &&
       Short_random(r) == NETNOX_RETURN_SUCCESS &&
       Hide(ct, r_enc, r, pk, cache) == NETNOX_RETURN_SUCCESS) {
        rc = HashSession(ss, 1, r_enc, ct);
    }
    noxssh_secure_zero(r, sizeof(r));
    noxssh_secure_zero(r_enc, sizeof(r_enc));
    if(rc != NETNOX_RETURN_SUCCESS) {
        noxssh_secure_zero(ss, NOXSSH_SNTRUP761_SS_LEN);
    }
    return rc;
}

netnox_return_t noxssh_sntrup761_dec(uint8_t ss[NOXSSH_SNTRUP761_SS_LEN],
                                     const uint8_t ct[NOXSSH_SNTRUP761_CT_LEN],
                                     const uint8_t sk[NOXSSH_SNTRUP761_SK_LEN])
{
    small f[SNTRUP_P];
    small ginv[SNTRUP_P];
    small r[SNTRUP_P];
    Fq c[SNTRUP_P];
    uint8_t r_enc[INPUTS_BYTES];
    uint8_t cnew[CT_BYTES];
    const uint8_t * pk = NULL;
    const uint8_t * rho = NULL;
    const uint8_t * cache = NULL;
    uint32_t diff = 0u;
    int32_t mask = 0;
    int i = 0;
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(ss == NULL || ct == NULL || sk == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    pk = sk + SECRETKEYS_BYTES;
    rho = pk + NOXSSH_SNTRUP761_PK_LEN;
    cache = rho + INPUTS_BYTES;

    Small_decode(f, sk);
    Small_decode(ginv, sk + SMALL_BYTES);
    Rounded_decode(c, ct);
    Decrypt(r, c, f, ginv);
    if(Hide(cnew, r_enc, r, pk, cache) == NETNOX_RETURN_SUCCESS) {
        for(i = 0; i < CT_BYTES; i++) {
            diff |= (uint32_t)(ct[i] ^ cnew[i]);
        }
        /* mask = 0 when the ciphertext re-encrypts exactly, -1 otherwise. */
        mask = ct_nonzero_mask((int32_t)diff);
        for(i = 0; i < INPUTS_BYTES; i++) {
            r_enc[i] = (uint8_t)(r_enc[i] ^ ((uint8_t)mask & (r_enc[i] ^ rho[i])));
        }
        rc = HashSession(ss, 1 + (int)mask, r_enc, ct);
    }
    noxssh_secure_zero(f, sizeof(f));
    noxssh_secure_zero(ginv, sizeof(ginv));
    noxssh_secure_zero(r, sizeof(r));
    noxssh_secure_zero(r_enc, sizeof(r_enc));
    noxssh_secure_zero(cnew, sizeof(cnew));
    if(rc != NETNOX_RETURN_SUCCESS) {
        noxssh_secure_zero(ss, NOXSSH_SNTRUP761_SS_LEN);
    }
    return rc;
}
