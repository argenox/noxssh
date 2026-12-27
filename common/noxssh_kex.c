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
* File:    noxssh_kex.c
* Summary: SSH key exchange shared by the NoxSSH client and server
*
*/

/**
 * @file noxssh_kex.c
 * @brief SSH-2 key exchange: negotiation, curve25519-sha256,
 *        mlkem768x25519-sha256, exchange hash and key derivation.
 */

#include <string.h>

#include "noxssh_kex.h"

#include "../noxtls/noxtls-lib/common/noxtls_ct.h"
#include "../noxtls/noxtls-lib/mdigest/noxtls_sha.h"
#include "../noxtls/noxtls-lib/mdigest/noxtls_hash.h"
#include "../noxtls/noxtls-lib/pkc/x25519/noxtls_x25519.h"
#if NOXSSH_ENABLE_PQC
#include "../noxtls/noxtls-lib/pkc/mlkem/noxtls_mlkem.h"
#if !defined(NOXTLS_FEATURE_ML_KEM) || !NOXTLS_FEATURE_ML_KEM
#error "NOXSSH_ENABLE_PQC requires NoxTLS built with NOXTLS_CFG_FEATURE_ML_KEM=ON"
#endif
#endif
#if NOXSSH_ENABLE_SNTRUP761
#include "noxssh_sntrup761.h"
#endif

void noxssh_secure_zero(void * ptr, size_t len)
{
    if(ptr != NULL && len > 0u) {
        noxtls_secure_zero(ptr, len);
    }
}

int noxssh_ct_equal(const uint8_t * a, const uint8_t * b, uint32_t len)
{
    uint8_t diff = 0u;
    uint32_t i = 0u;

    if(a == NULL || b == NULL) {
        return 0;
    }
    for(i = 0u; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0u) ? 1 : 0;
}

static int noxssh_name_equals(const uint8_t * name, uint32_t name_len, const char * literal)
{
    uint32_t lit_len = (uint32_t)strlen(literal);
    return (name != NULL && name_len == lit_len && memcmp(name, literal, lit_len) == 0) ? 1 : 0;
}

noxssh_kex_alg_t noxssh_kex_alg_from_name(const uint8_t * name, uint32_t name_len)
{
    if(noxssh_name_equals(name, name_len, NOXSSH_KEX_NAME_CURVE25519) ||
       noxssh_name_equals(name, name_len, NOXSSH_KEX_NAME_CURVE25519_LIBSSH)) {
        return NOXSSH_KEX_CURVE25519_SHA256;
    }
#if NOXSSH_ENABLE_PQC
    if(noxssh_name_equals(name, name_len, NOXSSH_KEX_NAME_MLKEM768X25519)) {
        return NOXSSH_KEX_MLKEM768X25519_SHA256;
    }
#endif
#if NOXSSH_ENABLE_SNTRUP761
    if(noxssh_name_equals(name, name_len, NOXSSH_KEX_NAME_SNTRUP761X25519) ||
       noxssh_name_equals(name, name_len, NOXSSH_KEX_NAME_SNTRUP761X25519_OPENSSH)) {
        return NOXSSH_KEX_SNTRUP761X25519_SHA512;
    }
#endif
    return NOXSSH_KEX_NONE;
}

const char * noxssh_kex_alg_name(noxssh_kex_alg_t alg)
{
    switch(alg) {
    case NOXSSH_KEX_CURVE25519_SHA256:
        return NOXSSH_KEX_NAME_CURVE25519;
    case NOXSSH_KEX_MLKEM768X25519_SHA256:
        return NOXSSH_KEX_NAME_MLKEM768X25519;
    case NOXSSH_KEX_SNTRUP761X25519_SHA512:
        return NOXSSH_KEX_NAME_SNTRUP761X25519;
    default:
        return "none";
    }
}

int noxssh_kex_alg_is_pq(noxssh_kex_alg_t alg)
{
    return (alg == NOXSSH_KEX_MLKEM768X25519_SHA256 || alg == NOXSSH_KEX_SNTRUP761X25519_SHA512) ? 1 : 0;
}

uint32_t noxssh_kex_hash_len(noxssh_kex_alg_t alg)
{
    switch(alg) {
    case NOXSSH_KEX_CURVE25519_SHA256:
    case NOXSSH_KEX_MLKEM768X25519_SHA256:
        return 32u;
    case NOXSSH_KEX_SNTRUP761X25519_SHA512:
        return 64u;
    default:
        return 0u;
    }
}

/** @brief NoxTLS hash selector for a method (SHA-256 unless the method says otherwise). */
static noxtls_hash_algos_t noxssh_kex_hash_algo(noxssh_kex_alg_t alg)
{
    return (alg == NOXSSH_KEX_SNTRUP761X25519_SHA512) ? NOXTLS_HASH_SHA_512 : NOXTLS_HASH_SHA_256;
}

noxssh_cipher_alg_t noxssh_cipher_from_name(const uint8_t * name, uint32_t name_len)
{
    if(noxssh_name_equals(name, name_len, NOXSSH_CIPHER_NAME_AES256_CTR)) {
        return NOXSSH_CIPHER_AES256_CTR;
    }
    if(noxssh_name_equals(name, name_len, NOXSSH_CIPHER_NAME_AES128_CTR)) {
        return NOXSSH_CIPHER_AES128_CTR;
    }
    return NOXSSH_CIPHER_NONE;
}

const char * noxssh_cipher_name(noxssh_cipher_alg_t alg)
{
    switch(alg) {
    case NOXSSH_CIPHER_AES128_CTR:
        return NOXSSH_CIPHER_NAME_AES128_CTR;
    case NOXSSH_CIPHER_AES256_CTR:
        return NOXSSH_CIPHER_NAME_AES256_CTR;
    default:
        return "none";
    }
}

uint32_t noxssh_cipher_key_len(noxssh_cipher_alg_t alg)
{
    switch(alg) {
    case NOXSSH_CIPHER_AES128_CTR:
        return 16u;
    case NOXSSH_CIPHER_AES256_CTR:
        return 32u;
    default:
        return 0u;
    }
}

int noxssh_namelist_contains(const uint8_t * list, uint32_t list_len, const char * token)
{
    uint32_t start = 0u;
    uint32_t token_len = 0u;

    if(list == NULL || token == NULL) {
        return 0;
    }
    token_len = (uint32_t)strlen(token);
    if(token_len == 0u) {
        return 0;
    }
    while(start < list_len) {
        uint32_t end = start;
        while(end < list_len && list[end] != (uint8_t)',') {
            end++;
        }
        if((end - start) == token_len && memcmp(&list[start], token, token_len) == 0) {
            return 1;
        }
        start = end + 1u;
    }
    return 0;
}

netnox_return_t noxssh_negotiate_name(const uint8_t * client_list, uint32_t client_list_len,
                                      const uint8_t * server_list, uint32_t server_list_len,
                                      char * out_name, uint32_t out_max)
{
    uint32_t start = 0u;

    if(client_list == NULL || server_list == NULL || out_name == NULL || out_max == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    out_name[0] = '\0';
    while(start < client_list_len) {
        uint32_t end = start;
        uint32_t s_start = 0u;
        uint32_t len = 0u;

        while(end < client_list_len && client_list[end] != (uint8_t)',') {
            end++;
        }
        len = end - start;
        if(len > 0u) {
            while(s_start < server_list_len) {
                uint32_t s_end = s_start;
                while(s_end < server_list_len && server_list[s_end] != (uint8_t)',') {
                    s_end++;
                }
                if((s_end - s_start) == len && memcmp(&server_list[s_start], &client_list[start], len) == 0) {
                    if(len + 1u > out_max) {
                        return NETNOX_RETURN_FAILED;
                    }
                    memcpy(out_name, &client_list[start], len);
                    out_name[len] = '\0';
                    return NETNOX_RETURN_SUCCESS;
                }
                s_start = s_end + 1u;
            }
        }
        start = end + 1u;
    }
    return NETNOX_RETURN_FAILED;
}

netnox_return_t noxssh_kex_validate_alg_list(const char * list)
{
    uint32_t start = 0u;
    uint32_t list_len = 0u;
    uint32_t count = 0u;

    if(list == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    list_len = (uint32_t)strlen(list);
    if(list_len == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    while(start <= list_len) {
        uint32_t end = start;
        while(end < list_len && list[end] != ',') {
            end++;
        }
        if(end == start ||
           noxssh_kex_alg_from_name((const uint8_t *)&list[start], end - start) == NOXSSH_KEX_NONE) {
            return NETNOX_RETURN_FAILED;
        }
        count++;
        start = end + 1u;
    }
    return (count > 0u) ? NETNOX_RETURN_SUCCESS : NETNOX_RETURN_FAILED;
}

const char * noxssh_kex_default_alg_list(void)
{
    return NETNOX_SSH_KEX_ALG_LIST;
}

/** @brief Write a 32-byte big-endian unsigned value as an SSH mpint (RFC 4251 section 5). */
static netnox_return_t noxssh_kex_encode_mpint32(const uint8_t in[32], uint8_t * out, uint32_t out_max, uint32_t * out_len)
{
    uint32_t first = 0u;
    uint32_t value_len = 0u;
    uint32_t pos = 0u;
    uint32_t need = 0u;

    while(first < 32u && in[first] == 0u) {
        first++;
    }
    value_len = 32u - first;
    need = 4u + value_len + (((value_len > 0u) && ((in[first] & 0x80u) != 0u)) ? 1u : 0u);
    if(out == NULL || out_len == NULL || need > out_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    out[0] = (uint8_t)(((need - 4u) >> 24) & 0xFFu);
    out[1] = (uint8_t)(((need - 4u) >> 16) & 0xFFu);
    out[2] = (uint8_t)(((need - 4u) >> 8) & 0xFFu);
    out[3] = (uint8_t)((need - 4u) & 0xFFu);
    pos = 4u;
    if(need - 4u > value_len) {
        out[pos++] = 0u;
    }
    if(value_len > 0u) {
        memcpy(&out[pos], &in[first], value_len);
        pos += value_len;
    }
    *out_len = pos;
    return NETNOX_RETURN_SUCCESS;
}

/** @brief Write bytes as an SSH string (uint32 length || data). */
static netnox_return_t noxssh_kex_encode_string(const uint8_t * in, uint32_t in_len, uint8_t * out, uint32_t out_max, uint32_t * out_len)
{
    if(out == NULL || out_len == NULL || (in == NULL && in_len != 0u) || (4u + in_len) > out_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    out[0] = (uint8_t)((in_len >> 24) & 0xFFu);
    out[1] = (uint8_t)((in_len >> 16) & 0xFFu);
    out[2] = (uint8_t)((in_len >> 8) & 0xFFu);
    out[3] = (uint8_t)(in_len & 0xFFu);
    if(in_len > 0u) {
        memcpy(&out[4], in, in_len);
    }
    *out_len = 4u + in_len;
    return NETNOX_RETURN_SUCCESS;
}

#if NOXSSH_ENABLE_PQC || NOXSSH_ENABLE_SNTRUP761
/** @brief Hybrid K = string(HASH(K_PQ || K_CL)), HASH being the method's hash (32-byte K_PQ). */
static netnox_return_t noxssh_kex_hybrid_k(noxssh_kex_alg_t alg,
                                           const uint8_t k_pq[32],
                                           const uint8_t k_cl[NOXSSH_X25519_LEN],
                                           uint8_t * out_k_enc, uint32_t out_max, uint32_t * out_len)
{
    noxtls_sha_ctx_t ctx;
    uint8_t digest[NOXSSH_KEX_HASH_MAX];
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(noxtls_sha_init(&ctx, noxssh_kex_hash_algo(alg)) == NOXTLS_RETURN_SUCCESS &&
       noxtls_sha_update(&ctx, k_pq, 32u) == NOXTLS_RETURN_SUCCESS &&
       noxtls_sha_update(&ctx, k_cl, NOXSSH_X25519_LEN) == NOXTLS_RETURN_SUCCESS &&
       noxtls_sha_finish(&ctx, digest) == NOXTLS_RETURN_SUCCESS) {
        rc = noxssh_kex_encode_string(digest, noxssh_kex_hash_len(alg), out_k_enc, out_max, out_len);
    }
    noxssh_secure_zero(digest, sizeof(digest));
    noxssh_secure_zero(&ctx, sizeof(ctx));
    return rc;
}
#endif

netnox_return_t noxssh_kex_client_init(noxssh_kex_client_state_t * state,
                                       noxssh_kex_alg_t alg,
                                       uint8_t * out_init, uint32_t out_max, uint32_t * out_len)
{
    if(state == NULL || out_init == NULL || out_len == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    noxssh_secure_zero(state, sizeof(*state));
    state->alg = alg;

    if(noxtls_x25519_generate_key(state->x25519_sk, state->x25519_pk) != NOXTLS_RETURN_SUCCESS) {
        noxssh_kex_client_abort(state);
        return NETNOX_RETURN_FAILED;
    }

    if(alg == NOXSSH_KEX_CURVE25519_SHA256) {
        if(out_max < NOXSSH_X25519_LEN) {
            noxssh_kex_client_abort(state);
            return NETNOX_RETURN_BAD_PARAM;
        }
        memcpy(out_init, state->x25519_pk, NOXSSH_X25519_LEN);
        *out_len = NOXSSH_X25519_LEN;
        return NETNOX_RETURN_SUCCESS;
    }
#if NOXSSH_ENABLE_PQC
    if(alg == NOXSSH_KEX_MLKEM768X25519_SHA256) {
        if(out_max < NOXSSH_MLKEM768_PK_LEN + NOXSSH_X25519_LEN ||
           noxtls_mlkem_public_key_len(NOXTLS_MLKEM_768) != NOXSSH_MLKEM768_PK_LEN ||
           noxtls_mlkem_secret_key_len(NOXTLS_MLKEM_768) != NOXSSH_MLKEM768_SK_LEN) {
            noxssh_kex_client_abort(state);
            return NETNOX_RETURN_BAD_PARAM;
        }
        if(noxtls_mlkem_keygen(NOXTLS_MLKEM_768, state->mlkem_pk, state->mlkem_sk) != NOXTLS_RETURN_SUCCESS) {
            noxssh_kex_client_abort(state);
            return NETNOX_RETURN_FAILED;
        }
        /* C_INIT = C_PK2 (ML-KEM-768 encapsulation key) || C_PK1 (X25519 public key). */
        memcpy(out_init, state->mlkem_pk, NOXSSH_MLKEM768_PK_LEN);
        memcpy(out_init + NOXSSH_MLKEM768_PK_LEN, state->x25519_pk, NOXSSH_X25519_LEN);
        *out_len = NOXSSH_MLKEM768_PK_LEN + NOXSSH_X25519_LEN;
        return NETNOX_RETURN_SUCCESS;
    }
#endif
#if NOXSSH_ENABLE_SNTRUP761
    if(alg == NOXSSH_KEX_SNTRUP761X25519_SHA512) {
        if(out_max < NOXSSH_SNTRUP761_PUBLIC_LEN + NOXSSH_X25519_LEN) {
            noxssh_kex_client_abort(state);
            return NETNOX_RETURN_BAD_PARAM;
        }
        if(noxssh_sntrup761_keygen(state->sntrup_pk, state->sntrup_sk) != NETNOX_RETURN_SUCCESS) {
            noxssh_kex_client_abort(state);
            return NETNOX_RETURN_FAILED;
        }
        /* C_INIT = sntrup761 public key || X25519 public key. */
        memcpy(out_init, state->sntrup_pk, NOXSSH_SNTRUP761_PUBLIC_LEN);
        memcpy(out_init + NOXSSH_SNTRUP761_PUBLIC_LEN, state->x25519_pk, NOXSSH_X25519_LEN);
        *out_len = NOXSSH_SNTRUP761_PUBLIC_LEN + NOXSSH_X25519_LEN;
        return NETNOX_RETURN_SUCCESS;
    }
#endif
    noxssh_kex_client_abort(state);
    return NETNOX_RETURN_BAD_PARAM;
}

netnox_return_t noxssh_kex_client_finish(noxssh_kex_client_state_t * state,
                                         const uint8_t * server_reply, uint32_t server_reply_len,
                                         uint8_t * out_k_enc, uint32_t out_max, uint32_t * out_k_enc_len)
{
    uint8_t k_cl[NOXSSH_X25519_LEN];
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(state == NULL || server_reply == NULL || out_k_enc == NULL || out_k_enc_len == NULL) {
        noxssh_kex_client_abort(state);
        return NETNOX_RETURN_BAD_PARAM;
    }

    if(state->alg == NOXSSH_KEX_CURVE25519_SHA256) {
        if(server_reply_len == NOXSSH_X25519_LEN &&
           noxtls_x25519_shared_secret(state->x25519_sk, server_reply, k_cl) == NOXTLS_RETURN_SUCCESS) {
            rc = noxssh_kex_encode_mpint32(k_cl, out_k_enc, out_max, out_k_enc_len);
        }
    }
#if NOXSSH_ENABLE_PQC
    else if(state->alg == NOXSSH_KEX_MLKEM768X25519_SHA256) {
        uint8_t k_pq[NOXSSH_MLKEM_SS_LEN];
        /* S_REPLY = S_CT2 (ML-KEM-768 ciphertext) || S_PK1 (X25519 public key). */
        if(server_reply_len == NOXSSH_MLKEM768_CT_LEN + NOXSSH_X25519_LEN &&
           noxtls_mlkem_decaps_ex(NOXTLS_MLKEM_768, state->mlkem_pk, state->mlkem_sk,
                                  server_reply, NOXSSH_MLKEM768_CT_LEN, k_pq) == NOXTLS_RETURN_SUCCESS &&
           noxtls_x25519_shared_secret(state->x25519_sk, server_reply + NOXSSH_MLKEM768_CT_LEN, k_cl) == NOXTLS_RETURN_SUCCESS) {
            rc = noxssh_kex_hybrid_k(state->alg, k_pq, k_cl, out_k_enc, out_max, out_k_enc_len);
        }
        noxssh_secure_zero(k_pq, sizeof(k_pq));
    }
#endif
#if NOXSSH_ENABLE_SNTRUP761
    else if(state->alg == NOXSSH_KEX_SNTRUP761X25519_SHA512) {
        uint8_t k_pq[32];
        /* S_REPLY = sntrup761 ciphertext || X25519 public key. */
        if(server_reply_len == NOXSSH_SNTRUP761_CIPHER_LEN + NOXSSH_X25519_LEN &&
           noxssh_sntrup761_dec(k_pq, server_reply, state->sntrup_sk) == NETNOX_RETURN_SUCCESS &&
           noxtls_x25519_shared_secret(state->x25519_sk, server_reply + NOXSSH_SNTRUP761_CIPHER_LEN, k_cl) == NOXTLS_RETURN_SUCCESS) {
            rc = noxssh_kex_hybrid_k(state->alg, k_pq, k_cl, out_k_enc, out_max, out_k_enc_len);
        }
        noxssh_secure_zero(k_pq, sizeof(k_pq));
    }
#endif
    noxssh_secure_zero(k_cl, sizeof(k_cl));
    noxssh_kex_client_abort(state);
    return rc;
}

void noxssh_kex_client_abort(noxssh_kex_client_state_t * state)
{
    if(state != NULL) {
        noxssh_secure_zero(state, sizeof(*state));
    }
}

netnox_return_t noxssh_kex_server_reply(noxssh_kex_alg_t alg,
                                        const uint8_t * client_init, uint32_t client_init_len,
                                        uint8_t * out_reply, uint32_t reply_max, uint32_t * out_reply_len,
                                        uint8_t * out_k_enc, uint32_t k_enc_max, uint32_t * out_k_enc_len)
{
    uint8_t sk[NOXSSH_X25519_LEN];
    uint8_t pk[NOXSSH_X25519_LEN];
    uint8_t k_cl[NOXSSH_X25519_LEN];
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(client_init == NULL || out_reply == NULL || out_reply_len == NULL ||
       out_k_enc == NULL || out_k_enc_len == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }

    if(alg == NOXSSH_KEX_CURVE25519_SHA256) {
        if(client_init_len == NOXSSH_X25519_LEN && reply_max >= NOXSSH_X25519_LEN &&
           noxtls_x25519_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS &&
           noxtls_x25519_shared_secret(sk, client_init, k_cl) == NOXTLS_RETURN_SUCCESS &&
           noxssh_kex_encode_mpint32(k_cl, out_k_enc, k_enc_max, out_k_enc_len) == NETNOX_RETURN_SUCCESS) {
            memcpy(out_reply, pk, NOXSSH_X25519_LEN);
            *out_reply_len = NOXSSH_X25519_LEN;
            rc = NETNOX_RETURN_SUCCESS;
        }
    }
#if NOXSSH_ENABLE_PQC
    else if(alg == NOXSSH_KEX_MLKEM768X25519_SHA256) {
        uint8_t k_pq[NOXSSH_MLKEM_SS_LEN];
        if(client_init_len == NOXSSH_MLKEM768_PK_LEN + NOXSSH_X25519_LEN &&
           reply_max >= NOXSSH_MLKEM768_CT_LEN + NOXSSH_X25519_LEN &&
           noxtls_mlkem_ciphertext_len(NOXTLS_MLKEM_768) == NOXSSH_MLKEM768_CT_LEN &&
           /* Length-checked encapsulation runs the FIPS 203 encapsulation-key check. */
           noxtls_mlkem_encaps_ex(NOXTLS_MLKEM_768, client_init, NOXSSH_MLKEM768_PK_LEN,
                                  out_reply, k_pq) == NOXTLS_RETURN_SUCCESS &&
           noxtls_x25519_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS &&
           noxtls_x25519_shared_secret(sk, client_init + NOXSSH_MLKEM768_PK_LEN, k_cl) == NOXTLS_RETURN_SUCCESS &&
           noxssh_kex_hybrid_k(alg, k_pq, k_cl, out_k_enc, k_enc_max, out_k_enc_len) == NETNOX_RETURN_SUCCESS) {
            memcpy(out_reply + NOXSSH_MLKEM768_CT_LEN, pk, NOXSSH_X25519_LEN);
            *out_reply_len = NOXSSH_MLKEM768_CT_LEN + NOXSSH_X25519_LEN;
            rc = NETNOX_RETURN_SUCCESS;
        }
        noxssh_secure_zero(k_pq, sizeof(k_pq));
    }
#endif
#if NOXSSH_ENABLE_SNTRUP761
    else if(alg == NOXSSH_KEX_SNTRUP761X25519_SHA512) {
        uint8_t k_pq[32];
        if(client_init_len == NOXSSH_SNTRUP761_PUBLIC_LEN + NOXSSH_X25519_LEN &&
           reply_max >= NOXSSH_SNTRUP761_CIPHER_LEN + NOXSSH_X25519_LEN &&
           noxssh_sntrup761_enc(out_reply, k_pq, client_init) == NETNOX_RETURN_SUCCESS &&
           noxtls_x25519_generate_key(sk, pk) == NOXTLS_RETURN_SUCCESS &&
           noxtls_x25519_shared_secret(sk, client_init + NOXSSH_SNTRUP761_PUBLIC_LEN, k_cl) == NOXTLS_RETURN_SUCCESS &&
           noxssh_kex_hybrid_k(alg, k_pq, k_cl, out_k_enc, k_enc_max, out_k_enc_len) == NETNOX_RETURN_SUCCESS) {
            memcpy(out_reply + NOXSSH_SNTRUP761_CIPHER_LEN, pk, NOXSSH_X25519_LEN);
            *out_reply_len = NOXSSH_SNTRUP761_CIPHER_LEN + NOXSSH_X25519_LEN;
            rc = NETNOX_RETURN_SUCCESS;
        }
        noxssh_secure_zero(k_pq, sizeof(k_pq));
    }
#endif
    noxssh_secure_zero(sk, sizeof(sk));
    noxssh_secure_zero(k_cl, sizeof(k_cl));
    if(rc != NETNOX_RETURN_SUCCESS) {
        noxssh_secure_zero(out_k_enc, k_enc_max);
        *out_k_enc_len = 0u;
    }
    return rc;
}

/** @brief Feed an SSH string (uint32 length || data) into a SHA context. */
static int noxssh_sha_update_string(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len)
{
    uint8_t len_be[4];

    len_be[0] = (uint8_t)((len >> 24) & 0xFFu);
    len_be[1] = (uint8_t)((len >> 16) & 0xFFu);
    len_be[2] = (uint8_t)((len >> 8) & 0xFFu);
    len_be[3] = (uint8_t)(len & 0xFFu);
    if(noxtls_sha_update(ctx, len_be, 4u) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    if(len > 0u && noxtls_sha_update(ctx, data, len) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    return 1;
}

netnox_return_t noxssh_kex_exchange_hash(noxssh_kex_alg_t alg,
                                         const char * v_c, const char * v_s,
                                         const uint8_t * i_c, uint32_t i_c_len,
                                         const uint8_t * i_s, uint32_t i_s_len,
                                         const uint8_t * k_s, uint32_t k_s_len,
                                         const uint8_t * q_c, uint32_t q_c_len,
                                         const uint8_t * q_s, uint32_t q_s_len,
                                         const uint8_t * k_enc, uint32_t k_enc_len,
                                         uint8_t * out_h, uint32_t out_max, uint32_t * out_h_len)
{
    noxtls_sha_ctx_t ctx;
    int ok = 0;
    uint32_t h_len = noxssh_kex_hash_len(alg);

    if(v_c == NULL || v_s == NULL || i_c == NULL || i_s == NULL || k_s == NULL ||
       q_c == NULL || q_s == NULL || k_enc == NULL || k_enc_len == 0u || out_h == NULL ||
       out_h_len == NULL || h_len == 0u || out_max < h_len) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    ok = (noxtls_sha_init(&ctx, noxssh_kex_hash_algo(alg)) == NOXTLS_RETURN_SUCCESS) &&
         noxssh_sha_update_string(&ctx, (const uint8_t *)v_c, (uint32_t)strlen(v_c)) &&
         noxssh_sha_update_string(&ctx, (const uint8_t *)v_s, (uint32_t)strlen(v_s)) &&
         noxssh_sha_update_string(&ctx, i_c, i_c_len) &&
         noxssh_sha_update_string(&ctx, i_s, i_s_len) &&
         noxssh_sha_update_string(&ctx, k_s, k_s_len) &&
         noxssh_sha_update_string(&ctx, q_c, q_c_len) &&
         noxssh_sha_update_string(&ctx, q_s, q_s_len) &&
         (noxtls_sha_update(&ctx, k_enc, k_enc_len) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_finish(&ctx, out_h) == NOXTLS_RETURN_SUCCESS);
    noxssh_secure_zero(&ctx, sizeof(ctx));
    if(!ok) {
        return NETNOX_RETURN_FAILED;
    }
    *out_h_len = h_len;
    return NETNOX_RETURN_SUCCESS;
}

netnox_return_t noxssh_kex_derive_key(noxssh_kex_alg_t alg,
                                      const uint8_t * k_enc, uint32_t k_enc_len,
                                      const uint8_t * h, uint32_t h_len,
                                      const uint8_t * session_id, uint32_t session_id_len,
                                      uint8_t selector,
                                      uint8_t * out, uint32_t out_len)
{
    noxtls_sha_ctx_t ctx;
    uint8_t digest[NOXSSH_KEX_HASH_MAX];
    uint32_t produced = 0u;
    uint32_t dlen = noxssh_kex_hash_len(alg);
    noxtls_hash_algos_t halg = noxssh_kex_hash_algo(alg);
    int ok = 0;

    if(k_enc == NULL || k_enc_len == 0u || h == NULL || h_len == 0u || session_id == NULL || session_id_len == 0u ||
       out == NULL || out_len == 0u || dlen == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }

    /* K1 = HASH(K || H || X || session_id) */
    ok = (noxtls_sha_init(&ctx, halg) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_update(&ctx, k_enc, k_enc_len) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_update(&ctx, h, h_len) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_update(&ctx, &selector, 1u) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_update(&ctx, session_id, session_id_len) == NOXTLS_RETURN_SUCCESS) &&
         (noxtls_sha_finish(&ctx, digest) == NOXTLS_RETURN_SUCCESS);
    while(ok) {
        uint32_t take = out_len - produced;
        if(take > dlen) {
            take = dlen;
        }
        memcpy(out + produced, digest, take);
        produced += take;
        if(produced >= out_len) {
            break;
        }
        /* Kn = HASH(K || H || K1 || ... || Kn-1) */
        ok = (noxtls_sha_init(&ctx, halg) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_update(&ctx, k_enc, k_enc_len) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_update(&ctx, h, h_len) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_update(&ctx, out, produced) == NOXTLS_RETURN_SUCCESS) &&
             (noxtls_sha_finish(&ctx, digest) == NOXTLS_RETURN_SUCCESS);
    }
    noxssh_secure_zero(digest, sizeof(digest));
    noxssh_secure_zero(&ctx, sizeof(ctx));
    if(!ok) {
        noxssh_secure_zero(out, out_len);
        return NETNOX_RETURN_FAILED;
    }
    return NETNOX_RETURN_SUCCESS;
}

netnox_return_t noxssh_kex_k_enc_to_raw32(noxssh_kex_alg_t alg, uint8_t * k_enc, uint32_t * k_enc_len)
{
    uint8_t raw[32];
    uint32_t value_len = 0u;
    const uint8_t * value = NULL;

    if(k_enc == NULL || k_enc_len == NULL || *k_enc_len < 4u || alg != NOXSSH_KEX_CURVE25519_SHA256) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    value_len = ((uint32_t)k_enc[0] << 24) | ((uint32_t)k_enc[1] << 16) |
                ((uint32_t)k_enc[2] << 8) | (uint32_t)k_enc[3];
    if(value_len + 4u != *k_enc_len) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    value = &k_enc[4];
    if(value_len == 33u && value[0] == 0u) {
        value++;
        value_len--;
    }
    if(value_len > 32u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    memset(raw, 0, sizeof(raw));
    memcpy(&raw[32u - value_len], value, value_len);
    memcpy(k_enc, raw, sizeof(raw));
    *k_enc_len = 32u;
    noxssh_secure_zero(raw, sizeof(raw));
    return NETNOX_RETURN_SUCCESS;
}
