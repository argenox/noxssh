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
* File:    noxssh_kex.h
* Summary: SSH key exchange shared by the NoxSSH client and server
*
*/

/**
 * @file noxssh_kex.h
 * @brief SSH-2 key exchange primitives shared by the client and the server.
 *
 * Covers algorithm negotiation (RFC 4253 section 7.1), the two supported key
 * exchange methods, the exchange hash and key derivation (RFC 4253 sections 7.2
 * and 8), and the strict key exchange extension (OpenSSH
 * kex-strict-[cs]-v00@openssh.com, the Terrapin / CVE-2023-48795 mitigation).
 *
 * Key exchange methods:
 * - curve25519-sha256 (RFC 8731): X25519 ECDH, K encoded as mpint.
 * - mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex, OpenSSH 9.9+):
 *   post-quantum hybrid of ML-KEM-768 (FIPS 203) and X25519. The client sends
 *   C_INIT = ML-KEM-768 encapsulation key || X25519 public key, the server
 *   replies S_REPLY = ML-KEM-768 ciphertext || X25519 public key, and
 *   K = SHA-256(K_PQ || K_CL) is encoded as an SSH string.
 * - sntrup761x25519-sha512 (draft-ietf-sshm-ntruprime-ssh, OpenSSH 8.5+ as
 *   sntrup761x25519-sha512@openssh.com): post-quantum hybrid of Streamlined
 *   NTRU Prime sntrup761 and X25519, same layout as the ML-KEM hybrid, with
 *   SHA-512 as the exchange hash: K = SHA-512(K_PQ || K_CL) as an SSH string.
 *
 * The exchange hash H (and so the session identifier) is as long as the
 * method's hash: 32 bytes for SHA-256 methods, 64 for sntrup761x25519-sha512.
 */

#ifndef _NOXSSH_KEX_H_
#define _NOXSSH_KEX_H_

#include <stddef.h>
#include <stdint.h>

#include "noxssh_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Key exchange method name: X25519 (RFC 8731). */
#define NOXSSH_KEX_NAME_CURVE25519 "curve25519-sha256"
/** @brief Pre-RFC alias of curve25519-sha256 still offered by many servers. */
#define NOXSSH_KEX_NAME_CURVE25519_LIBSSH "curve25519-sha256@libssh.org"
/** @brief Key exchange method name: ML-KEM-768 + X25519 post-quantum hybrid. */
#define NOXSSH_KEX_NAME_MLKEM768X25519 "mlkem768x25519-sha256"
/** @brief Key exchange method name: sntrup761 + X25519 post-quantum hybrid. */
#define NOXSSH_KEX_NAME_SNTRUP761X25519 "sntrup761x25519-sha512"
/** @brief Pre-standard alias of sntrup761x25519-sha512 (OpenSSH 8.5 - 9.8). */
#define NOXSSH_KEX_NAME_SNTRUP761X25519_OPENSSH "sntrup761x25519-sha512@openssh.com"
/** @brief Strict key exchange marker sent by clients (first KEXINIT only). */
#define NOXSSH_KEX_STRICT_CLIENT "kex-strict-c-v00@openssh.com"
/** @brief Strict key exchange marker sent by servers (first KEXINIT only). */
#define NOXSSH_KEX_STRICT_SERVER "kex-strict-s-v00@openssh.com"

/** @brief Cipher name: AES-128 in SDCTR mode (RFC 4344). */
#define NOXSSH_CIPHER_NAME_AES128_CTR "aes128-ctr"
/** @brief Cipher name: AES-256 in SDCTR mode (RFC 4344). */
#define NOXSSH_CIPHER_NAME_AES256_CTR "aes256-ctr"

/** @brief Longest exchange hash (SHA-512); H and session_id never exceed it. */
#define NOXSSH_KEX_HASH_MAX (64u)
/** @brief X25519 key and shared secret length. */
#define NOXSSH_X25519_LEN (32u)
/** @brief ML-KEM-768 encapsulation (public) key length (FIPS 203). */
#define NOXSSH_MLKEM768_PK_LEN (1184u)
/** @brief ML-KEM-768 decapsulation (secret) key length (FIPS 203). */
#define NOXSSH_MLKEM768_SK_LEN (2400u)
/** @brief ML-KEM-768 ciphertext length (FIPS 203). */
#define NOXSSH_MLKEM768_CT_LEN (1088u)
/** @brief ML-KEM shared secret length. */
#define NOXSSH_MLKEM_SS_LEN (32u)
/** @brief sntrup761 public key length. */
#define NOXSSH_SNTRUP761_PUBLIC_LEN (1158u)
/** @brief sntrup761 secret key length. */
#define NOXSSH_SNTRUP761_SECRET_LEN (1763u)
/** @brief sntrup761 ciphertext length. */
#define NOXSSH_SNTRUP761_CIPHER_LEN (1039u)

/** @brief Largest client KEX init value (mlkem768x25519: 1184 + 32). */
#define NOXSSH_KEX_CLIENT_INIT_MAX (NOXSSH_MLKEM768_PK_LEN + NOXSSH_X25519_LEN)
/** @brief Largest server KEX reply value (mlkem768x25519: 1088 + 32). */
#define NOXSSH_KEX_SERVER_REPLY_MAX (NOXSSH_MLKEM768_CT_LEN + NOXSSH_X25519_LEN)
/** @brief Largest wire-encoded shared secret K (string of a 64-byte SHA-512 hash: 4 + 64). */
#define NOXSSH_KEX_K_ENC_MAX (72u)
/** @brief Largest symmetric cipher key (AES-256). */
#define NOXSSH_CIPHER_KEY_MAX (32u)

/** @brief Supported key exchange methods. */
typedef enum
{
    NOXSSH_KEX_NONE = 0,
    NOXSSH_KEX_CURVE25519_SHA256,
    NOXSSH_KEX_MLKEM768X25519_SHA256,
    NOXSSH_KEX_SNTRUP761X25519_SHA512
} noxssh_kex_alg_t;

/** @brief Supported transport ciphers. */
typedef enum
{
    NOXSSH_CIPHER_NONE = 0,
    NOXSSH_CIPHER_AES128_CTR,
    NOXSSH_CIPHER_AES256_CTR
} noxssh_cipher_alg_t;

/** @brief Ephemeral client-side key exchange state between init and finish. */
typedef struct
{
    noxssh_kex_alg_t alg;
    uint8_t x25519_sk[NOXSSH_X25519_LEN];
    uint8_t x25519_pk[NOXSSH_X25519_LEN];
#if NOXSSH_ENABLE_PQC
    uint8_t mlkem_pk[NOXSSH_MLKEM768_PK_LEN];
    uint8_t mlkem_sk[NOXSSH_MLKEM768_SK_LEN];
#endif
#if NOXSSH_ENABLE_SNTRUP761
    uint8_t sntrup_pk[NOXSSH_SNTRUP761_PUBLIC_LEN];
    uint8_t sntrup_sk[NOXSSH_SNTRUP761_SECRET_LEN];
#endif
} noxssh_kex_client_state_t;

/** @brief Wipe memory holding secrets (cannot be optimised away). */
void noxssh_secure_zero(void * ptr, size_t len);
/** @brief Constant-time equality; returns 1 when equal. */
int noxssh_ct_equal(const uint8_t * a, const uint8_t * b, uint32_t len);

/** @brief Map a wire name to a key exchange method (NOXSSH_KEX_NONE if unknown or not built). */
noxssh_kex_alg_t noxssh_kex_alg_from_name(const uint8_t * name, uint32_t name_len);
/** @brief Canonical wire name of a key exchange method. */
const char * noxssh_kex_alg_name(noxssh_kex_alg_t alg);
/** @brief 1 when the method resists a quantum adversary (hybrid PQ KEM). */
int noxssh_kex_alg_is_pq(noxssh_kex_alg_t alg);
/** @brief Output length of the method's hash: 32 (SHA-256) or 64 (SHA-512); 0 if unknown. */
uint32_t noxssh_kex_hash_len(noxssh_kex_alg_t alg);

/** @brief Map a wire name to a cipher (NOXSSH_CIPHER_NONE if unknown). */
noxssh_cipher_alg_t noxssh_cipher_from_name(const uint8_t * name, uint32_t name_len);
/** @brief Canonical wire name of a cipher. */
const char * noxssh_cipher_name(noxssh_cipher_alg_t alg);
/** @brief Key length in bytes of a cipher (0 for NONE). */
uint32_t noxssh_cipher_key_len(noxssh_cipher_alg_t alg);

/** @brief 1 when @p token is an entry of the comma-separated name-list. */
int noxssh_namelist_contains(const uint8_t * list, uint32_t list_len, const char * token);

/**
 * @brief RFC 4253 section 7.1 negotiation: the first name in the client's list
 *        that the server also lists.
 *
 * @param client_list Client name-list (not NUL terminated).
 * @param server_list Server name-list (not NUL terminated).
 * @param out_name Receives the chosen name, NUL terminated.
 * @param out_max Capacity of @p out_name.
 * @return NETNOX_RETURN_SUCCESS, or NETNOX_RETURN_FAILED when nothing matches.
 */
netnox_return_t noxssh_negotiate_name(const uint8_t * client_list, uint32_t client_list_len,
                                      const uint8_t * server_list, uint32_t server_list_len,
                                      char * out_name, uint32_t out_max);

/**
 * @brief Check a user-supplied comma-separated KEX preference list.
 *
 * Every entry must be a method this build supports. Used for the client's
 * --kex-algorithms option and the server's -K option.
 */
netnox_return_t noxssh_kex_validate_alg_list(const char * list);

/** @brief The default key exchange preference list (post-quantum hybrid first when built). */
const char * noxssh_kex_default_alg_list(void);

/**
 * @brief Client: generate ephemeral keys and produce the KEX init value.
 *
 * curve25519-sha256 writes Q_C (32 bytes); mlkem768x25519-sha256 writes
 * C_INIT (1216 bytes). The state must later go to noxssh_kex_client_finish()
 * or noxssh_kex_client_abort().
 */
netnox_return_t noxssh_kex_client_init(noxssh_kex_client_state_t * state,
                                       noxssh_kex_alg_t alg,
                                       uint8_t * out_init, uint32_t out_max, uint32_t * out_len);

/**
 * @brief Client: process the server reply value and derive the encoded shared secret.
 *
 * @param state State from noxssh_kex_client_init(); wiped on return.
 * @param server_reply Q_S (curve25519) or S_REPLY (mlkem768x25519) from the server.
 * @param out_k_enc Receives K in its wire encoding (mpint or string).
 * @return NETNOX_RETURN_SUCCESS, or NETNOX_RETURN_FAILED on a malformed or invalid reply.
 */
netnox_return_t noxssh_kex_client_finish(noxssh_kex_client_state_t * state,
                                         const uint8_t * server_reply, uint32_t server_reply_len,
                                         uint8_t * out_k_enc, uint32_t out_max, uint32_t * out_k_enc_len);

/** @brief Client: discard ephemeral keys after a failed exchange. */
void noxssh_kex_client_abort(noxssh_kex_client_state_t * state);

/**
 * @brief Server: process the client init value, produce the reply and the encoded shared secret.
 *
 * @param alg Negotiated method.
 * @param client_init Q_C (curve25519) or C_INIT (mlkem768x25519) from the client.
 * @param out_reply Receives Q_S or S_REPLY.
 * @param out_k_enc Receives K in its wire encoding.
 */
netnox_return_t noxssh_kex_server_reply(noxssh_kex_alg_t alg,
                                        const uint8_t * client_init, uint32_t client_init_len,
                                        uint8_t * out_reply, uint32_t reply_max, uint32_t * out_reply_len,
                                        uint8_t * out_k_enc, uint32_t k_enc_max, uint32_t * out_k_enc_len);

/**
 * @brief Exchange hash H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K),
 *        HASH being the method's hash (noxssh_kex_hash_len() bytes).
 *
 * The identification strings, KEXINIT payloads, host key blob and the two
 * ephemeral values are each hashed as an SSH string; @p k_enc is hashed as given
 * (it is already wire encoded). Streams through SHA-256, so payload sizes are
 * not limited by a staging buffer.
 */
netnox_return_t noxssh_kex_exchange_hash(noxssh_kex_alg_t alg,
                                         const char * v_c, const char * v_s,
                                         const uint8_t * i_c, uint32_t i_c_len,
                                         const uint8_t * i_s, uint32_t i_s_len,
                                         const uint8_t * k_s, uint32_t k_s_len,
                                         const uint8_t * q_c, uint32_t q_c_len,
                                         const uint8_t * q_s, uint32_t q_s_len,
                                         const uint8_t * k_enc, uint32_t k_enc_len,
                                         uint8_t * out_h, uint32_t out_max, uint32_t * out_h_len);

/**
 * @brief RFC 4253 section 7.2 key derivation:
 *        K1 = HASH(K || H || X || session_id), Kn = HASH(K || H || K1 || ... || Kn-1).
 */
netnox_return_t noxssh_kex_derive_key(noxssh_kex_alg_t alg,
                                      const uint8_t * k_enc, uint32_t k_enc_len,
                                      const uint8_t * h, uint32_t h_len,
                                      const uint8_t * session_id, uint32_t session_id_len,
                                      uint8_t selector,
                                      uint8_t * out, uint32_t out_len);

/**
 * @brief Compatibility re-encoding for peers that hash the raw 32-byte curve25519 K.
 *
 * Only meaningful for curve25519-sha256 (NETNOX_SSH_KEY_DERIV_MPINT=0); turns
 * the mpint in @p k_enc into the raw left-padded 32 bytes, in place.
 */
netnox_return_t noxssh_kex_k_enc_to_raw32(noxssh_kex_alg_t alg, uint8_t * k_enc, uint32_t * k_enc_len);

#ifdef __cplusplus
}
#endif

#endif /* _NOXSSH_KEX_H_ */
