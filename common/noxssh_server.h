/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* @file noxssh_server.h
* @brief NoxSSH SSH-2 server session API (transport callbacks; one connection).
*/

#ifndef _NOXSSH_SERVER_H_
#define _NOXSSH_SERVER_H_

#include <stdint.h>
#include "noxssh_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Server session context (one accepted TCP/stream connection).
 *
 * I/O is supplied via @ref netnox_ssh_server_set_io_callbacks. Cryptographic
 * host identity is an Ed25519 key (RFC 8709 ssh-ed25519). Key exchange is
 * mlkem768x25519-sha256 (post-quantum hybrid) or curve25519-sha256, with
 * aes256-ctr / aes128-ctr, hmac-sha2-256 and strict KEX.
 */
typedef struct netnox_ssh_server
{
    netnox_ssh_transport_send_t send_cb;
    netnox_ssh_transport_recv_t recv_cb;
    void * io_user_data;
    int transport_fd; /* POSIX poll descriptor; -1 when unavailable. */

    char client_ident[NETNOX_SSH_MAX_IDENT_LEN + 1u];
    char server_ident[NETNOX_SSH_MAX_IDENT_LEN + 1u];

    uint8_t host_ed25519_sk[32];
    uint8_t host_ed25519_pk[32];
    uint8_t host_key_ready;

    /** The daemon checks the OS account and authorized_keys before signature verification. */
    int (*publickey_allowed_cb)(void *, const char *, const uint8_t [32]);
    void * publickey_allowed_user_data;
    char authenticated_user[65];
    uint8_t auth_attempts;
    uint8_t session_started;
    uint64_t handshake_deadline_ms;
    uint64_t packet_deadline_ms;
    uint64_t send_deadline_ms;
    uint8_t want_pty;
    char term[65];
    uint32_t pty_cols, pty_rows, pty_width, pty_height;

    uint8_t connected;
    uint8_t kexinit_exchanged;
    uint8_t userauth_service_ready;
    uint8_t connection_service_ready;
    uint8_t authenticated;
    uint8_t channel_open;
    uint8_t key_exchange_complete;

    uint32_t local_channel_id;
    uint32_t remote_channel_id;
    uint32_t local_window_size;
    uint32_t remote_window_size;
    uint32_t remote_max_packet_size;

    uint8_t kexinit_client_payload[NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN];
    uint8_t kexinit_server_payload[NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN];
    uint32_t kexinit_client_payload_len;
    uint32_t kexinit_server_payload_len;

    /* Negotiated algorithms (RFC 4253 section 7.1). */
    char kex_alg_list[NETNOX_SSH_MAX_ALG_LIST_LEN + 1u]; /**< Server KEX preference list. */
    uint8_t kex_alg;              /**< noxssh_kex_alg_t of the key exchange. */
    uint8_t c2s_cipher;           /**< noxssh_cipher_alg_t, client to server. */
    uint8_t s2c_cipher;           /**< noxssh_cipher_alg_t, server to client. */
    uint8_t kex_strict;           /**< Strict KEX (kex-strict-*-v00@openssh.com) active. */

    uint8_t session_id[NETNOX_SSH_KEX_HASH_LEN];
    uint8_t session_id_len;
    uint8_t exchange_hash[NETNOX_SSH_KEX_HASH_LEN];
    uint8_t exchange_hash_len;
    uint8_t kex_k_enc[NETNOX_SSH_KEX_K_ENC_MAX];  /**< Wire-encoded shared secret K. */
    uint32_t kex_k_enc_len;
    uint8_t c2s_iv[16];
    uint8_t s2c_iv[16];
    uint8_t c2s_key[NETNOX_SSH_CIPHER_KEY_MAX];
    uint8_t s2c_key[NETNOX_SSH_CIPHER_KEY_MAX];
    uint8_t c2s_mac_key[32];
    uint8_t s2c_mac_key[32];
    uint32_t send_seq;
    uint32_t recv_seq;
    uint8_t c2s_counter[16];
    uint8_t s2c_counter[16];
    uint8_t pending_newkeys[32];
    uint32_t pending_newkeys_len;

    /** Rekey scaffolding (RFC 4253 §9): incremented with encrypted payload bytes. */
    uint64_t encrypted_bytes_sent;
    uint64_t encrypted_bytes_recv;
    uint64_t rekey_threshold_bytes;
} netnox_ssh_server_t;

extern netnox_return_t netnox_ssh_server_init(netnox_ssh_server_t * server);
extern void netnox_ssh_server_set_io_callbacks(netnox_ssh_server_t * server,
                                               netnox_ssh_transport_send_t send_cb,
                                               netnox_ssh_transport_recv_t recv_cb,
                                               void * io_user_data);
extern netnox_return_t netnox_ssh_server_set_identification(netnox_ssh_server_t * server,
                                                          const char * server_ident);
/**
 * @brief Load host key from 32-byte Ed25519 seed (RFC 8032 private key format used by NoxTLS).
 */
extern netnox_return_t netnox_ssh_server_set_host_ed25519_seed(netnox_ssh_server_t * server,
                                                               const uint8_t secret_seed[32]);
extern netnox_return_t netnox_ssh_server_generate_host_ed25519_key(netnox_ssh_server_t * server);
extern void netnox_ssh_server_set_publickey_callback(netnox_ssh_server_t * server,
                                                     int (*callback)(void *, const char *, const uint8_t [32]),
                                                     void * user_data);
/**
 * @brief Set the server's key exchange list (comma-separated, most preferred first).
 *
 * Default: mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org
 * when PQC is built. Pass "mlkem768x25519-sha256" to accept only post-quantum
 * hybrid clients.
 */
extern netnox_return_t netnox_ssh_server_set_kex_algorithms(netnox_ssh_server_t * server,
                                                            const char * alg_list);
/** @brief Name of the negotiated key exchange method (after the handshake), or NULL. */
extern const char * netnox_ssh_server_get_kex_algorithm(const netnox_ssh_server_t * server);

/**
 * @brief Run full handshake and one interactive session (auth, channel, exec/shell requests).
 *
 * Blocks until the peer disconnects or a fatal protocol error. On Linux,
 * session channels support exec and shell with optional PTY. SFTP and port
 * forwarding are not implemented.
 */
extern netnox_return_t netnox_ssh_server_serve_one(netnox_ssh_server_t * server);

extern void netnox_ssh_server_reset(netnox_ssh_server_t * server);

#ifdef __cplusplus
}
#endif

#endif /* _NOXSSH_SERVER_H_ */
