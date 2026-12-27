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
* File:    noxssh_common_config.h
* Summary: NoxSSH common SSH configuration defaults
*
*/

/**
 * @file noxssh_common_config.h
 * @brief NoxSSH common configurable defaults.
 */

#ifndef _NOXSSH_COMMON_CONFIG_H_
#define _NOXSSH_COMMON_CONFIG_H_

/* Core size limits */
#ifndef NETNOX_SSH_MAX_IDENT_LEN
#define NETNOX_SSH_MAX_IDENT_LEN (255u)
#endif
#ifndef NETNOX_SSH_MAX_BANNER_LINES
#define NETNOX_SSH_MAX_BANNER_LINES (8u)
#endif
#ifndef NETNOX_SSH_MAX_USERNAME_LEN
#define NETNOX_SSH_MAX_USERNAME_LEN (64u)
#endif
#ifndef NETNOX_SSH_MAX_HOST_LEN
#define NETNOX_SSH_MAX_HOST_LEN (255u)
#endif
#ifndef NETNOX_SSH_MAX_COMMAND_LEN
#define NETNOX_SSH_MAX_COMMAND_LEN (512u)
#endif
#ifndef NETNOX_SSH_MAX_DATA_LEN
#define NETNOX_SSH_MAX_DATA_LEN (4096u)
#endif
/* RFC 4253 Section 6.1: implementations MUST process packets with total size
 * <= 35000 bytes and uncompressed payload length <= 32768 bytes. */
#ifndef NETNOX_SSH_MAX_PACKET_LEN
#define NETNOX_SSH_MAX_PACKET_LEN (35000u)
#endif
/* KEXINIT is a single payload; RFC 4253 mandates supporting payloads up to 32768. */
#ifndef NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN
#define NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN (32768u)
#endif
#ifndef NETNOX_SSH_MAX_PASSWORD_LEN
#define NETNOX_SSH_MAX_PASSWORD_LEN (128u)
#endif
#ifndef NETNOX_SSH_MAX_HOST_KEY_BLOB_LEN
#define NETNOX_SSH_MAX_HOST_KEY_BLOB_LEN (2048u)
#endif

/* Post-quantum hybrid key exchange (mlkem768x25519-sha256). CMake sets this from
 * NOXSSH_ENABLE_PQC; it needs NoxTLS built with NOXTLS_CFG_FEATURE_ML_KEM=ON. */
#ifndef NOXSSH_ENABLE_PQC
#define NOXSSH_ENABLE_PQC 1
#endif
/* Streamlined NTRU Prime hybrid key exchange (sntrup761x25519-sha512). CMake sets
 * this from NOXSSH_ENABLE_SNTRUP761; it needs NoxTLS SHA-512. */
#ifndef NOXSSH_ENABLE_SNTRUP761
#define NOXSSH_ENABLE_SNTRUP761 1
#endif

/* Algorithm offers, most preferred first. Only algorithms NoxSSH implements are
 * listed: negotiation (RFC 4253 section 7.1) picks the first client entry the
 * server also offers, so an unimplemented entry could be selected. */
/* Same order as OpenSSH 10: ML-KEM hybrid, sntrup761 hybrid, then X25519. */
#if NOXSSH_ENABLE_PQC
#define NETNOX_SSH_KEX_LIST_MLKEM "mlkem768x25519-sha256,"
#else
#define NETNOX_SSH_KEX_LIST_MLKEM ""
#endif
#if NOXSSH_ENABLE_SNTRUP761
#define NETNOX_SSH_KEX_LIST_SNTRUP "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
#else
#define NETNOX_SSH_KEX_LIST_SNTRUP ""
#endif
#ifndef NETNOX_SSH_KEX_ALG_LIST
#define NETNOX_SSH_KEX_ALG_LIST \
    NETNOX_SSH_KEX_LIST_MLKEM NETNOX_SSH_KEX_LIST_SNTRUP "curve25519-sha256,curve25519-sha256@libssh.org"
#endif
/* Client host key algorithms. ssh-rsa (RSA with SHA-1) is still verifiable but no
 * longer offered by default, matching OpenSSH 8.8+. */
#ifndef NETNOX_SSH_HOST_KEY_ALG_LIST
#define NETNOX_SSH_HOST_KEY_ALG_LIST "ssh-ed25519,rsa-sha2-256"
#endif
/* AES-256 first: 128-bit security against Grover's search, to match the
 * post-quantum key exchange. */
#ifndef NETNOX_SSH_CIPHER_ALG_LIST
#define NETNOX_SSH_CIPHER_ALG_LIST "aes256-ctr,aes128-ctr"
#endif
#ifndef NETNOX_SSH_MAC_ALG_LIST
#define NETNOX_SSH_MAC_ALG_LIST "hmac-sha2-256"
#endif
#ifndef NETNOX_SSH_COMPRESSION_ALG_LIST
#define NETNOX_SSH_COMPRESSION_ALG_LIST "none"
#endif

/* The one MAC and compression method implemented. */
#ifndef NETNOX_SSH_REQUIRED_MAC_ALG
#define NETNOX_SSH_REQUIRED_MAC_ALG "hmac-sha2-256"
#endif
#ifndef NETNOX_SSH_REQUIRED_COMPRESSION_ALG
#define NETNOX_SSH_REQUIRED_COMPRESSION_ALG "none"
#endif

/* Longest algorithm preference list accepted from callers/configuration. */
#ifndef NETNOX_SSH_MAX_ALG_LIST_LEN
#define NETNOX_SSH_MAX_ALG_LIST_LEN (255u)
#endif
/* Largest exchange hash / session identifier (SHA-512, sntrup761x25519-sha512). */
#ifndef NETNOX_SSH_KEX_HASH_LEN
#define NETNOX_SSH_KEX_HASH_LEN (64u)
#endif
/* Largest wire-encoded shared secret K (string of a 64-byte SHA-512 hash). */
#ifndef NETNOX_SSH_KEX_K_ENC_MAX
#define NETNOX_SSH_KEX_K_ENC_MAX (72u)
#endif
/* Largest cipher key (AES-256). */
#ifndef NETNOX_SSH_CIPHER_KEY_MAX
#define NETNOX_SSH_CIPHER_KEY_MAX (32u)
#endif
/* Client buffer for packets that arrive while it waits for another message (for
 * example channel data the server sent just before it saw our rekey KEXINIT).
 * Sized for a full channel window; overflow fails the operation safely. */
#ifndef NETNOX_SSH_DEFER_BUF_LEN
#define NETNOX_SSH_DEFER_BUF_LEN (65536u + 4096u)
#endif

/* Channel/session defaults */
#ifndef NETNOX_SSH_CHANNEL_WINDOW_SIZE
#define NETNOX_SSH_CHANNEL_WINDOW_SIZE (65536u)
#endif
#ifndef NETNOX_SSH_CHANNEL_MAX_PACKET_SIZE
#define NETNOX_SSH_CHANNEL_MAX_PACKET_SIZE (32768u)
#endif

#endif
