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
* File:    noxssh_sntrup761.h
* Summary: Streamlined NTRU Prime sntrup761 key encapsulation
*
*/

/**
 * @file noxssh_sntrup761.h
 * @brief sntrup761 KEM (Streamlined NTRU Prime, NIST PQC round 3 parameters).
 *
 * Parameters p = 761, q = 4591, w = 286 over Z[x]/(x^p - x - 1). The byte
 * formats, hashing (SHA-512 with one-byte domain prefixes) and implicit
 * rejection follow the round 3 specification, so keys and ciphertexts
 * interoperate with OpenSSH's sntrup761x25519-sha512 key exchange.
 *
 * Secret-dependent arithmetic, inversion, sorting and the decapsulation
 * re-encryption check use data-independent control flow.
 */

#ifndef _NOXSSH_SNTRUP761_H_
#define _NOXSSH_SNTRUP761_H_

#include <stdint.h>

#include "noxssh_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Public (encapsulation) key length in bytes. */
#define NOXSSH_SNTRUP761_PK_LEN (1158u)
/** @brief Secret (decapsulation) key length in bytes. */
#define NOXSSH_SNTRUP761_SK_LEN (1763u)
/** @brief Ciphertext length in bytes (rounded ciphertext + confirmation hash). */
#define NOXSSH_SNTRUP761_CT_LEN (1039u)
/** @brief Shared secret length in bytes. */
#define NOXSSH_SNTRUP761_SS_LEN (32u)

/** @brief Generate a key pair. */
netnox_return_t noxssh_sntrup761_keygen(uint8_t pk[NOXSSH_SNTRUP761_PK_LEN],
                                        uint8_t sk[NOXSSH_SNTRUP761_SK_LEN]);

/** @brief Encapsulate to a public key: produce a ciphertext and shared secret. */
netnox_return_t noxssh_sntrup761_enc(uint8_t ct[NOXSSH_SNTRUP761_CT_LEN],
                                     uint8_t ss[NOXSSH_SNTRUP761_SS_LEN],
                                     const uint8_t pk[NOXSSH_SNTRUP761_PK_LEN]);

/**
 * @brief Decapsulate a ciphertext.
 *
 * An invalid ciphertext does not fail: it yields a pseudorandom shared secret
 * derived from the secret rejection value (implicit rejection), so the result
 * only fails later, at the key exchange signature check.
 */
netnox_return_t noxssh_sntrup761_dec(uint8_t ss[NOXSSH_SNTRUP761_SS_LEN],
                                     const uint8_t ct[NOXSSH_SNTRUP761_CT_LEN],
                                     const uint8_t sk[NOXSSH_SNTRUP761_SK_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* _NOXSSH_SNTRUP761_H_ */
