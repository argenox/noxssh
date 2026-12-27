/* Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Unit tests for the shared SSH key exchange module (noxssh_kex.c):
 * negotiation, curve25519-sha256, mlkem768x25519-sha256, exchange hash and
 * RFC 4253 key derivation. Reference vectors were computed independently with
 * Python's hashlib.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxssh_kex.h"

static int g_failures = 0;

#define CHECK(cond) do { \
    if(!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); g_failures++; } \
} while(0)

static void hex_to_bytes(const char * hex, uint8_t * out, size_t n)
{
    size_t i;
    for(i = 0u; i < n; i++) {
        unsigned v = 0u;
        (void)sscanf(&hex[i * 2u], "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_negotiation(void)
{
    static const char c[] = "mlkem768x25519-sha256,curve25519-sha256,kex-strict-c-v00@openssh.com";
    static const char s_pq[] = "curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com";
    static const char s_classic[] = "ecdh-sha2-nistp256,curve25519-sha256";
    static const char s_none[] = "diffie-hellman-group14-sha256";
    char out[64];

    /* RFC 4253 7.1: the client's order wins. */
    CHECK(noxssh_negotiate_name((const uint8_t *)c, (uint32_t)strlen(c),
                                (const uint8_t *)s_pq, (uint32_t)strlen(s_pq), out, sizeof(out)) == NETNOX_RETURN_SUCCESS);
    CHECK(strcmp(out, "mlkem768x25519-sha256") == 0);
    CHECK(noxssh_negotiate_name((const uint8_t *)c, (uint32_t)strlen(c),
                                (const uint8_t *)s_classic, (uint32_t)strlen(s_classic), out, sizeof(out)) == NETNOX_RETURN_SUCCESS);
    CHECK(strcmp(out, "curve25519-sha256") == 0);
    CHECK(noxssh_negotiate_name((const uint8_t *)c, (uint32_t)strlen(c),
                                (const uint8_t *)s_none, (uint32_t)strlen(s_none), out, sizeof(out)) == NETNOX_RETURN_FAILED);
    /* Strict KEX markers never negotiate as a method. */
    CHECK(noxssh_namelist_contains((const uint8_t *)s_pq, (uint32_t)strlen(s_pq), NOXSSH_KEX_STRICT_SERVER) == 1);
    CHECK(noxssh_namelist_contains((const uint8_t *)s_pq, (uint32_t)strlen(s_pq), "curve25519") == 0);
    /* Name lookup. */
    CHECK(noxssh_kex_alg_from_name((const uint8_t *)"curve25519-sha256@libssh.org", 28u) == NOXSSH_KEX_CURVE25519_SHA256);
    CHECK(noxssh_kex_alg_from_name((const uint8_t *)"mlkem768x25519-sha256", 21u) == NOXSSH_KEX_MLKEM768X25519_SHA256);
#if NOXSSH_ENABLE_SNTRUP761
    CHECK(noxssh_kex_alg_from_name((const uint8_t *)"sntrup761x25519-sha512", 22u) == NOXSSH_KEX_SNTRUP761X25519_SHA512);
    CHECK(noxssh_kex_alg_from_name((const uint8_t *)"sntrup761x25519-sha512@openssh.com", 34u) == NOXSSH_KEX_SNTRUP761X25519_SHA512);
    CHECK(noxssh_kex_alg_is_pq(NOXSSH_KEX_SNTRUP761X25519_SHA512) == 1);
    CHECK(noxssh_kex_validate_alg_list("sntrup761x25519-sha512@openssh.com,curve25519-sha256") == NETNOX_RETURN_SUCCESS);
#endif
    CHECK(noxssh_kex_alg_from_name((const uint8_t *)"mlkem1024nistp384-sha384", 24u) == NOXSSH_KEX_NONE);
    CHECK(noxssh_kex_hash_len(NOXSSH_KEX_CURVE25519_SHA256) == 32u);
    CHECK(noxssh_kex_hash_len(NOXSSH_KEX_MLKEM768X25519_SHA256) == 32u);
    CHECK(noxssh_kex_hash_len(NOXSSH_KEX_SNTRUP761X25519_SHA512) == 64u);
    CHECK(noxssh_kex_alg_is_pq(NOXSSH_KEX_MLKEM768X25519_SHA256) == 1);
    CHECK(noxssh_kex_alg_is_pq(NOXSSH_KEX_CURVE25519_SHA256) == 0);
    CHECK(noxssh_cipher_key_len(noxssh_cipher_from_name((const uint8_t *)"aes256-ctr", 10u)) == 32u);
    CHECK(noxssh_cipher_key_len(noxssh_cipher_from_name((const uint8_t *)"aes128-ctr", 10u)) == 16u);
    CHECK(noxssh_cipher_from_name((const uint8_t *)"aes192-ctr", 10u) == NOXSSH_CIPHER_NONE);
    /* User preference lists. */
    CHECK(noxssh_kex_validate_alg_list("mlkem768x25519-sha256") == NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_validate_alg_list("curve25519-sha256,mlkem768x25519-sha256") == NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_validate_alg_list("curve25519-sha256,,mlkem768x25519-sha256") != NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_validate_alg_list("curve25519-sha256,") != NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_validate_alg_list("diffie-hellman-group14-sha256") != NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_validate_alg_list("") != NETNOX_RETURN_SUCCESS);
    CHECK(strcmp(noxssh_kex_default_alg_list(),
                 "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
                 "curve25519-sha256,curve25519-sha256@libssh.org") == 0);
}

static void run_kex(noxssh_kex_alg_t alg, uint32_t expect_init_len, uint32_t expect_reply_len, uint32_t expect_k_len)
{
    noxssh_kex_client_state_t st;
    uint8_t q_c[NOXSSH_KEX_CLIENT_INIT_MAX];
    uint8_t q_s[NOXSSH_KEX_SERVER_REPLY_MAX];
    uint8_t k_c[NOXSSH_KEX_K_ENC_MAX];
    uint8_t k_s[NOXSSH_KEX_K_ENC_MAX];
    uint32_t q_c_len = 0u, q_s_len = 0u, k_c_len = 0u, k_s_len = 0u;

    CHECK(noxssh_kex_client_init(&st, alg, q_c, sizeof(q_c), &q_c_len) == NETNOX_RETURN_SUCCESS);
    CHECK(q_c_len == expect_init_len);
    CHECK(noxssh_kex_server_reply(alg, q_c, q_c_len, q_s, sizeof(q_s), &q_s_len,
                                  k_s, sizeof(k_s), &k_s_len) == NETNOX_RETURN_SUCCESS);
    CHECK(q_s_len == expect_reply_len);
    CHECK(noxssh_kex_client_finish(&st, q_s, q_s_len, k_c, sizeof(k_c), &k_c_len) == NETNOX_RETURN_SUCCESS);
    CHECK(k_c_len == k_s_len && memcmp(k_c, k_s, k_c_len) == 0);
    if(expect_k_len != 0u) {
        CHECK(k_c_len == expect_k_len);
    }
    /* The client state is wiped after finish. */
    {
        static const uint8_t zero[sizeof(st)];
        CHECK(memcmp(&st, zero, sizeof(st)) == 0);
    }

    /* Wrong-length values are rejected on both sides. */
    CHECK(noxssh_kex_server_reply(alg, q_c, q_c_len - 1u, q_s, sizeof(q_s), &q_s_len,
                                  k_s, sizeof(k_s), &k_s_len) != NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_client_init(&st, alg, q_c, sizeof(q_c), &q_c_len) == NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_server_reply(alg, q_c, q_c_len, q_s, sizeof(q_s), &q_s_len,
                                  k_s, sizeof(k_s), &k_s_len) == NETNOX_RETURN_SUCCESS);
    CHECK(noxssh_kex_client_finish(&st, q_s, q_s_len + 1u, k_c, sizeof(k_c), &k_c_len) != NETNOX_RETURN_SUCCESS);

    if(alg != NOXSSH_KEX_CURVE25519_SHA256) {
        /* A corrupted KEM ciphertext decapsulates (implicit rejection) to a different K. */
        CHECK(noxssh_kex_client_init(&st, alg, q_c, sizeof(q_c), &q_c_len) == NETNOX_RETURN_SUCCESS);
        CHECK(noxssh_kex_server_reply(alg, q_c, q_c_len, q_s, sizeof(q_s), &q_s_len,
                                      k_s, sizeof(k_s), &k_s_len) == NETNOX_RETURN_SUCCESS);
        q_s[10] ^= 0x01u;   /* inside the KEM ciphertext for both hybrids */
        CHECK(noxssh_kex_client_finish(&st, q_s, q_s_len, k_c, sizeof(k_c), &k_c_len) == NETNOX_RETURN_SUCCESS);
        CHECK(k_c_len == k_s_len && memcmp(k_c, k_s, k_c_len) != 0);
    }
}

static void test_vectors(void)
{
    uint8_t k_enc[37];
    uint8_t h[32], sid[32], out[64], expect[64], eh[32], expect_eh[32];
    uint8_t raw_k[40];
    uint32_t raw_len = 0u;
    uint32_t eh_len = 0u;
    uint32_t i;

    /* K = mpint(0x80..0x9f): high bit set, so a 0x00 pad byte (RFC 4251). */
    k_enc[0] = 0u; k_enc[1] = 0u; k_enc[2] = 0u; k_enc[3] = 33u; k_enc[4] = 0u;
    for(i = 0u; i < 32u; i++) {
        k_enc[5u + i] = (uint8_t)(0x80u + i);
        h[i] = (uint8_t)(1u + i);
        sid[i] = (uint8_t)(0xa0u + i);
    }
    /* Two-block output exercises the Kn = HASH(K || H || K1..) extension. */
    CHECK(noxssh_kex_derive_key(NOXSSH_KEX_CURVE25519_SHA256, k_enc, sizeof(k_enc), h, sizeof(h), sid, sizeof(sid),
                                (uint8_t)'C', out, sizeof(out)) == NETNOX_RETURN_SUCCESS);
    hex_to_bytes("20b185640b14cc88b71154b2ccfaf9b518c9d6848904369912056a863c8e0e02"
                 "0e040f6b95492b1fd4273160236b5a2ac2e1acbc0f78841e95a9d764b192f211", expect, sizeof(expect));
    CHECK(memcmp(out, expect, sizeof(out)) == 0);

    CHECK(noxssh_kex_exchange_hash(NOXSSH_KEX_CURVE25519_SHA256, "SSH-2.0-a", "SSH-2.0-b",
                                   (const uint8_t *)"\x14ic", 3u, (const uint8_t *)"\x14is", 3u,
                                   (const uint8_t *)"ks", 2u, (const uint8_t *)"qc", 2u, (const uint8_t *)"qs", 2u,
                                   k_enc, sizeof(k_enc), eh, sizeof(eh), &eh_len) == NETNOX_RETURN_SUCCESS);
    CHECK(eh_len == 32u);
    hex_to_bytes("cdf658a9e7a0c33b7ce22253065863b2d1b9d357e9c8432a1d9c415b4fff0b15", expect_eh, sizeof(expect_eh));
    CHECK(memcmp(eh, expect_eh, sizeof(eh)) == 0);

    /* Compatibility re-encoding back to the raw 32 bytes. */
    memcpy(raw_k, k_enc, sizeof(k_enc));
    raw_len = sizeof(k_enc);
    CHECK(noxssh_kex_k_enc_to_raw32(NOXSSH_KEX_CURVE25519_SHA256, raw_k, &raw_len) == NETNOX_RETURN_SUCCESS);
    CHECK(raw_len == 32u && memcmp(raw_k, &k_enc[5], 32u) == 0);
    CHECK(noxssh_kex_k_enc_to_raw32(NOXSSH_KEX_MLKEM768X25519_SHA256, raw_k, &raw_len) != NETNOX_RETURN_SUCCESS);
}

/* SHA-512 method (sntrup761x25519-sha512): 64-byte H, K = string(64 bytes). */
static void test_vectors_sha512(void)
{
    uint8_t k_enc[68];
    uint8_t h[64], sid[64], out[96], expect[96], eh[64], expect_eh[64];
    uint32_t eh_len = 0u;
    uint32_t i;

    k_enc[0] = 0u; k_enc[1] = 0u; k_enc[2] = 0u; k_enc[3] = 64u;
    for(i = 0u; i < 64u; i++) {
        k_enc[4u + i] = (uint8_t)(0x40u + i);
        h[i] = (uint8_t)(1u + i);
        sid[i] = (uint8_t)(0x80u + i);
    }
    CHECK(noxssh_kex_derive_key(NOXSSH_KEX_SNTRUP761X25519_SHA512, k_enc, sizeof(k_enc), h, sizeof(h), sid, sizeof(sid),
                                (uint8_t)'C', out, sizeof(out)) == NETNOX_RETURN_SUCCESS);
    hex_to_bytes("5278f0afbb759b01b4bb4221c670595030199f6b86597aa8409e49908dd628d5"
                 "a02f7402ee9de5616485dc49cc88b39f7a10463e7153a449a9555f3ea6289855"
                 "3813e9f3f452cd0ca13519ebea3f8e623610f8aaf3a2bb0642648bac604cddb2", expect, sizeof(expect));
    CHECK(memcmp(out, expect, sizeof(out)) == 0);
    CHECK(noxssh_kex_exchange_hash(NOXSSH_KEX_SNTRUP761X25519_SHA512, "SSH-2.0-a", "SSH-2.0-b",
                                   (const uint8_t *)"\x14ic", 3u, (const uint8_t *)"\x14is", 3u,
                                   (const uint8_t *)"ks", 2u, (const uint8_t *)"qc", 2u, (const uint8_t *)"qs", 2u,
                                   k_enc, sizeof(k_enc), eh, sizeof(eh), &eh_len) == NETNOX_RETURN_SUCCESS);
    hex_to_bytes("7c4c2f83a691b685a062ea3ccbcde8411fb61a2b64e1c71e8d1625b5bd9548c2"
                 "c37ea64e057568967d921fdc2ed2420c0bbbab400803ecf54b53c8163e7ce2ed", expect_eh, sizeof(expect_eh));
    CHECK(eh_len == 64u && memcmp(eh, expect_eh, sizeof(eh)) == 0);
    /* An output buffer too small for SHA-512 is refused. */
    CHECK(noxssh_kex_exchange_hash(NOXSSH_KEX_SNTRUP761X25519_SHA512, "a", "b", (const uint8_t *)"c", 1u,
                                   (const uint8_t *)"d", 1u, (const uint8_t *)"e", 1u, (const uint8_t *)"f", 1u,
                                   (const uint8_t *)"g", 1u, k_enc, sizeof(k_enc), eh, 32u, &eh_len) != NETNOX_RETURN_SUCCESS);
}

int main(void)
{
    test_negotiation();
    test_vectors();
    test_vectors_sha512();
    /* curve25519: K is an mpint of 32 bytes -> 36 or 37 bytes on the wire. */
    run_kex(NOXSSH_KEX_CURVE25519_SHA256, 32u, 32u, 0u);
#if NOXSSH_ENABLE_PQC
    /* mlkem768x25519: C_INIT 1184+32, S_REPLY 1088+32, K = string(SHA-256) = 36 bytes. */
    run_kex(NOXSSH_KEX_MLKEM768X25519_SHA256, 1216u, 1120u, 36u);
#endif
#if NOXSSH_ENABLE_SNTRUP761
    /* sntrup761x25519: C_INIT 1158+32, S_REPLY 1039+32, K = string(SHA-512) = 68 bytes. */
    run_kex(NOXSSH_KEX_SNTRUP761X25519_SHA512, 1190u, 1071u, 68u);
#endif
    if(g_failures != 0) {
        fprintf(stderr, "test_kex: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_kex: all checks passed\n");
    return 0;
}
