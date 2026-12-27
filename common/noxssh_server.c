#define _GNU_SOURCE
/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* @file noxssh_server.c
* @brief SSH-2 server: mlkem768x25519-sha256 / curve25519-sha256, ssh-ed25519,
*        aes256-ctr / aes128-ctr, hmac-sha2-256, strict KEX.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#ifdef _WIN32
/* Windows: one-shot exec uses _popen only. */
#else
#include <unistd.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pty.h>
#include <pwd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/random.h>
#include <sys/types.h>
#include <sys/wait.h>

extern char ** environ;
#endif

#include "noxssh_server.h"
#include "../noxtls/noxtls-lib/pkc/x25519/noxtls_x25519.h"
#include "../noxtls/noxtls-lib/pkc/ed25519/noxtls_ed25519.h"
#include "../noxtls/noxtls-lib/mdigest/noxtls_sha.h"
#include "../noxtls/noxtls-lib/encryption/aes/noxtls_aes.h"
#include "../noxtls/noxtls-lib/mdigest/noxtls_hash.h"
#include "noxssh_kex.h"

#define NETNOX_SSH_CHAR_CR ((char)'\r')
#define NETNOX_SSH_CHAR_LF ((char)'\n')
#define NETNOX_SSH_MIN_PADDING_LEN (4u)
#define NETNOX_SSH_PACKET_BLOCK_SIZE (8u)
#define NETNOX_SSH_KEXINIT_COOKIE_LEN (16u)
#define NETNOX_SSH_KEXINIT_PAYLOAD_MAX_LEN (1024u)
#define NETNOX_SSH_AES_BLOCK_LEN (16u)
#define NETNOX_SSH_MAC_LEN (32u)

static uint64_t srv_now_ms(void)
{
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)) return UINT64_MAX;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int srv_equal_mac(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint8_t diff = 0u; uint32_t i;
    for(i=0u;i<len;i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int netnox_ssh_srv_debug(void)
{
    const char * env = getenv("NETNOX_SSH_DEBUG");
    if(env == NULL || env[0] == '\0') {
        return 0;
    }
    if(env[0] >= '1' && env[0] <= '3' && env[1] == '\0') {
        return (int)(env[0] - '0');
    }
    {
        int level = atoi(env);
        if(level < 0) {
            level = 0;
        } else if(level > 3) {
            level = 3;
        } else if(level == 0) {
            level = 1;
        }
        return level;
    }
}
#define SRVDBG(fmt, ...) \
    do { if(netnox_ssh_srv_debug() >= 1) (void)fprintf(stderr, "noxsshd: " fmt "\n", ##__VA_ARGS__); } while(0)

static void netnox_ssh_write_u32_be(uint8_t * out, uint32_t value)
{
    out[0] = (uint8_t)((value >> 24) & 0xFFu);
    out[1] = (uint8_t)((value >> 16) & 0xFFu);
    out[2] = (uint8_t)((value >> 8) & 0xFFu);
    out[3] = (uint8_t)(value & 0xFFu);
}

static uint32_t netnox_ssh_read_u32_be(const uint8_t * in)
{
    return ((uint32_t)in[0] << 24) |
           ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) |
           (uint32_t)in[3];
}

static netnox_return_t netnox_ssh_fill_random(uint8_t * out, uint32_t len)
{
    uint32_t pos = 0u;
    if(out == NULL) return NETNOX_RETURN_BAD_PARAM;
#if defined(__linux__) || defined(__CYGWIN__)
    while(pos < len) {
        ssize_t n = getrandom(out + pos, len - pos, 0);
        if(n > 0) { pos += (uint32_t)n; continue; }
        if(n < 0 && errno == EINTR) continue;
        return NETNOX_RETURN_FAILED;
    }
    return NETNOX_RETURN_SUCCESS;
#else
    /* This server requires a blocking OS CSPRNG. Do not silently use rand(). */
    (void)pos; (void)len;
    return NETNOX_RETURN_FAILED;
#endif
}

static netnox_return_t netnox_ssh_copy_string(char * dst, uint16_t dst_len, const char * src)
{
    size_t src_len;
    if(dst == NULL || src == NULL || dst_len == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    src_len = strlen(src);
    if(src_len > (size_t)(dst_len - 1u)) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_hmac_sha256(const uint8_t * key,
                                              uint32_t key_len,
                                              const uint8_t * data,
                                              uint32_t data_len,
                                              uint8_t * mac_out)
{
    noxtls_sha_ctx_t ctx;
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[32];
    uint32_t i;

    if(key == NULL || data == NULL || mac_out == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(noxtls_sha_init(&ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5C, sizeof(opad));
    if(key_len > 64u) {
        noxtls_sha_update(&ctx, (uint8_t *)key, key_len);
        noxtls_sha_finish(&ctx, inner_hash);
        key = inner_hash;
        key_len = 32u;
    }
    for(i = 0u; i < key_len; i++) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    noxtls_sha_init(&ctx, NOXTLS_HASH_SHA_256);
    noxtls_sha_update(&ctx, ipad, 64u);
    noxtls_sha_update(&ctx, (uint8_t *)data, data_len);
    noxtls_sha_finish(&ctx, inner_hash);
    noxtls_sha_init(&ctx, NOXTLS_HASH_SHA_256);
    noxtls_sha_update(&ctx, opad, 64u);
    noxtls_sha_update(&ctx, inner_hash, 32u);
    noxtls_sha_finish(&ctx, mac_out);
    return NETNOX_RETURN_SUCCESS;
}

static void netnox_ssh_ctr_increment_blocks(uint8_t * counter_16, uint32_t n_blocks)
{
    int i;
    uint64_t carry = (uint64_t)n_blocks;
    for(i = 15; i >= 0 && carry > 0u; i--) {
        carry += (uint64_t)counter_16[i];
        counter_16[i] = (uint8_t)(carry & 0xFFu);
        carry >>= 8;
    }
}

static netnox_return_t netnox_ssh_send_all(netnox_ssh_server_t * s, const uint8_t * data, uint32_t len)
{
    uint32_t sent_total = 0u;
    if(s == NULL || data == NULL || s->send_cb == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    while(sent_total < len) {
        uint64_t now = srv_now_ms();
        if(now == UINT64_MAX || (s->send_deadline_ms && now > s->send_deadline_ms) ||
           (!s->session_started && s->handshake_deadline_ms && now > s->handshake_deadline_ms)) return NETNOX_RETURN_FAILED;
        int32_t sent = s->send_cb(s->io_user_data, data + sent_total, len - sent_total);
        if(sent <= 0) {
            return NETNOX_RETURN_FAILED;
        }
        sent_total += (uint32_t)sent;
    }
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_recv_exact(netnox_ssh_server_t * s, uint8_t * data, uint32_t len)
{
    uint32_t recv_total = 0u;
    if(s == NULL || data == NULL || s->recv_cb == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    while(recv_total < len) {
        uint64_t now = srv_now_ms();
        if(now == UINT64_MAX || (s->packet_deadline_ms && now > s->packet_deadline_ms) ||
           (!s->session_started && s->handshake_deadline_ms && now > s->handshake_deadline_ms)) return NETNOX_RETURN_FAILED;
        int32_t got = s->recv_cb(s->io_user_data, data + recv_total, len - recv_total);
        if(got <= 0) {
            return NETNOX_RETURN_FAILED;
        }
        recv_total += (uint32_t)got;
    }
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_recv_line(netnox_ssh_server_t * s, char * out, uint16_t out_len)
{
    uint16_t used = 0u;
    if(s == NULL || out == NULL || out_len == 0u || s->recv_cb == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    while(used < (uint16_t)(out_len - 1u)) {
        int32_t rc;
        uint8_t ch = 0u;
        if(srv_now_ms() > s->handshake_deadline_ms) return NETNOX_RETURN_FAILED;
        rc = s->recv_cb(s->io_user_data, &ch, 1u);
        if(rc <= 0) {
            return NETNOX_RETURN_FAILED;
        }
        if((char)ch == NETNOX_SSH_CHAR_LF) {
            break;
        }
        if((char)ch != NETNOX_SSH_CHAR_CR) {
            out[used++] = (char)ch;
        }
    }
    if(used == (uint16_t)(out_len - 1u)) {
        uint8_t ch = 0u;
        while(1) {
            int32_t rc = s->recv_cb(s->io_user_data, &ch, 1u);
            if(rc <= 0) {
                return NETNOX_RETURN_FAILED;
            }
            if((char)ch == NETNOX_SSH_CHAR_LF) {
                break;
            }
        }
        out[0] = '\0';
        return NETNOX_RETURN_SUCCESS;
    }
    out[used] = '\0';
    return NETNOX_RETURN_SUCCESS;
}

static int netnox_ssh_is_ident_line(const char * line)
{
    if(line == NULL) {
        return 0;
    }
    return (strncmp(line, "SSH-", 4u) == 0) ? 1 : 0;
}

static netnox_return_t netnox_ssh_payload_append_namelist(uint8_t * payload,
                                                          uint32_t * payload_len,
                                                          uint32_t payload_max,
                                                          const char * list)
{
    uint32_t list_len;
    if(payload == NULL || payload_len == NULL || list == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    list_len = (uint32_t)strlen(list);
    if((*payload_len + 4u + list_len) > payload_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    netnox_ssh_write_u32_be(&payload[*payload_len], list_len);
    *payload_len += 4u;
    if(list_len > 0u) {
        memcpy(&payload[*payload_len], list, list_len);
        *payload_len += list_len;
    }
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_payload_append_u8(uint8_t * payload,
                                                    uint32_t * payload_len,
                                                    uint32_t payload_max,
                                                    uint8_t value)
{
    if(payload == NULL || payload_len == NULL || (*payload_len + 1u) > payload_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    payload[*payload_len] = value;
    *payload_len += 1u;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_payload_append_u32(uint8_t * payload,
                                                     uint32_t * payload_len,
                                                     uint32_t payload_max,
                                                     uint32_t value)
{
    if(payload == NULL || payload_len == NULL || (*payload_len + 4u) > payload_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    netnox_ssh_write_u32_be(&payload[*payload_len], value);
    *payload_len += 4u;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_payload_append_string(uint8_t * payload,
                                                        uint32_t * payload_len,
                                                        uint32_t payload_max,
                                                        const uint8_t * str_data,
                                                        uint32_t str_len)
{
    if(payload == NULL || payload_len == NULL || (str_len > 0u && str_data == NULL)) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if((*payload_len + 4u + str_len) > payload_max) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    netnox_ssh_write_u32_be(&payload[*payload_len], str_len);
    *payload_len += 4u;
    if(str_len > 0u) {
        memcpy(&payload[*payload_len], str_data, str_len);
        *payload_len += str_len;
    }
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_payload_read_u32(const uint8_t * payload,
                                                   uint32_t payload_len,
                                                   uint32_t * offset,
                                                   uint32_t * out_value)
{
    if(payload == NULL || offset == NULL || out_value == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if((*offset + 4u) > payload_len) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    *out_value = netnox_ssh_read_u32_be(&payload[*offset]);
    *offset += 4u;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t netnox_ssh_payload_read_string_view(const uint8_t * payload,
                                                           uint32_t payload_len,
                                                           uint32_t * offset,
                                                           const uint8_t ** out_data,
                                                           uint32_t * out_len)
{
    uint32_t str_len;
    if(payload == NULL || offset == NULL || out_data == NULL || out_len == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(netnox_ssh_payload_read_u32(payload, payload_len, offset, &str_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if((*offset + str_len) > payload_len) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    *out_data = &payload[*offset];
    *out_len = str_len;
    *offset += str_len;
    return NETNOX_RETURN_SUCCESS;
}

/** @brief Number of name-lists in a KEXINIT payload. */
#define NETNOX_SSH_KEXINIT_LIST_COUNT (10u)
/** @brief The one host key algorithm this server signs with. */
#define NETNOX_SSH_SRV_HOST_KEY_ALG "ssh-ed25519"

/** @brief Split a KEXINIT payload into its ten name-lists. */
static netnox_return_t srv_parse_kexinit_lists(const uint8_t * payload,
                                               uint32_t payload_len,
                                               const uint8_t * lists[NETNOX_SSH_KEXINIT_LIST_COUNT],
                                               uint32_t lens[NETNOX_SSH_KEXINIT_LIST_COUNT])
{
    uint32_t offset = 1u + NETNOX_SSH_KEXINIT_COOKIE_LEN;
    uint32_t i;

    if(payload == NULL || payload_len < offset || payload[0] != NETNOX_SSH_MSG_KEXINIT) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    for(i = 0u; i < NETNOX_SSH_KEXINIT_LIST_COUNT; i++) {
        if(netnox_ssh_payload_read_string_view(payload, payload_len, &offset, &lists[i], &lens[i]) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
    }
    if(offset + 5u > payload_len) {
        return NETNOX_RETURN_FAILED;
    }
    return NETNOX_RETURN_SUCCESS;
}

/**
 * @brief Negotiate algorithms from both KEXINIT payloads (RFC 4253 section 7.1):
 *        the first client entry that the server also offers.
 */
static netnox_return_t srv_negotiate_algorithms(netnox_ssh_server_t * s)
{
    const uint8_t * c_lists[NETNOX_SSH_KEXINIT_LIST_COUNT];
    const uint8_t * s_lists[NETNOX_SSH_KEXINIT_LIST_COUNT];
    uint32_t c_lens[NETNOX_SSH_KEXINIT_LIST_COUNT];
    uint32_t s_lens[NETNOX_SSH_KEXINIT_LIST_COUNT];
    char name[64];
    noxssh_kex_alg_t kex;
    noxssh_cipher_alg_t c2s;
    noxssh_cipher_alg_t s2c;

    if(srv_parse_kexinit_lists(s->kexinit_client_payload, s->kexinit_client_payload_len, c_lists, c_lens) != NETNOX_RETURN_SUCCESS ||
       srv_parse_kexinit_lists(s->kexinit_server_payload, s->kexinit_server_payload_len, s_lists, s_lens) != NETNOX_RETURN_SUCCESS) {
        SRVDBG("malformed KEXINIT");
        return NETNOX_RETURN_FAILED;
    }
    if(noxssh_negotiate_name(c_lists[0], c_lens[0], s_lists[0], s_lens[0], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       (kex = noxssh_kex_alg_from_name((const uint8_t *)name, (uint32_t)strlen(name))) == NOXSSH_KEX_NONE) {
        SRVDBG("no common key exchange method (server offers %s)", s->kex_alg_list);
        return NETNOX_RETURN_FAILED;
    }
    if(noxssh_negotiate_name(c_lists[1], c_lens[1], s_lists[1], s_lens[1], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       strcmp(name, NETNOX_SSH_SRV_HOST_KEY_ALG) != 0) {
        SRVDBG("client does not accept %s host keys", NETNOX_SSH_SRV_HOST_KEY_ALG);
        return NETNOX_RETURN_FAILED;
    }
    if(noxssh_negotiate_name(c_lists[2], c_lens[2], s_lists[2], s_lens[2], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       (c2s = noxssh_cipher_from_name((const uint8_t *)name, (uint32_t)strlen(name))) == NOXSSH_CIPHER_NONE ||
       noxssh_negotiate_name(c_lists[3], c_lens[3], s_lists[3], s_lens[3], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       (s2c = noxssh_cipher_from_name((const uint8_t *)name, (uint32_t)strlen(name))) == NOXSSH_CIPHER_NONE) {
        SRVDBG("no common cipher");
        return NETNOX_RETURN_FAILED;
    }
    if(noxssh_negotiate_name(c_lists[4], c_lens[4], s_lists[4], s_lens[4], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       strcmp(name, NETNOX_SSH_REQUIRED_MAC_ALG) != 0 ||
       noxssh_negotiate_name(c_lists[5], c_lens[5], s_lists[5], s_lens[5], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       strcmp(name, NETNOX_SSH_REQUIRED_MAC_ALG) != 0 ||
       noxssh_negotiate_name(c_lists[6], c_lens[6], s_lists[6], s_lens[6], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       strcmp(name, NETNOX_SSH_REQUIRED_COMPRESSION_ALG) != 0 ||
       noxssh_negotiate_name(c_lists[7], c_lens[7], s_lists[7], s_lens[7], name, (uint32_t)sizeof(name)) != NETNOX_RETURN_SUCCESS ||
       strcmp(name, NETNOX_SSH_REQUIRED_COMPRESSION_ALG) != 0) {
        SRVDBG("no common MAC/compression");
        return NETNOX_RETURN_FAILED;
    }
    s->kex_alg = (uint8_t)kex;
    s->c2s_cipher = (uint8_t)c2s;
    s->s2c_cipher = (uint8_t)s2c;
    /* Strict KEX (Terrapin mitigation): negotiated by the initial KEXINIT only. */
    s->kex_strict = (uint8_t)noxssh_namelist_contains(c_lists[0], c_lens[0], NOXSSH_KEX_STRICT_CLIENT);
    SRVDBG("kex %s%s, ciphers %s/%s%s", noxssh_kex_alg_name(kex),
           noxssh_kex_alg_is_pq(kex) ? " (post-quantum hybrid)" : "",
           noxssh_cipher_name(c2s), noxssh_cipher_name(s2c),
           s->kex_strict ? ", strict KEX" : "");
    return NETNOX_RETURN_SUCCESS;
}

static noxtls_aes_type_t srv_aes_type(uint8_t cipher)
{
    return (cipher == (uint8_t)NOXSSH_CIPHER_AES256_CTR) ? NOXTLS_AES_256_BIT : NOXTLS_AES_128_BIT;
}

/** @brief Derive transport keys (RFC 4253 section 7.2) and discard K. */
static netnox_return_t srv_derive_transport_keys(netnox_ssh_server_t * s)
{
    uint8_t k_enc[NETNOX_SSH_KEX_K_ENC_MAX];
    uint32_t k_enc_len;
    uint32_t c2s_key_len;
    uint32_t s2c_key_len;
    netnox_return_t rc = NETNOX_RETURN_FAILED;

    if(s == NULL || s->session_id_len == 0u || s->kex_k_enc_len == 0u || s->kex_k_enc_len > sizeof(k_enc)) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    c2s_key_len = noxssh_cipher_key_len((noxssh_cipher_alg_t)s->c2s_cipher);
    s2c_key_len = noxssh_cipher_key_len((noxssh_cipher_alg_t)s->s2c_cipher);
    if(c2s_key_len == 0u || s2c_key_len == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    memcpy(k_enc, s->kex_k_enc, s->kex_k_enc_len);
    k_enc_len = s->kex_k_enc_len;
    {
        const char * env = getenv("NETNOX_SSH_KEY_DERIV_MPINT");
        if(env != NULL && env[0] == '0' && env[1] == '\0' && s->kex_alg == (uint8_t)NOXSSH_KEX_CURVE25519_SHA256 &&
           noxssh_kex_k_enc_to_raw32(NOXSSH_KEX_CURVE25519_SHA256, k_enc, &k_enc_len) != NETNOX_RETURN_SUCCESS) {
            noxssh_secure_zero(k_enc, sizeof(k_enc));
            return NETNOX_RETURN_FAILED;
        }
    }
    if(noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'A', s->c2s_iv, (uint32_t)sizeof(s->c2s_iv)) == NETNOX_RETURN_SUCCESS &&
       noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'B', s->s2c_iv, (uint32_t)sizeof(s->s2c_iv)) == NETNOX_RETURN_SUCCESS &&
       noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'C', s->c2s_key, c2s_key_len) == NETNOX_RETURN_SUCCESS &&
       noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'D', s->s2c_key, s2c_key_len) == NETNOX_RETURN_SUCCESS &&
       noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'E', s->c2s_mac_key, (uint32_t)sizeof(s->c2s_mac_key)) == NETNOX_RETURN_SUCCESS &&
       noxssh_kex_derive_key((noxssh_kex_alg_t)s->kex_alg, k_enc, k_enc_len, s->exchange_hash, s->exchange_hash_len,
                             s->session_id, s->session_id_len,
                             (uint8_t)'F', s->s2c_mac_key, (uint32_t)sizeof(s->s2c_mac_key)) == NETNOX_RETURN_SUCCESS) {
        rc = NETNOX_RETURN_SUCCESS;
    }
    noxssh_secure_zero(k_enc, sizeof(k_enc));
    noxssh_secure_zero(s->kex_k_enc, sizeof(s->kex_k_enc));
    s->kex_k_enc_len = 0u;
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    memcpy(s->c2s_counter, s->c2s_iv, NETNOX_SSH_AES_BLOCK_LEN);
    memcpy(s->s2c_counter, s->s2c_iv, NETNOX_SSH_AES_BLOCK_LEN);
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_send_packet(netnox_ssh_server_t * s,
                                       const uint8_t * payload,
                                       uint32_t payload_len);
static netnox_return_t srv_recv_packet(netnox_ssh_server_t * s,
                                       uint8_t * payload_out,
                                       uint32_t payload_max,
                                       uint32_t * payload_len_out);

static netnox_return_t srv_build_host_key_blob(netnox_ssh_server_t * s,
                                               uint8_t * out,
                                               uint32_t out_max,
                                               uint32_t * out_len)
{
    static const char alg[] = "ssh-ed25519";
    uint32_t len = 0u;
    if(s == NULL || out == NULL || out_len == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    *out_len = 0u;
    if(netnox_ssh_payload_append_string(out, &len, out_max,
                                        (const uint8_t *)alg, (uint32_t)strlen(alg)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_string(out, &len, out_max, s->host_ed25519_pk, 32u) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    *out_len = len;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_build_kexinit_payload(const netnox_ssh_server_t * s,
                                                 uint8_t * payload,
                                                 uint32_t * payload_len,
                                                 uint32_t payload_max)
{
    char kex_list[NETNOX_SSH_MAX_ALG_LIST_LEN + 64u];
    netnox_return_t rc;
    if(s == NULL || payload == NULL || payload_len == NULL || payload_max < (1u + NETNOX_SSH_KEXINIT_COOKIE_LEN)) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    /* The strict KEX marker rides in the initial KEXINIT (Terrapin mitigation). */
    if(snprintf(kex_list, sizeof(kex_list), "%s,%s", s->kex_alg_list, NOXSSH_KEX_STRICT_SERVER) >= (int)sizeof(kex_list)) {
        return NETNOX_RETURN_FAILED;
    }
    payload[0] = NETNOX_SSH_MSG_KEXINIT;
    *payload_len = 1u;
    if(netnox_ssh_fill_random(&payload[*payload_len], NETNOX_SSH_KEXINIT_COOKIE_LEN) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
    *payload_len += NETNOX_SSH_KEXINIT_COOKIE_LEN;
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, kex_list);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_SRV_HOST_KEY_ALG);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_CIPHER_ALG_LIST);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_CIPHER_ALG_LIST);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_REQUIRED_MAC_ALG);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_REQUIRED_MAC_ALG);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_COMPRESSION_ALG_LIST);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, NETNOX_SSH_COMPRESSION_ALG_LIST);
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, "");
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    rc = netnox_ssh_payload_append_namelist(payload, payload_len, payload_max, "");
    if(rc != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if((*payload_len + 1u + 4u) > payload_max) {
        return NETNOX_RETURN_FAILED;
    }
    payload[*payload_len] = 0u;
    *payload_len += 1u;
    netnox_ssh_write_u32_be(&payload[*payload_len], 0u);
    *payload_len += 4u;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_send_packet(netnox_ssh_server_t * s,
                                       const uint8_t * payload,
                                       uint32_t payload_len)
{
    uint32_t padding_len = NETNOX_SSH_MIN_PADDING_LEN;
    uint32_t packet_len;
    uint32_t plain_len;
    uint32_t n_blocks;
    uint32_t block_size;
    uint8_t plain[4u + NETNOX_SSH_MAX_PACKET_LEN];
    uint8_t enc[4u + NETNOX_SSH_MAX_PACKET_LEN];
    uint8_t mac_buf[NETNOX_SSH_MAC_LEN];
    uint8_t seq_be[4];
    netnox_return_t send_rc;
    noxtls_return_t aes_rc;

    if(s == NULL || payload == NULL || payload_len == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    s->send_deadline_ms = srv_now_ms() + 10000u;
    block_size = (s->key_exchange_complete != 0u) ? NETNOX_SSH_AES_BLOCK_LEN : NETNOX_SSH_PACKET_BLOCK_SIZE;
    while(((1u + payload_len + padding_len + 4u) % block_size) != 0u) {
        padding_len++;
    }
    packet_len = 1u + payload_len + padding_len;
    plain_len = 4u + packet_len;
    if(packet_len > NETNOX_SSH_MAX_PACKET_LEN) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    netnox_ssh_write_u32_be(&plain[0], packet_len);
    plain[4] = (uint8_t)padding_len;
    memcpy(&plain[5], payload, payload_len);
    if(netnox_ssh_fill_random(&plain[5u + payload_len], padding_len) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;

    if(s->key_exchange_complete != 0u) {
        uint8_t mac_input[4u + 4u + NETNOX_SSH_MAX_PACKET_LEN];
        uint32_t enc_mac_len = plain_len + NETNOX_SSH_MAC_LEN;
        netnox_ssh_write_u32_be(seq_be, s->send_seq);
        memcpy(mac_input, seq_be, 4u);
        memcpy(mac_input + 4u, plain, plain_len);
        if(netnox_ssh_hmac_sha256(s->s2c_mac_key, (uint32_t)sizeof(s->s2c_mac_key),
                                  mac_input, 4u + plain_len, mac_buf) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        aes_rc = noxtls_aes_encrypt_ctr(s->s2c_key, plain, plain_len, s->s2c_counter, enc, srv_aes_type(s->s2c_cipher));
        if(aes_rc != NOXTLS_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        n_blocks = (plain_len + NETNOX_SSH_AES_BLOCK_LEN - 1u) / NETNOX_SSH_AES_BLOCK_LEN;
        netnox_ssh_ctr_increment_blocks(s->s2c_counter, n_blocks);
        if(netnox_ssh_send_all(s, enc, plain_len) != NETNOX_RETURN_SUCCESS ||
           netnox_ssh_send_all(s, mac_buf, NETNOX_SSH_MAC_LEN) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        s->send_seq++;
        s->encrypted_bytes_sent += (uint64_t)enc_mac_len;
        return NETNOX_RETURN_SUCCESS;
    }
    if(payload_len == 1u && payload[0] == NETNOX_SSH_MSG_NEWKEYS) {
        send_rc = netnox_ssh_send_all(s, plain, plain_len);
        if(send_rc == NETNOX_RETURN_SUCCESS) {
            s->send_seq++;
        }
        return send_rc;
    }
    send_rc = netnox_ssh_send_all(s, plain, plain_len);
    if(send_rc == NETNOX_RETURN_SUCCESS) {
        s->send_seq++;
    }
    return send_rc;
}

static netnox_return_t srv_recv_packet(netnox_ssh_server_t * s,
                                       uint8_t * payload_out,
                                       uint32_t payload_max,
                                       uint32_t * payload_len_out)
{
    uint8_t len_buf[4];
    uint8_t packet[NETNOX_SSH_MAX_PACKET_LEN];
    uint32_t packet_len;
    uint32_t payload_len;
    uint8_t padding_len;

    if(s == NULL || payload_out == NULL || payload_len_out == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    s->packet_deadline_ms = srv_now_ms() + 10000u;

    if(s->key_exchange_complete != 0u) {
        uint8_t enc[4u + NETNOX_SSH_MAX_PACKET_LEN];
        uint8_t plain[4u + NETNOX_SSH_MAX_PACKET_LEN];
        uint8_t mac_buf[NETNOX_SSH_MAC_LEN];
        uint8_t mac_input[4u + 4u + NETNOX_SSH_MAX_PACKET_LEN];
        uint8_t computed_mac[NETNOX_SSH_MAC_LEN];
        uint32_t plain_len;
        uint32_t n_blocks;
        noxtls_return_t aes_rc;

        if(netnox_ssh_recv_exact(s, enc, NETNOX_SSH_AES_BLOCK_LEN) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        aes_rc = noxtls_aes_encrypt_ctr(s->c2s_key, enc, NETNOX_SSH_AES_BLOCK_LEN, s->c2s_counter, plain, srv_aes_type(s->c2s_cipher));
        if(aes_rc != NOXTLS_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        netnox_ssh_ctr_increment_blocks(s->c2s_counter, 1u);
        packet_len = netnox_ssh_read_u32_be(&plain[0]);
        if(packet_len < (1u + NETNOX_SSH_MIN_PADDING_LEN) || packet_len > NETNOX_SSH_MAX_PACKET_LEN) {
            SRVDBG("bad encrypted packet length %u", (unsigned)packet_len);
            return NETNOX_RETURN_FAILED;
        }
        plain_len = 4u + packet_len;
        if(netnox_ssh_recv_exact(s, &enc[NETNOX_SSH_AES_BLOCK_LEN], plain_len - NETNOX_SSH_AES_BLOCK_LEN) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        aes_rc = noxtls_aes_encrypt_ctr(s->c2s_key, &enc[NETNOX_SSH_AES_BLOCK_LEN], plain_len - NETNOX_SSH_AES_BLOCK_LEN,
                                 s->c2s_counter, &plain[NETNOX_SSH_AES_BLOCK_LEN], srv_aes_type(s->c2s_cipher));
        if(aes_rc != NOXTLS_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        n_blocks = (plain_len + NETNOX_SSH_AES_BLOCK_LEN - 1u) / NETNOX_SSH_AES_BLOCK_LEN;
        netnox_ssh_ctr_increment_blocks(s->c2s_counter, n_blocks - 1u);
        if(netnox_ssh_recv_exact(s, mac_buf, NETNOX_SSH_MAC_LEN) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        netnox_ssh_write_u32_be(mac_input, s->recv_seq);
        memcpy(mac_input + 4u, plain, plain_len);
        if(netnox_ssh_hmac_sha256(s->c2s_mac_key, (uint32_t)sizeof(s->c2s_mac_key),
                                  mac_input, 4u + plain_len, computed_mac) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        if(!srv_equal_mac(computed_mac, mac_buf, NETNOX_SSH_MAC_LEN)) {
            SRVDBG("encrypted packet MAC mismatch");
            return NETNOX_RETURN_FAILED;
        }
        s->recv_seq++;
        s->encrypted_bytes_recv += (uint64_t)(plain_len + NETNOX_SSH_MAC_LEN);
        padding_len = plain[4];
        if(padding_len < NETNOX_SSH_MIN_PADDING_LEN || (uint32_t)padding_len >= packet_len) {
            return NETNOX_RETURN_FAILED;
        }
        payload_len = packet_len - 1u - (uint32_t)padding_len;
        if(payload_len > payload_max) {
            return NETNOX_RETURN_FAILED;
        }
        if(payload_len > 0u) {
            memcpy(payload_out, &plain[5], payload_len);
        }
        *payload_len_out = payload_len;
        return NETNOX_RETURN_SUCCESS;
    }

    if(netnox_ssh_recv_exact(s, len_buf, sizeof(len_buf)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    packet_len = netnox_ssh_read_u32_be(len_buf);
    if(packet_len < (1u + NETNOX_SSH_MIN_PADDING_LEN) || packet_len > NETNOX_SSH_MAX_PACKET_LEN) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_recv_exact(s, packet, packet_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    padding_len = packet[0];
    if(padding_len < NETNOX_SSH_MIN_PADDING_LEN || (uint32_t)padding_len >= packet_len) {
        return NETNOX_RETURN_FAILED;
    }
    payload_len = packet_len - 1u - (uint32_t)padding_len;
    if(payload_len > payload_max) {
        return NETNOX_RETURN_FAILED;
    }
    if(payload_len > 0u) {
        memcpy(payload_out, &packet[1], payload_len);
    }
    *payload_len_out = payload_len;
    s->recv_seq++;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_exchange_kexinit(netnox_ssh_server_t * s)
{
    uint8_t rx_payload[NETNOX_SSH_MAX_PACKET_LEN];
    uint32_t rx_payload_len = 0u;
    uint8_t tx_payload[NETNOX_SSH_KEXINIT_PAYLOAD_MAX_LEN];
    uint32_t tx_payload_len = 0u;

    if(s == NULL || s->connected == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(srv_recv_packet(s, rx_payload, (uint32_t)sizeof(rx_payload), &rx_payload_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(rx_payload_len == 0u || rx_payload[0] != NETNOX_SSH_MSG_KEXINIT) {
        return NETNOX_RETURN_FAILED;
    }
    if(rx_payload_len > NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN) {
        return NETNOX_RETURN_FAILED;
    }
    memcpy(s->kexinit_client_payload, rx_payload, rx_payload_len);
    s->kexinit_client_payload_len = rx_payload_len;
    if(srv_build_kexinit_payload(s, tx_payload, &tx_payload_len, (uint32_t)sizeof(tx_payload)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(tx_payload_len > NETNOX_SSH_MAX_KEXINIT_PAYLOAD_LEN) {
        return NETNOX_RETURN_FAILED;
    }
    memcpy(s->kexinit_server_payload, tx_payload, tx_payload_len);
    s->kexinit_server_payload_len = tx_payload_len;
    if(srv_send_packet(s, tx_payload, tx_payload_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(srv_negotiate_algorithms(s) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    s->kexinit_exchanged = 1u;
    return NETNOX_RETURN_SUCCESS;
}

/**
 * @brief Run the negotiated key exchange (curve25519-sha256 or mlkem768x25519-sha256).
 *
 * Receives SSH_MSG_KEX_ECDH_INIT / SSH_MSG_KEX_HYBRID_INIT, answers with the
 * reply signed by the Ed25519 host key, exchanges NEWKEYS and activates keys.
 * Under strict KEX the sequence numbers restart after each NEWKEYS.
 */
static netnox_return_t srv_perform_kex(netnox_ssh_server_t * s)
{
    uint8_t init_payload[64u + NOXSSH_KEX_CLIENT_INIT_MAX];
    uint32_t init_payload_len = 0u;
    uint8_t host_blob[256];
    uint32_t host_blob_len = 0u;
    uint8_t q_s[NOXSSH_KEX_SERVER_REPLY_MAX];
    uint32_t q_s_len = 0u;
    uint8_t H[NETNOX_SSH_KEX_HASH_LEN];
    uint32_t h_len = 0u;
    uint8_t sig64[64];
    uint8_t sig_wire[128];
    uint32_t sig_wire_len = 0u;
    uint8_t reply[64u + 256u + NOXSSH_KEX_SERVER_REPLY_MAX + 128u];
    uint32_t reply_len = 0u;
    const uint8_t * q_c = NULL;
    uint32_t q_c_len = 0u;
    uint32_t off = 1u;
    uint8_t newkeys_payload[1];

    if(s == NULL || s->kexinit_exchanged == 0u || s->host_key_ready == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(srv_recv_packet(s, init_payload, (uint32_t)sizeof(init_payload), &init_payload_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(init_payload_len == 0u || init_payload[0] != NETNOX_SSH_MSG_KEX_ECDH_INIT) {
        SRVDBG("expected KEX init, got message %u", (unsigned)(init_payload_len > 0u ? init_payload[0] : 0u));
        return NETNOX_RETURN_FAILED;
    }
    off = 1u;
    if(netnox_ssh_payload_read_string_view(init_payload, init_payload_len, &off, &q_c, &q_c_len) != NETNOX_RETURN_SUCCESS ||
       off != init_payload_len) {
        return NETNOX_RETURN_FAILED;
    }
    if(noxssh_kex_server_reply((noxssh_kex_alg_t)s->kex_alg, q_c, q_c_len,
                               q_s, (uint32_t)sizeof(q_s), &q_s_len,
                               s->kex_k_enc, (uint32_t)sizeof(s->kex_k_enc), &s->kex_k_enc_len) != NETNOX_RETURN_SUCCESS) {
        SRVDBG("invalid client KEX value for %s (len=%u)", noxssh_kex_alg_name((noxssh_kex_alg_t)s->kex_alg), (unsigned)q_c_len);
        return NETNOX_RETURN_FAILED;
    }
    if(srv_build_host_key_blob(s, host_blob, (uint32_t)sizeof(host_blob), &host_blob_len) != NETNOX_RETURN_SUCCESS ||
       noxssh_kex_exchange_hash((noxssh_kex_alg_t)s->kex_alg, s->client_ident, s->server_ident,
                                s->kexinit_client_payload, s->kexinit_client_payload_len,
                                s->kexinit_server_payload, s->kexinit_server_payload_len,
                                host_blob, host_blob_len,
                                q_c, q_c_len, q_s, q_s_len,
                                s->kex_k_enc, s->kex_k_enc_len,
                                H, (uint32_t)sizeof(H), &h_len) != NETNOX_RETURN_SUCCESS) {
        noxssh_secure_zero(s->kex_k_enc, sizeof(s->kex_k_enc));
        s->kex_k_enc_len = 0u;
        return NETNOX_RETURN_FAILED;
    }
    /* The first exchange's H is the session identifier for the whole connection. */
    if(s->session_id_len == 0u) {
        memcpy(s->session_id, H, h_len);
        s->session_id_len = (uint8_t)h_len;
    }
    memcpy(s->exchange_hash, H, h_len);
    s->exchange_hash_len = (uint8_t)h_len;
    if(noxtls_ed25519_sign(s->host_ed25519_sk, H, h_len, sig64) != NOXTLS_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    {
        static const char sig_alg[] = NETNOX_SSH_SRV_HOST_KEY_ALG;
        sig_wire_len = 0u;
        if(netnox_ssh_payload_append_string(sig_wire, &sig_wire_len, (uint32_t)sizeof(sig_wire),
                                            (const uint8_t *)sig_alg, (uint32_t)strlen(sig_alg)) != NETNOX_RETURN_SUCCESS ||
           netnox_ssh_payload_append_string(sig_wire, &sig_wire_len, (uint32_t)sizeof(sig_wire),
                                            sig64, 64u) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
    }
    reply_len = 0u;
    if(netnox_ssh_payload_append_u8(reply, &reply_len, (uint32_t)sizeof(reply), NETNOX_SSH_MSG_KEX_ECDH_REPLY) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(reply, &reply_len, (uint32_t)sizeof(reply), host_blob, host_blob_len) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(reply, &reply_len, (uint32_t)sizeof(reply), q_s, q_s_len) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(reply, &reply_len, (uint32_t)sizeof(reply), sig_wire, sig_wire_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(srv_send_packet(s, reply, reply_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    newkeys_payload[0] = NETNOX_SSH_MSG_NEWKEYS;
    if(srv_send_packet(s, newkeys_payload, 1u) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(s->kex_strict != 0u) {
        s->send_seq = 0u;
    }
    {
        uint8_t rx[64];
        uint32_t rx_len = 0u;
        if(srv_recv_packet(s, rx, (uint32_t)sizeof(rx), &rx_len) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        if(rx_len != 1u || rx[0] != NETNOX_SSH_MSG_NEWKEYS) {
            return NETNOX_RETURN_FAILED;
        }
    }
    if(s->kex_strict != 0u) {
        s->recv_seq = 0u;
    }
    if(srv_derive_transport_keys(s) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    s->key_exchange_complete = 1u;
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_send_service_accept(netnox_ssh_server_t * s, const char * service)
{
    uint8_t payload[256];
    uint32_t payload_len = 0u;
    if(s == NULL || service == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_SERVICE_ACCEPT) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_string(payload, &payload_len, (uint32_t)sizeof(payload),
                                        (const uint8_t *)service, (uint32_t)strlen(service)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_userauth_failure(netnox_ssh_server_t * s, int partial)
{
    uint8_t payload[256];
    uint32_t payload_len = 0u;
    const char * methods = "publickey";
    if(s == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_USERAUTH_FAILURE) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_string(payload, &payload_len, (uint32_t)sizeof(payload),
                                        (const uint8_t *)methods, (uint32_t)strlen(methods)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), (uint8_t)(partial ? 1u : 0u)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_userauth_success(netnox_ssh_server_t * s)
{
    uint8_t p[1] = { NETNOX_SSH_MSG_USERAUTH_SUCCESS };
    return srv_send_packet(s, p, 1u);
}

static netnox_return_t srv_send_userauth_pk_ok(netnox_ssh_server_t *s, const uint8_t *alg,
                                               uint32_t alg_len, const uint8_t *blob, uint32_t blob_len)
{
    uint8_t p[256]; uint32_t len = 0u;
    if(netnox_ssh_payload_append_u8(p, &len, sizeof(p), 60u) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(p, &len, sizeof(p), alg, alg_len) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(p, &len, sizeof(p), blob, blob_len) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
    return srv_send_packet(s, p, len);
}

static netnox_return_t srv_send_global_request_failure(netnox_ssh_server_t * s)
{
    uint8_t p[1] = { NETNOX_SSH_MSG_REQUEST_FAILURE };
    return srv_send_packet(s, p, 1u);
}

/* Unsupported global requests still need a reply when requested. In
 * particular, OpenSSH ServerAlive probes run while exec/shell owns the
 * receive loop; REQUEST_FAILURE is a valid liveness reply, not permission
 * to enable forwarding or another unsupported operation. */
static netnox_return_t srv_handle_global_request(netnox_ssh_server_t *s,
                                                const uint8_t *payload,
                                                uint32_t payload_len)
{
    uint32_t off = 1u, request_len;
    if(s == NULL || payload == NULL || payload_len < 6u ||
       payload[0] != NETNOX_SSH_MSG_GLOBAL_REQUEST) return NETNOX_RETURN_BAD_PARAM;
    /* Subtract before comparing: an adversarial u32 string length must not
     * wrap an offset and manufacture an in-bounds want-reply byte. */
    if(netnox_ssh_payload_read_u32(payload,payload_len,&off,&request_len) != NETNOX_RETURN_SUCCESS ||
       request_len == 0u || request_len >= payload_len - off) return NETNOX_RETURN_FAILED;
    off += request_len;
    if(payload[off] != 0u) return srv_send_global_request_failure(s);
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_send_channel_open_confirmation(netnox_ssh_server_t * s,
                                                        uint32_t client_sender_channel)
{
    uint8_t payload[128];
    uint32_t payload_len = 0u;
    s->local_channel_id = 0u;
    s->remote_channel_id = client_sender_channel;
    s->local_window_size = NETNOX_SSH_CHANNEL_WINDOW_SIZE;
    /* remote_window_size / remote_max_packet_size set by caller from CHANNEL_OPEN */
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload),
                                    NETNOX_SSH_MSG_CHANNEL_OPEN_CONFIRMATION) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), client_sender_channel) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->local_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->local_window_size) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_CHANNEL_MAX_PACKET_SIZE) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_channel_failure(netnox_ssh_server_t * s)
{
    uint8_t payload[64];
    uint32_t payload_len = 0u;
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_FAILURE) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->remote_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_channel_success(netnox_ssh_server_t * s)
{
    uint8_t payload[64];
    uint32_t payload_len = 0u;
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_SUCCESS) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->remote_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_channel_data_chunk(netnox_ssh_server_t * s,
                                                   const uint8_t * data,
                                                   uint32_t len)
{
    uint8_t payload[4u + 1u + 4u + 4u + NETNOX_SSH_MAX_DATA_LEN];
    uint32_t payload_len = 0u;
    uint32_t max_chunk;
    if(s == NULL || data == NULL || len == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    max_chunk = NETNOX_SSH_MAX_DATA_LEN;
    if(s->remote_max_packet_size > 64u && max_chunk > s->remote_max_packet_size - 64u) {
        max_chunk = s->remote_max_packet_size - 64u;
    }
    if(len > max_chunk) {
        len = max_chunk;
    }
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_DATA) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->remote_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_string(payload, &payload_len, (uint32_t)sizeof(payload), data, len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(s->remote_window_size < len) {
        return NETNOX_RETURN_FAILED;
    }
    s->remote_window_size -= len;
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_channel_eof(netnox_ssh_server_t * s)
{
    uint8_t payload[32];
    uint32_t payload_len = 0u;
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_EOF) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->remote_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

static netnox_return_t srv_send_channel_close(netnox_ssh_server_t * s)
{
    uint8_t payload[32];
    uint32_t payload_len = 0u;
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_CLOSE) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->remote_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return srv_send_packet(s, payload, payload_len);
}

#ifndef _WIN32
/* EOF is a half-close, never connection termination (RFC4254 section5.3).
 * channel_open stays set until CLOSE; completion already sent our CLOSE
 * before clearing it, so a late peer CLOSE must not generate a duplicate. */
static netnox_return_t srv_handle_channel_end(netnox_ssh_server_t *s,
                                             const uint8_t *payload, uint32_t len)
{
    uint32_t off = 1u, recipient;
    if(!s || !payload || len != 5u ||
       (payload[0] != NETNOX_SSH_MSG_CHANNEL_EOF &&
        payload[0] != NETNOX_SSH_MSG_CHANNEL_CLOSE) ||
       netnox_ssh_payload_read_u32(payload,len,&off,&recipient) != NETNOX_RETURN_SUCCESS ||
       recipient != s->local_channel_id) return NETNOX_RETURN_BAD_PARAM;
    if(payload[0] == NETNOX_SSH_MSG_CHANNEL_CLOSE && s->channel_open) {
        if(srv_send_channel_close(s) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
        s->channel_open = 0u;
    }
    return NETNOX_RETURN_SUCCESS;
}

static netnox_return_t srv_begin_close_wait(uint64_t *deadline)
{
    uint64_t now;
    if(*deadline) return NETNOX_RETURN_SUCCESS; // Late packets cannot extend it.
    now = srv_now_ms();
    if(now == UINT64_MAX || now > UINT64_MAX - 10000u) return NETNOX_RETURN_FAILED;
    *deadline = now + 10000u;
    return NETNOX_RETURN_SUCCESS;
}
#endif

static netnox_return_t srv_maybe_window_adjust(netnox_ssh_server_t * s)
{
    uint8_t payload[64];
    uint32_t payload_len = 0u;
    const uint32_t bump = 262144u;
    if(s->local_window_size > 65536u) {
        return NETNOX_RETURN_SUCCESS;
    }
    if(netnox_ssh_payload_append_u8(payload, &payload_len, (uint32_t)sizeof(payload), NETNOX_SSH_MSG_CHANNEL_WINDOW_ADJUST) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), s->local_channel_id) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_append_u32(payload, &payload_len, (uint32_t)sizeof(payload), bump) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    s->local_window_size += bump;
    return srv_send_packet(s, payload, payload_len);
}

#ifndef _WIN32
// 1=readable, 2=interrupted/retry, 0=peer hangup/drain expired, -1=error.
// Drain only after child completion/CLOSE, so the peer can send its final
// CLOSE/DISCONNECT before TCP teardown. This bounds the first-byte wait;
// complete packet receipt still uses its existing callback/packet deadlines.
static int srv_wait_close_packet(netnox_ssh_server_t *s, uint64_t deadline)
{
    uint64_t now = srv_now_ms();
    struct pollfd p = {s->transport_fd, POLLIN, 0};
    int rc;
    if(now == UINT64_MAX || s->transport_fd < 0) return -1;
    if(now >= deadline) return 0;
    rc = poll(&p,1,(int)(deadline-now));
    if(rc < 0) return errno == EINTR ? 2 : -1;
    if(!rc) return 0;
    if(p.revents & POLLIN) return 1;
    if(p.revents & POLLHUP) return 0;
    return -1;
}

static netnox_return_t srv_send_exit_status(netnox_ssh_server_t *s, uint32_t status)
{
    uint8_t p[64]; uint32_t len = 0u;
    if(netnox_ssh_payload_append_u8(p, &len, sizeof(p), NETNOX_SSH_MSG_CHANNEL_REQUEST) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_u32(p, &len, sizeof(p), s->remote_channel_id) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_string(p, &len, sizeof(p), (const uint8_t *)"exit-status", 11u) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_u8(p, &len, sizeof(p), 0u) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_payload_append_u32(p, &len, sizeof(p), status) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
    return srv_send_packet(s, p, len);
}

static int srv_write_child(int fd, const uint8_t *data, uint32_t len, int pty)
{
    uint32_t pos = 0u;
    while(pos < len) {
        ssize_t n = pty ? write(fd, data + pos, len - pos) : send(fd, data + pos, len - pos, MSG_NOSIGNAL);
        if(n > 0) { pos += (uint32_t)n; continue; }
        if(n < 0 && errno == EINTR) continue;
        if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { fd, POLLOUT, 0 };
            if(poll(&p, 1, 10000) > 0) continue;
        }
        return -1;
    }
    return 0;
}

static netnox_return_t srv_run_session_unix(netnox_ssh_server_t *s, const char *cmd, int shell)
{
    int pair[2] = {-1, -1}, child_fd = -1, status = 0, child_reaped = 0, output_eof = 0, peer_closed = 0;
    pid_t pid;
    struct winsize ws;
    uint8_t payload[NETNOX_SSH_MAX_PACKET_LEN], output[4096];
    uint32_t len;
    if(s->transport_fd < 0 || s->authenticated_user[0] == '\0') return NETNOX_RETURN_FAILED;
    s->session_started = 1u;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)s->pty_cols; ws.ws_row = (unsigned short)s->pty_rows;
    ws.ws_xpixel = (unsigned short)s->pty_width; ws.ws_ypixel = (unsigned short)s->pty_height;
    if(s->want_pty) pid = forkpty(&child_fd, NULL, NULL, &ws);
    else {
        if(socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return NETNOX_RETURN_FAILED;
        pid = fork();
    }
    if(pid == 0) {
        struct passwd *pw = getpwnam(s->authenticated_user);
        const char *sh;
        if(!s->want_pty) {
            close(pair[0]);
            if(setsid() < 0 || dup2(pair[1], 0) < 0 || dup2(pair[1], 1) < 0 || dup2(pair[1], 2) < 0) _exit(127);
            if(pair[1] > 2) close(pair[1]);
        }
        close(s->transport_fd);
        if(!pw || !pw->pw_dir || !pw->pw_shell || !pw->pw_shell[0]) _exit(127);
        if(geteuid() == 0) {
            if(initgroups(pw->pw_name, pw->pw_gid) || setgid(pw->pw_gid) || setuid(pw->pw_uid)) _exit(127);
        } else if(geteuid() != pw->pw_uid || getegid() != pw->pw_gid) _exit(127);
        if(chdir(pw->pw_dir)) _exit(127);
        sh = pw->pw_shell;
        if(clearenv() || setenv("HOME", pw->pw_dir, 1) || setenv("USER", pw->pw_name, 1) ||
           setenv("LOGNAME", pw->pw_name, 1) || setenv("SHELL", sh, 1) ||
           setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1) ||
           (s->want_pty && setenv("TERM", s->term[0] ? s->term : "vt100", 1))) _exit(127);
        if(shell) execl(sh, sh, "-i", (char *)NULL);
        else execl(sh, sh, "-c", cmd, (char *)NULL);
        _exit(127);
    }
    if(pid < 0) { if(pair[0] >= 0) { close(pair[0]); close(pair[1]); } return NETNOX_RETURN_FAILED; }
    if(!s->want_pty) { close(pair[1]); child_fd = pair[0]; }
    (void)fcntl(child_fd, F_SETFL, fcntl(child_fd, F_GETFL, 0) | O_NONBLOCK);
    for(;;) {
        struct pollfd pf[2]; int nfd = 1, rc;
        if(s->rekey_threshold_bytes &&
           (s->encrypted_bytes_sent >= s->rekey_threshold_bytes ||
            s->encrypted_bytes_recv >= s->rekey_threshold_bytes)) break;
        pf[0].fd = s->transport_fd; pf[0].events = POLLIN; pf[0].revents = 0;
        if(!output_eof && s->remote_window_size) {
            pf[1].fd = child_fd; pf[1].events = POLLIN | POLLHUP; pf[1].revents = 0; nfd = 2;
        }
        /* Once child output closes, the socket alone may never become readable.
         * Recheck child exit promptly instead of waiting for a client keepalive. */
        rc = poll(pf, nfd, output_eof ? 50 : 1800000); /* 30-minute idle session limit. */
        if(rc < 0 && errno == EINTR) continue;
        if(rc <= 0 && !(rc == 0 && output_eof)) break;
        if(pf[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if(pf[0].revents & POLLIN) {
            uint32_t off = 1u, channel, amount;
            const uint8_t *data; uint32_t data_len;
            if(srv_recv_packet(s, payload, sizeof(payload), &len) != NETNOX_RETURN_SUCCESS || !len) break;
            if(payload[0] == NETNOX_SSH_MSG_GLOBAL_REQUEST) {
                if(srv_handle_global_request(s,payload,len) != NETNOX_RETURN_SUCCESS) break;
            } else if(payload[0] == NETNOX_SSH_MSG_CHANNEL_DATA) {
                if(netnox_ssh_payload_read_u32(payload,len,&off,&channel) != NETNOX_RETURN_SUCCESS || channel != s->local_channel_id ||
                   netnox_ssh_payload_read_string_view(payload,len,&off,&data,&data_len) != NETNOX_RETURN_SUCCESS ||
                   off != len || data_len > s->local_window_size || srv_write_child(child_fd,data,data_len,s->want_pty)) break;
                s->local_window_size -= data_len;
                if(srv_maybe_window_adjust(s) != NETNOX_RETURN_SUCCESS) break;
            } else if(payload[0] == NETNOX_SSH_MSG_CHANNEL_WINDOW_ADJUST) {
                if(netnox_ssh_payload_read_u32(payload,len,&off,&channel) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_u32(payload,len,&off,&amount) != NETNOX_RETURN_SUCCESS ||
                   channel != s->local_channel_id || amount > UINT32_MAX - s->remote_window_size) break;
                s->remote_window_size += amount;
            } else if(payload[0] == NETNOX_SSH_MSG_CHANNEL_EOF) {
                if(srv_handle_channel_end(s,payload,len) != NETNOX_RETURN_SUCCESS) break;
                if(!s->want_pty) shutdown(child_fd, SHUT_WR);
                else { const uint8_t eot = 4u; (void)srv_write_child(child_fd,&eot,1u,1); }
            } else if(payload[0] == NETNOX_SSH_MSG_CHANNEL_CLOSE) {
                if(srv_handle_channel_end(s,payload,len) != NETNOX_RETURN_SUCCESS) break;
                peer_closed = 1;
                break;
            } else if(payload[0] == NETNOX_SSH_MSG_DISCONNECT) break;
            else if(payload[0] == NETNOX_SSH_MSG_CHANNEL_REQUEST && s->want_pty) {
                const uint8_t *req; uint32_t req_len; uint32_t cols, rows, width, height;
                if(netnox_ssh_payload_read_u32(payload,len,&off,&channel) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_string_view(payload,len,&off,&req,&req_len) != NETNOX_RETURN_SUCCESS ||
                   channel != s->local_channel_id || off >= len) break;
                off++; /* want-reply */
                if(req_len == 13u && memcmp(req,"window-change",13u) == 0 &&
                   netnox_ssh_payload_read_u32(payload,len,&off,&cols) == NETNOX_RETURN_SUCCESS &&
                   netnox_ssh_payload_read_u32(payload,len,&off,&rows) == NETNOX_RETURN_SUCCESS &&
                   netnox_ssh_payload_read_u32(payload,len,&off,&width) == NETNOX_RETURN_SUCCESS &&
                   netnox_ssh_payload_read_u32(payload,len,&off,&height) == NETNOX_RETURN_SUCCESS) {
                    ws.ws_col=(unsigned short)cols; ws.ws_row=(unsigned short)rows;
                    ws.ws_xpixel=(unsigned short)width; ws.ws_ypixel=(unsigned short)height;
                    (void)ioctl(child_fd,TIOCSWINSZ,&ws);
                }
            }
        }
        if(nfd == 2 && (pf[1].revents & (POLLIN | POLLHUP))) {
            uint32_t cap = sizeof(output);
            ssize_t n;
            if(cap > s->remote_window_size) cap = s->remote_window_size;
            if(s->remote_max_packet_size > 64u && cap > s->remote_max_packet_size - 64u) cap = s->remote_max_packet_size - 64u;
            if(cap == 0u) continue;
            n = read(child_fd, output, cap);
            if(n > 0) { if(srv_send_channel_data_chunk(s,output,(uint32_t)n) != NETNOX_RETURN_SUCCESS) break; }
            else if(n == 0 || (n < 0 && (errno == EIO || errno == ECONNRESET))) output_eof = 1; /* EIO: PTY hangup; ECONNRESET: socketpair peer gone (Cygwin) */
            else if(errno != EINTR && errno != EAGAIN) break;
        }
        if(!child_reaped && waitpid(pid,&status,WNOHANG) == pid) child_reaped = 1;
        if(output_eof && child_reaped) {
            uint32_t exit_code = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 128u + (uint32_t)WTERMSIG(status);
            if(srv_send_exit_status(s, exit_code) != NETNOX_RETURN_SUCCESS ||
               srv_send_channel_eof(s) != NETNOX_RETURN_SUCCESS ||
               srv_send_channel_close(s) != NETNOX_RETURN_SUCCESS) break;
            s->channel_open = 0u; close(child_fd); return NETNOX_RETURN_SUCCESS;
        }
    }
    close(child_fd);
    if(!child_reaped) {
        kill(-pid,SIGTERM);
        for(int tries=0; tries<20 && waitpid(pid,&status,WNOHANG)==0; tries++) usleep(50000);
        if(waitpid(pid,&status,WNOHANG)==0) { kill(-pid,SIGKILL); waitpid(pid,&status,0); }
    }
    s->channel_open = 0u;
    return peer_closed ? NETNOX_RETURN_SUCCESS : NETNOX_RETURN_FAILED;
}
#else
static netnox_return_t srv_run_exec_win32(netnox_ssh_server_t * s, const char * cmd)
{
    char line[NETNOX_SSH_MAX_COMMAND_LEN + 32u];
    FILE * fp;
    uint8_t buf[4096];
    size_t n;

    if(strlen(cmd) + 16u >= sizeof(line)) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(snprintf(line, sizeof(line), "cmd /c \"%s\"", cmd) <= 0) {
        return NETNOX_RETURN_FAILED;
    }
    fp = _popen(line, "rb");
    if(fp == NULL) {
        return NETNOX_RETURN_FAILED;
    }
    while((n = fread(buf, 1u, sizeof(buf), fp)) > 0u) {
        uint32_t rem = (uint32_t)n;
        uint32_t pos = 0u;
        while(rem > 0u) {
            uint32_t chunk = rem > 32000u ? 32000u : rem;
            if(srv_send_channel_data_chunk(s, buf + pos, chunk) != NETNOX_RETURN_SUCCESS) {
                (void)_pclose(fp);
                return NETNOX_RETURN_FAILED;
            }
            pos += chunk;
            rem -= chunk;
        }
    }
    (void)_pclose(fp);
    (void)srv_send_channel_eof(s);
    (void)srv_send_channel_close(s);
    s->channel_open = 0u;
    return NETNOX_RETURN_SUCCESS;
}
#endif

static netnox_return_t srv_handle_userauth_request(netnox_ssh_server_t * s,
                                                   const uint8_t * p,
                                                   uint32_t plen)
{
    uint32_t off = 1u;
    const uint8_t * user = NULL;
    uint32_t user_len = 0u;
    const uint8_t * service = NULL;
    uint32_t service_len = 0u;
    const uint8_t * method = NULL;
    uint32_t method_len = 0u;
    if(plen < 2u || p[0] != NETNOX_SSH_MSG_USERAUTH_REQUEST) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_read_string_view(p, plen, &off, &user, &user_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_read_string_view(p, plen, &off, &service, &service_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_payload_read_string_view(p, plen, &off, &method, &method_len) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(service_len != strlen(NETNOX_SSH_SERVICE_CONNECTION) ||
       memcmp(service, NETNOX_SSH_SERVICE_CONNECTION, service_len) != 0) {
        return srv_send_userauth_failure(s, 0);
    }
    if(method_len == strlen("publickey") && memcmp(method, "publickey", method_len) == 0) {
        const uint8_t * alg, * key_blob, * blob_alg, * key, * sig_blob, * sig_alg, * sig;
        uint32_t alg_len, key_blob_len, blob_alg_len, key_len, sig_blob_len, sig_alg_len, sig_len;
        uint32_t blob_off = 0u, sig_off = 0u, req_len, signed_len;
        uint8_t * to_sign;
        char username[65];
        int allowed;
        uint8_t signed_flag;
        if(user_len == 0u || user_len >= sizeof(username) || memchr(user, 0, user_len) != NULL ||
           s->publickey_allowed_cb == NULL || off >= plen) return srv_send_userauth_failure(s, 0);
        signed_flag = p[off++];
        if(signed_flag > 1u ||
           netnox_ssh_payload_read_string_view(p, plen, &off, &alg, &alg_len) != NETNOX_RETURN_SUCCESS ||
           netnox_ssh_payload_read_string_view(p, plen, &off, &key_blob, &key_blob_len) != NETNOX_RETURN_SUCCESS) {
            return srv_send_userauth_failure(s, 0);
        }
        if(alg_len != strlen(NETNOX_SSH_KEYALG_ED25519) ||
           memcmp(alg, NETNOX_SSH_KEYALG_ED25519, alg_len) != 0 ||
           netnox_ssh_payload_read_string_view(key_blob, key_blob_len, &blob_off, &blob_alg, &blob_alg_len) != NETNOX_RETURN_SUCCESS ||
           netnox_ssh_payload_read_string_view(key_blob, key_blob_len, &blob_off, &key, &key_len) != NETNOX_RETURN_SUCCESS ||
           blob_off != key_blob_len || blob_alg_len != alg_len || memcmp(blob_alg, alg, alg_len) != 0 || key_len != 32u) {
            return srv_send_userauth_failure(s, 0);
        }
        req_len = off;
        memcpy(username, user, user_len); username[user_len] = '\0';
        if(!s->publickey_allowed_cb(s->publickey_allowed_user_data, username, key)) return srv_send_userauth_failure(s, 0);
        if(signed_flag == 0u) {
            if(off != plen) return srv_send_userauth_failure(s, 0);
            return srv_send_userauth_pk_ok(s, alg, alg_len, key_blob, key_blob_len);
        }
        if(netnox_ssh_payload_read_string_view(p, plen, &off, &sig_blob, &sig_blob_len) != NETNOX_RETURN_SUCCESS || off != plen ||
           netnox_ssh_payload_read_string_view(sig_blob, sig_blob_len, &sig_off, &sig_alg, &sig_alg_len) != NETNOX_RETURN_SUCCESS ||
           netnox_ssh_payload_read_string_view(sig_blob, sig_blob_len, &sig_off, &sig, &sig_len) != NETNOX_RETURN_SUCCESS ||
           sig_off != sig_blob_len || sig_alg_len != alg_len || memcmp(sig_alg, alg, alg_len) != 0 || sig_len != 64u) {
            return srv_send_userauth_failure(s, 0);
        }
        signed_len = 4u + s->session_id_len + req_len;
        to_sign = (uint8_t *)malloc(signed_len);
        if(to_sign == NULL) return NETNOX_RETURN_FAILED;
        netnox_ssh_write_u32_be(to_sign, s->session_id_len);
        memcpy(to_sign + 4u, s->session_id, s->session_id_len);
        memcpy(to_sign + 4u + s->session_id_len, p, req_len);
        allowed = noxtls_ed25519_verify(key, to_sign, signed_len, sig) == NOXTLS_RETURN_SUCCESS;
        free(to_sign);
        if(!allowed) return srv_send_userauth_failure(s, 0);
        memcpy(s->authenticated_user, username, user_len + 1u);
        s->authenticated = 1u;
        s->connection_service_ready = 1u;
        return srv_send_userauth_success(s);
    }
    return srv_send_userauth_failure(s, 0);
}

static netnox_return_t srv_handshake_to_encrypted(netnox_ssh_server_t * s)
{
    uint8_t bi;
    char line[NETNOX_SSH_MAX_IDENT_LEN + 1u];
    char tx_ident[NETNOX_SSH_MAX_IDENT_LEN + 3u];

    if(s->host_key_ready == 0u) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    for(bi = 0u; bi < NETNOX_SSH_MAX_BANNER_LINES; bi++) {
        if(netnox_ssh_recv_line(s, line, (uint16_t)sizeof(line)) != NETNOX_RETURN_SUCCESS) {
            return NETNOX_RETURN_FAILED;
        }
        if(netnox_ssh_is_ident_line(line) != 0) {
            if(netnox_ssh_copy_string(s->client_ident, (uint16_t)sizeof(s->client_ident), line) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            break;
        }
    }
    if(s->client_ident[0] == '\0') {
        return NETNOX_RETURN_FAILED;
    }
    if(snprintf(tx_ident, sizeof(tx_ident), "%s\r\n", s->server_ident) <= 0) {
        return NETNOX_RETURN_FAILED;
    }
    if(netnox_ssh_send_all(s, (const uint8_t *)tx_ident, (uint32_t)strlen(tx_ident)) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    s->connected = 1u;
    if(srv_exchange_kexinit(s) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    if(srv_perform_kex(s) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return NETNOX_RETURN_SUCCESS;
}

netnox_return_t netnox_ssh_server_init(netnox_ssh_server_t * server)
{
    if(server == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    memset(server, 0, sizeof(*server));
    server->transport_fd = -1;
    server->rekey_threshold_bytes = (uint64_t)256 * 1024u * 1024u;
    if(netnox_ssh_copy_string(server->kex_alg_list, (uint16_t)sizeof(server->kex_alg_list),
                              noxssh_kex_default_alg_list()) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    return netnox_ssh_copy_string(server->server_ident, (uint16_t)sizeof(server->server_ident), NETNOX_SSH_DEFAULT_SERVER_IDENT);
}

netnox_return_t netnox_ssh_server_set_kex_algorithms(netnox_ssh_server_t * server, const char * alg_list)
{
    if(server == NULL || alg_list == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(noxssh_kex_validate_alg_list(alg_list) != NETNOX_RETURN_SUCCESS) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    return netnox_ssh_copy_string(server->kex_alg_list, (uint16_t)sizeof(server->kex_alg_list), alg_list);
}

const char * netnox_ssh_server_get_kex_algorithm(const netnox_ssh_server_t * server)
{
    if(server == NULL || server->key_exchange_complete == 0u) {
        return NULL;
    }
    return noxssh_kex_alg_name((noxssh_kex_alg_t)server->kex_alg);
}

void netnox_ssh_server_set_io_callbacks(netnox_ssh_server_t * server,
                                        netnox_ssh_transport_send_t send_cb,
                                        netnox_ssh_transport_recv_t recv_cb,
                                        void * io_user_data)
{
    if(server == NULL) {
        return;
    }
    server->send_cb = send_cb;
    server->recv_cb = recv_cb;
    server->io_user_data = io_user_data;
}

netnox_return_t netnox_ssh_server_set_identification(netnox_ssh_server_t * server, const char * server_ident)
{
    if(server == NULL || server_ident == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    return netnox_ssh_copy_string(server->server_ident, (uint16_t)sizeof(server->server_ident), server_ident);
}

netnox_return_t netnox_ssh_server_set_host_ed25519_seed(netnox_ssh_server_t * server,
                                                       const uint8_t secret_seed[32])
{
    if(server == NULL || secret_seed == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    memcpy(server->host_ed25519_sk, secret_seed, 32u);
    if(noxtls_ed25519_public_key(server->host_ed25519_sk, server->host_ed25519_pk) != NOXTLS_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    server->host_key_ready = 1u;
    return NETNOX_RETURN_SUCCESS;
}

netnox_return_t netnox_ssh_server_generate_host_ed25519_key(netnox_ssh_server_t * server)
{
    if(server == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    if(netnox_ssh_fill_random(server->host_ed25519_sk, sizeof(server->host_ed25519_sk)) != NETNOX_RETURN_SUCCESS ||
       noxtls_ed25519_public_key(server->host_ed25519_sk, server->host_ed25519_pk) != NOXTLS_RETURN_SUCCESS) {
        return NETNOX_RETURN_FAILED;
    }
    server->host_key_ready = 1u;
    return NETNOX_RETURN_SUCCESS;
}

void netnox_ssh_server_set_publickey_callback(netnox_ssh_server_t * server,
                                             int (*callback)(void *, const char *, const uint8_t [32]),
                                             void * user_data)
{
    if(server == NULL) return;
    server->publickey_allowed_cb = callback;
    server->publickey_allowed_user_data = user_data;
}

void netnox_ssh_server_reset(netnox_ssh_server_t * server)
{
    if(server == NULL) {
        return;
    }
    memset(server->client_ident, 0, sizeof(server->client_ident));
    server->connected = 0u;
    server->kexinit_exchanged = 0u;
    server->userauth_service_ready = 0u;
    server->connection_service_ready = 0u;
    server->authenticated = 0u;
    server->authenticated_user[0] = '\0';
    server->auth_attempts = 0u;
    server->session_started = 0u;
    server->handshake_deadline_ms = 0u;
    server->packet_deadline_ms = 0u;
    server->send_deadline_ms = 0u;
    server->channel_open = 0u;
    server->key_exchange_complete = 0u;
    server->send_seq = 0u;
    server->recv_seq = 0u;
    server->pending_newkeys_len = 0u;
    server->encrypted_bytes_sent = 0u;
    server->encrypted_bytes_recv = 0u;
    server->kex_alg = 0u;
    server->kex_strict = 0u;
    server->c2s_cipher = 0u;
    server->s2c_cipher = 0u;
    server->session_id_len = 0u;
    server->kex_k_enc_len = 0u;
    /* Wipe the previous connection's secrets. */
    noxssh_secure_zero(server->session_id, sizeof(server->session_id));
    noxssh_secure_zero(server->exchange_hash, sizeof(server->exchange_hash));
    noxssh_secure_zero(server->kex_k_enc, sizeof(server->kex_k_enc));
    noxssh_secure_zero(server->c2s_iv, sizeof(server->c2s_iv));
    noxssh_secure_zero(server->s2c_iv, sizeof(server->s2c_iv));
    noxssh_secure_zero(server->c2s_key, sizeof(server->c2s_key));
    noxssh_secure_zero(server->s2c_key, sizeof(server->s2c_key));
    noxssh_secure_zero(server->c2s_mac_key, sizeof(server->c2s_mac_key));
    noxssh_secure_zero(server->s2c_mac_key, sizeof(server->s2c_mac_key));
    noxssh_secure_zero(server->c2s_counter, sizeof(server->c2s_counter));
    noxssh_secure_zero(server->s2c_counter, sizeof(server->s2c_counter));
}

netnox_return_t netnox_ssh_server_serve_one(netnox_ssh_server_t * s)
{
    uint8_t payload[NETNOX_SSH_MAX_PACKET_LEN];
    uint32_t payload_len = 0u;
#ifndef _WIN32
    uint64_t close_deadline_ms = 0u;
#endif

    if(s == NULL || s->send_cb == NULL || s->recv_cb == NULL) {
        return NETNOX_RETURN_BAD_PARAM;
    }
    s->handshake_deadline_ms = srv_now_ms() + 30000u;
    if(srv_handshake_to_encrypted(s) != NETNOX_RETURN_SUCCESS) {
        SRVDBG("handshake failed");
        return NETNOX_RETURN_FAILED;
    }

    for(;;) {
#ifndef _WIN32
        if(close_deadline_ms) {
            int ready = srv_wait_close_packet(s,close_deadline_ms);
            if(ready == 2) continue;
            if(ready <= 0) return ready == 0 ? NETNOX_RETURN_SUCCESS : NETNOX_RETURN_FAILED;
        }
#endif
        if(srv_recv_packet(s, payload, (uint32_t)sizeof(payload), &payload_len) != NETNOX_RETURN_SUCCESS) {
            SRVDBG("receive packet failed");
            break;
        }
        SRVDBG("received packet %u", (unsigned)(payload_len ? payload[0] : 0u));
        if(payload_len == 0u) {
            continue;
        }
        if(s->rekey_threshold_bytes > 0u &&
           (s->encrypted_bytes_sent >= s->rekey_threshold_bytes ||
            s->encrypted_bytes_recv >= s->rekey_threshold_bytes)) {
            /* Full mid-session rekey not implemented; counters reserved for RFC 4253 §9. */
            SRVDBG("rekey threshold reached; closing connection");
            return NETNOX_RETURN_FAILED;
        }
        switch(payload[0]) {
        case NETNOX_SSH_MSG_DISCONNECT:
            return NETNOX_RETURN_SUCCESS;
        case NETNOX_SSH_MSG_IGNORE:
        case NETNOX_SSH_MSG_EXT_INFO:
            continue;
        case NETNOX_SSH_MSG_GLOBAL_REQUEST: {
            if(srv_handle_global_request(s,payload,payload_len) != NETNOX_RETURN_SUCCESS)
                return NETNOX_RETURN_FAILED;
            continue;
        }
        case NETNOX_SSH_MSG_SERVICE_REQUEST: {
            uint32_t off = 1u;
            const uint8_t * svc = NULL;
            uint32_t svc_len = 0u;
            if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &svc, &svc_len) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(svc_len == strlen(NETNOX_SSH_SERVICE_USERAUTH) &&
               memcmp(svc, NETNOX_SSH_SERVICE_USERAUTH, svc_len) == 0) {
                s->userauth_service_ready = 1u;
                if(srv_send_service_accept(s, NETNOX_SSH_SERVICE_USERAUTH) != NETNOX_RETURN_SUCCESS) {
                    return NETNOX_RETURN_FAILED;
                }
                continue;
            }
            if(s->authenticated != 0u && svc_len == strlen(NETNOX_SSH_SERVICE_CONNECTION) &&
               memcmp(svc, NETNOX_SSH_SERVICE_CONNECTION, svc_len) == 0) {
                s->connection_service_ready = 1u;
                if(srv_send_service_accept(s, NETNOX_SSH_SERVICE_CONNECTION) != NETNOX_RETURN_SUCCESS) {
                    return NETNOX_RETURN_FAILED;
                }
                continue;
            }
            return NETNOX_RETURN_FAILED;
        }
        case NETNOX_SSH_MSG_USERAUTH_REQUEST:
            if(s->userauth_service_ready == 0u) {
                return NETNOX_RETURN_FAILED;
            }
            if(s->authenticated || ++s->auth_attempts > 6u) return NETNOX_RETURN_FAILED;
            if(srv_handle_userauth_request(s, payload, payload_len) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            continue;
        case NETNOX_SSH_MSG_CHANNEL_OPEN: {
#ifndef _WIN32
            if(close_deadline_ms) return NETNOX_RETURN_FAILED;
#endif
            uint32_t off = 1u;
            const uint8_t * typ = NULL;
            uint32_t typ_len = 0u;
            uint32_t sender = 0u;
            uint32_t client_init_win = 0u;
            uint32_t client_max_pkt = 0u;
            if(s->authenticated == 0u || s->connection_service_ready == 0u) {
                return NETNOX_RETURN_FAILED;
            }
            if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &typ, &typ_len) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(netnox_ssh_payload_read_u32(payload, payload_len, &off, &sender) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(netnox_ssh_payload_read_u32(payload, payload_len, &off, &client_init_win) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(netnox_ssh_payload_read_u32(payload, payload_len, &off, &client_max_pkt) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(typ_len == strlen(NETNOX_SSH_CHANNEL_TYPE_SESSION) &&
               memcmp(typ, NETNOX_SSH_CHANNEL_TYPE_SESSION, typ_len) == 0) {
                if(s->channel_open || client_max_pkt < 128u) return NETNOX_RETURN_FAILED;
                s->remote_window_size = client_init_win;
                s->remote_max_packet_size = (client_max_pkt != 0u) ? client_max_pkt : NETNOX_SSH_CHANNEL_MAX_PACKET_SIZE;
                if(srv_send_channel_open_confirmation(s, sender) != NETNOX_RETURN_SUCCESS) {
                    return NETNOX_RETURN_FAILED;
                }
                s->channel_open = 1u;
                continue;
            }
            return NETNOX_RETURN_FAILED;
        }
        case NETNOX_SSH_MSG_CHANNEL_REQUEST: {
            uint32_t off = 1u;
            uint32_t chan = 0u;
            const uint8_t * req = NULL;
            uint32_t req_len = 0u;
            uint8_t want_reply = 0u;
            if(s->channel_open == 0u) {
                continue;
            }
            if(netnox_ssh_payload_read_u32(payload, payload_len, &off, &chan) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(chan != s->local_channel_id) {
                continue;
            }
            if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &req, &req_len) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(off >= payload_len) {
                return NETNOX_RETURN_FAILED;
            }
            want_reply = payload[off++];
            if(req_len == 7u && memcmp(req, "pty-req", 7u) == 0) {
                const uint8_t *term, *modes; uint32_t term_len, modes_len;
                uint32_t cols,rows,width,height;
                if(s->want_pty ||
                   netnox_ssh_payload_read_string_view(payload,payload_len,&off,&term,&term_len) != NETNOX_RETURN_SUCCESS ||
                   term_len >= sizeof(s->term) || memchr(term,0,term_len) ||
                   netnox_ssh_payload_read_u32(payload,payload_len,&off,&cols) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_u32(payload,payload_len,&off,&rows) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_u32(payload,payload_len,&off,&width) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_u32(payload,payload_len,&off,&height) != NETNOX_RETURN_SUCCESS ||
                   netnox_ssh_payload_read_string_view(payload,payload_len,&off,&modes,&modes_len) != NETNOX_RETURN_SUCCESS ||
                   off != payload_len) { if(want_reply) (void)srv_send_channel_failure(s); continue; }
                memcpy(s->term,term,term_len); s->term[term_len]='\0';
                s->pty_cols=cols; s->pty_rows=rows; s->pty_width=width; s->pty_height=height;
                s->want_pty=1u;
                if(want_reply && srv_send_channel_success(s) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
                continue;
            }
            if(req_len == strlen(NETNOX_SSH_CHANNEL_REQ_EXEC) && memcmp(req, NETNOX_SSH_CHANNEL_REQ_EXEC, req_len) == 0) {
                const uint8_t * cmd = NULL;
                uint32_t cmd_len = 0u;
                char cmdbuf[NETNOX_SSH_MAX_COMMAND_LEN + 1u];
                if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &cmd, &cmd_len) != NETNOX_RETURN_SUCCESS) {
                    if(want_reply != 0u) {
                        (void)srv_send_channel_failure(s);
                    }
                    continue;
                }
                if(cmd_len > NETNOX_SSH_MAX_COMMAND_LEN || memchr(cmd,0,cmd_len) || off != payload_len) {
                    if(want_reply != 0u) {
                        (void)srv_send_channel_failure(s);
                    }
                    continue;
                }
                memcpy(cmdbuf, cmd, cmd_len);
                cmdbuf[cmd_len] = '\0';
                if(want_reply != 0u) {
                    if(srv_send_channel_success(s) != NETNOX_RETURN_SUCCESS) {
                        return NETNOX_RETURN_FAILED;
                    }
                }
#ifndef _WIN32
                if(srv_run_session_unix(s, cmdbuf, 0) != NETNOX_RETURN_SUCCESS) {
                    return NETNOX_RETURN_FAILED;
                }
                if(srv_begin_close_wait(&close_deadline_ms) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
#else
                if(srv_run_exec_win32(s, cmdbuf) != NETNOX_RETURN_SUCCESS) {
                    return NETNOX_RETURN_FAILED;
                }
#endif
                continue;
            }
            if(req_len == strlen(NETNOX_SSH_CHANNEL_REQ_SHELL) && memcmp(req, NETNOX_SSH_CHANNEL_REQ_SHELL, req_len) == 0) {
                if(off != payload_len) { if(want_reply) (void)srv_send_channel_failure(s); continue; }
#ifndef _WIN32
                if(want_reply && srv_send_channel_success(s) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
                if(srv_run_session_unix(s, NULL, 1) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
                if(srv_begin_close_wait(&close_deadline_ms) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
#else
                if(want_reply) (void)srv_send_channel_failure(s);
#endif
                continue;
            }
            if(req_len == strlen(NETNOX_SSH_CHANNEL_REQ_SUBSYSTEM) &&
               memcmp(req, NETNOX_SSH_CHANNEL_REQ_SUBSYSTEM, req_len) == 0) {
                const uint8_t * sub = NULL;
                uint32_t sub_len = 0u;
                if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &sub, &sub_len) != NETNOX_RETURN_SUCCESS) {
                    if(want_reply != 0u) {
                        (void)srv_send_channel_failure(s);
                    }
                    continue;
                }
                if(sub_len == strlen(NETNOX_SSH_SUBSYSTEM_SFTP) &&
                   memcmp(sub, NETNOX_SSH_SUBSYSTEM_SFTP, sub_len) == 0) {
                    /* SFTP subsystem: scaffolding — reject until SFTP layer is implemented. */
                    if(want_reply != 0u) {
                        (void)srv_send_channel_failure(s);
                    }
                    continue;
                }
                if(want_reply != 0u) {
                    (void)srv_send_channel_failure(s);
                }
                continue;
            }
            if(want_reply != 0u) {
                (void)srv_send_channel_failure(s);
            }
            continue;
        }
        case NETNOX_SSH_MSG_CHANNEL_DATA: {
            uint32_t off = 1u;
            uint32_t recipient = 0u;
            const uint8_t * dat = NULL;
            uint32_t dat_len = 0u;
            if(netnox_ssh_payload_read_u32(payload, payload_len, &off, &recipient) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(recipient != s->local_channel_id) {
                continue;
            }
            if(netnox_ssh_payload_read_string_view(payload, payload_len, &off, &dat, &dat_len) != NETNOX_RETURN_SUCCESS) {
                return NETNOX_RETURN_FAILED;
            }
            if(s->local_window_size >= dat_len) {
                s->local_window_size -= dat_len;
            }
            (void)srv_maybe_window_adjust(s);
            continue;
        }
        case NETNOX_SSH_MSG_CHANNEL_EOF:
        case NETNOX_SSH_MSG_CHANNEL_CLOSE: {
#ifndef _WIN32
            if(srv_handle_channel_end(s,payload,payload_len) != NETNOX_RETURN_SUCCESS)
                return NETNOX_RETURN_FAILED;
            if(payload[0] == NETNOX_SSH_MSG_CHANNEL_CLOSE &&
               srv_begin_close_wait(&close_deadline_ms) != NETNOX_RETURN_SUCCESS) return NETNOX_RETURN_FAILED;
            continue;
#else
            s->channel_open = 0u;
            return NETNOX_RETURN_SUCCESS;
#endif
        }
        default:
            SRVDBG("unhandled msg %u", (unsigned)payload[0]);
            continue;
        }
    }
    return NETNOX_RETURN_SUCCESS;
}
