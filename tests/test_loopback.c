/* Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * End-to-end loopback test: the NoxSSH client and the noxsshd protocol engine
 * talk over a socketpair (server in a forked child). Covers key exchange
 * negotiation (post-quantum hybrid and classical), strict KEX, AES-CTR
 * transport, Ed25519 publickey auth and an exec channel with exit status.
 * The child runs the command as the current (unprivileged) user, so no account
 * setup is needed.
 *
 * Usage: test_loopback <client-kex-list> <server-kex-list> <expected-kex|FAIL>
 */
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "noxssh_common.h"
#include "noxssh_server.h"
#include "noxssh_kex.h"
#include "../noxtls/noxtls-lib/pkc/ed25519/noxtls_ed25519.h"

static const uint8_t k_host_seed[32] = {
    0x4e, 0x6f, 0x78, 0x53, 0x53, 0x48, 0x2d, 0x68, 0x6f, 0x73, 0x74, 0x2d, 0x6b, 0x65, 0x79, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11
};
static const uint8_t k_user_seed[32] = {
    0x4e, 0x6f, 0x78, 0x53, 0x53, 0x48, 0x2d, 0x75, 0x73, 0x65, 0x72, 0x2d, 0x6b, 0x65, 0x79, 0x21,
    0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31
};
static uint8_t g_user_pub[32];

static int32_t sock_send(void * u, const uint8_t * d, uint32_t n)
{
    ssize_t r;
    do { r = send(*(int *)u, d, n, 0); } while(r < 0 && errno == EINTR);
    return (int32_t)r;
}

static int32_t sock_recv(void * u, uint8_t * d, uint32_t n)
{
    ssize_t r;
    do { r = recv(*(int *)u, d, n, 0); } while(r < 0 && errno == EINTR);
    return (int32_t)r;
}

static int allow_test_key(void * u, const char * user, const uint8_t key[32])
{
    (void)u; (void)user;
    return memcmp(key, g_user_pub, 32u) == 0;
}

static int run_server(int fd, const char * kex_list)
{
    static netnox_ssh_server_t srv;
    netnox_return_t rc;

    if(netnox_ssh_server_init(&srv) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_server_set_kex_algorithms(&srv, kex_list) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_server_set_host_ed25519_seed(&srv, k_host_seed) != NETNOX_RETURN_SUCCESS) {
        return 2;
    }
    netnox_ssh_server_set_io_callbacks(&srv, sock_send, sock_recv, &fd);
    netnox_ssh_server_set_publickey_callback(&srv, allow_test_key, NULL);
    srv.transport_fd = fd;
    rc = netnox_ssh_server_serve_one(&srv);
    netnox_ssh_server_reset(&srv);
    return (rc == NETNOX_RETURN_SUCCESS) ? 0 : 1;
}

static int run_client(int fd, const char * kex_list, const char * expect_kex, const char * user)
{
    static netnox_ssh_client_t c;
    uint8_t buf[NETNOX_SSH_MAX_DATA_LEN];
    char out[256];
    uint32_t out_len = 0u;
    uint32_t status = 0u;
    int expect_fail = (strcmp(expect_kex, "FAIL") == 0);

    if(netnox_ssh_client_init(&c, NULL, 22u) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_client_set_target(&c, user, "loopback") != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_client_set_kex_algorithms(&c, kex_list) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_client_set_ed25519_private_key(&c, k_user_seed) != NETNOX_RETURN_SUCCESS) {
        fprintf(stderr, "client setup failed\n");
        return 1;
    }
    netnox_ssh_client_set_io_callbacks(&c, sock_send, sock_recv, &fd);
    if(netnox_ssh_client_connect(&c) != NETNOX_RETURN_SUCCESS) {
        if(expect_fail) {
            printf("loopback: handshake refused as expected (client %s, no common KEX)\n", kex_list);
            return 0;
        }
        fprintf(stderr, "handshake failed\n");
        return 1;
    }
    if(expect_fail) {
        fprintf(stderr, "handshake unexpectedly succeeded with %s\n", netnox_ssh_client_get_kex_algorithm(&c));
        return 1;
    }
    if(strcmp(netnox_ssh_client_get_kex_algorithm(&c), expect_kex) != 0) {
        fprintf(stderr, "negotiated %s, expected %s\n", netnox_ssh_client_get_kex_algorithm(&c), expect_kex);
        return 1;
    }
    if(netnox_ssh_client_kex_is_strict(&c) != 1) {
        fprintf(stderr, "strict KEX not negotiated\n");
        return 1;
    }
    if(strcmp(netnox_ssh_client_get_cipher(&c), "aes256-ctr") != 0 ||
       strcmp(netnox_ssh_client_get_host_key_algorithm(&c), "ssh-ed25519") != 0) {
        fprintf(stderr, "unexpected cipher/host key %s/%s\n",
                netnox_ssh_client_get_cipher(&c), netnox_ssh_client_get_host_key_algorithm(&c));
        return 1;
    }
    if(netnox_ssh_client_authenticate(&c) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_client_open_session(&c) != NETNOX_RETURN_SUCCESS ||
       netnox_ssh_client_exec(&c, "printf loopback_ok; exit 5") != NETNOX_RETURN_SUCCESS) {
        fprintf(stderr, "auth/session/exec failed\n");
        return 1;
    }
    for(;;) {
        uint32_t n = (uint32_t)sizeof(buf);
        netnox_return_t rrc = netnox_ssh_client_recv_data(&c, buf, &n);
        if(getenv("LOOPBACK_TRACE") != NULL) {
            fprintf(stderr, "trace: rc=%d n=%u open=%u exit_valid=%u\n", (int)rrc, (unsigned)n,
                    (unsigned)c.channel_open, (unsigned)c.remote_exit_status_valid);
        }
        if(rrc != NETNOX_RETURN_SUCCESS) {
            break;
        }
        if(n == 0u) {
            if(c.channel_open == 0u) {
                break;
            }
            continue;
        }
        if(out_len + n < sizeof(out)) {
            memcpy(&out[out_len], buf, n);
            out_len += n;
        }
    }
    out[out_len] = '\0';
    if(strcmp(out, "loopback_ok") != 0) {
        fprintf(stderr, "unexpected output \"%s\"\n", out);
        return 1;
    }
    if(netnox_ssh_client_get_remote_exit_status(&c, &status) != NETNOX_RETURN_SUCCESS || status != 5u) {
        fprintf(stderr, "exit status %u, expected 5\n", (unsigned)status);
        return 1;
    }
    printf("loopback: %s%s, %s, strict KEX, exec output and exit status OK\n", expect_kex,
           netnox_ssh_client_kex_is_post_quantum(&c) ? " (post-quantum hybrid)" : "",
           netnox_ssh_client_get_cipher(&c));
    (void)netnox_ssh_client_close(&c);
    return 0;
}

int main(int argc, char ** argv)
{
    int sv[2];
    pid_t pid;
    int status = 0;
    int client_rc;
    struct passwd * pw = getpwuid(geteuid());

    if(argc != 4 || pw == NULL) {
        fprintf(stderr, "usage: %s client-kex server-kex expected-kex|FAIL\n", argv[0]);
        return 2;
    }
    if(noxtls_ed25519_public_key(k_user_seed, g_user_pub) != NOXTLS_RETURN_SUCCESS) {
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        return 2;
    }
    pid = fork();
    if(pid < 0) {
        return 2;
    }
    if(pid == 0) {
        close(sv[0]);
        _exit(run_server(sv[1], argv[2]));
    }
    close(sv[1]);
    alarm(60);
    client_rc = run_client(sv[0], argv[1], argv[3], pw->pw_name);
    close(sv[0]);
    (void)waitpid(pid, &status, 0);
    return client_rc;
}
