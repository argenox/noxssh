# NoxSSH

The opt-in Linux SSH server is documented in [docs/server.md](docs/server.md).

[![Build](https://github.com/argenox/noxssh/actions/workflows/build.yml/badge.svg)](https://github.com/argenox/noxssh/actions/workflows/build.yml)
[![Release on tag](https://github.com/argenox/noxssh/actions/workflows/release-on-tag.yml/badge.svg)](https://github.com/argenox/noxssh/actions/workflows/release-on-tag.yml)

**NoxSSH** is a lightweight SSH client built on a standalone SSH common protocol layer and [NoxTLS](https://noxtls.com) cryptographic primitives. It provides a simple CLI for connecting to SSH servers, with password and Ed25519 public-key authentication, support for both interactive sessions and one-shot remote command execution, and **post-quantum hybrid key exchange** (`mlkem768x25519-sha256`, ML-KEM-768 + X25519) by default.

| | |
|---|---|
| **Version** | 0.4.0 |
| **NoxTLS Version** | 0.4.0 |
| **Language** | C99 |
| **Build** | CMake 3.16+ |

---

## Features

- **SSH-2 client** — Version exchange, RFC 4253 algorithm negotiation, key exchange, rekeying, and session channels with flow control
- **Post-quantum key exchange** — `mlkem768x25519-sha256` (ML-KEM-768, FIPS 203, hybridized with X25519; interoperable with OpenSSH 9.9+, where it is the default since 10.0). Protects recorded sessions against "store now, decrypt later" attacks by a future quantum computer. Also `sntrup761x25519-sha512` (Streamlined NTRU Prime + X25519, OpenSSH 8.5+, also accepted as `sntrup761x25519-sha512@openssh.com`), a lattice KEM from a different design family, for peers that do not have ML-KEM yet. Classical `curve25519-sha256` remains available as a fallback.
- **Strict key exchange** — `kex-strict-c/s-v00@openssh.com` (Terrapin, CVE-2023-48795 mitigation)
- **AES-256-CTR** preferred over AES-128-CTR, with HMAC-SHA2-256
- **Host keys** — `ssh-ed25519` and `rsa-sha2-256`, with TOFU `known_hosts`, pinning, and rejection of a host key change during rekey
- **Authentication** — Ed25519 public key (`-i`, OpenSSH key files) and password
- **Interactive or one-shot** — Connect for a shell or run a single remote command
- **Portable** — Windows (Winsock) and Unix (BSD sockets); transport is pluggable via callbacks
- **Small footprint** — Uses root `noxtls` crypto libraries;

---

## Quick start

### Prerequisites

- **CMake** 3.16 or newer  
- **C99** compiler (MSVC, GCC, Clang)  
- **NoxTLS submodule** — initialize before building:

```bash
git submodule update --init --recursive
```

### Build

From the repository root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

There is also a build script for convenience:

```bash
chmod +x build.sh
./build.sh
```

The `noxssh` executable is produced in `bin/` (or `build/bin/` depending on your generator).

### Debian package

On Debian/Ubuntu you can build a `.deb` package locally:

```bash
chmod +x packaging/debian/build-deb.sh
./packaging/debian/build-deb.sh
```

Packages are written to `dist/debian/` (for example `noxssh_0.4.0_amd64.deb`). Install with:

```bash
sudo dpkg -i dist/debian/noxssh_*_amd64.deb
```

Tagged releases (`v*`) also publish Linux `.deb` assets alongside the tarballs (`noxssh-linux-x86_64-v<version>.deb`, `noxssh-linux-arm64-v<version>.deb`).

### Usage

```text
Usage: noxssh [-h] [-d|-dd|-ddd] [-T] [--batch] [--strict-host-key] [--strict-host-key-checking mode] [--host-key-pin hex] [--known-hosts-file path] [--ed25519-key hex] [-i identity_file] [--connect-retries n] [--connect-timeout ms] [--io-timeout ms] [--server-alive-interval sec] [--server-alive-count-max n] [--rekey-interval sec] [--kex-algorithms list] [-Q kex] [-p port] [-w password] [user@]host [command]
```

| Example | Description |
|--------|-------------|
| `noxssh user@example.com` | Connect to `example.com` as `user` (default port 22) |
| `noxssh -p 2222 user@example.com` | Connect on port 2222 |
| `noxssh user@example.com "uname -a"` | Run a single command and exit |
| `noxssh -d user@example.com` | Basic debug logging |
| `noxssh -ddd user@example.com` | Packet-level debug logging |
| `noxssh -T user@example.com` | Request shell without PTY allocation |
| `noxssh --strict-host-key user@example.com` | Reject unknown host keys (no first-use prompt) |
| `noxssh --strict-host-key-checking accept-new user@example.com` | Auto-trust first-seen host keys, reject changed keys |
| `noxssh --host-key-pin <sha256hex> user@example.com` | Pin server host key fingerprint |
| `noxssh --known-hosts-file ~/.noxssh/known_hosts.custom user@example.com` | Use custom known_hosts path |
| `noxssh --ed25519-key <64hexseed> user@example.com` | Try Ed25519 publickey auth |
| `noxssh -i id_ed25519 user@example.com` | Load Ed25519 key from file (hex seed or unencrypted OpenSSH key) |
| `noxssh --server-alive-interval 30 user@example.com` | Send SSH keepalive every 30s of idle I/O |
| `noxssh --server-alive-interval 30 --server-alive-count-max 3 user@example.com` | Drop dead idle sessions after 3 unanswered keepalives |
| `noxssh --rekey-interval 900 user@example.com` | Trigger transport key re-exchange every 15 minutes |
| `noxssh --kex-algorithms mlkem768x25519-sha256 user@example.com` | Require post-quantum hybrid key exchange (fail if the server lacks it) |
| `noxssh --kex-algorithms sntrup761x25519-sha512 user@example.com` | Streamlined NTRU Prime hybrid (for example with OpenSSH 8.5 - 9.8 servers) |
| `noxssh --kex-algorithms curve25519-sha256 user@example.com` | Classical X25519 only |
| `noxssh -Q kex` | List supported key exchange algorithms |
| `noxssh --batch --connect-retries 3 --connect-timeout 5000 --io-timeout 10000 user@example.com "uptime"` | Non-interactive mode with retries and timeouts |

If `user@` is omitted, the default username is `user`. You are prompted for the password when using password authentication unless `-w` is provided. Use `-T` to disable PTY allocation (like OpenSSH), which is useful for non-interactive/automation scenarios. On connect, `noxssh` prints the server host-key fingerprint and enforces trust via `~/.noxssh/known_hosts` (TOFU prompt by default, configurable with `--strict-host-key-checking yes|no|accept-new|ask`, or strict reject mode via `--strict-host-key`). You can also pin an expected fingerprint with `--host-key-pin`.

When no explicit key is provided, `noxssh` also tries default identity paths (`~/.ssh/id_ed25519`, `~/.ssh/id_ed25519.seed`, `~/.noxssh/id_ed25519.seed`). Encrypted OpenSSH keys are detected but not yet supported.
If key auth is attempted first and rejected, `noxssh` falls back to prompting for password automatically.
In command mode (`noxssh user@host "cmd"`), the process exit code now mirrors the remote `exit-status` when provided by the server.
Use `--batch` to disable all interactive prompts (TOFU/password prompts); unknown hosts or missing credentials fail fast in this mode.
Use `--io-timeout` to bound socket recv/send stalls during handshake/auth/session.
Use `--server-alive-interval` to send periodic SSH keepalive packets (`SSH_MSG_IGNORE`) during idle sessions.
`--server-alive-count-max` controls how many unanswered keepalives are tolerated before disconnect (default: 3).
Use `--rekey-interval` to trigger periodic key re-exchange during long-lived sessions.
Server-initiated `SSH_MSG_KEXINIT` rekey events are also handled during active sessions.
`noxssh` also reads `~/.ssh/config` for `Host`, `HostName`, `User`, `Port`, `IdentityFile`, `UserKnownHostsFile`, `StrictHostKeyChecking`, `BatchMode`, `ConnectTimeout`, `ServerAliveInterval`, `ServerAliveCountMax`, `RekeyInterval`, and `KexAlgorithms` (CLI flags still take precedence).

After the handshake `noxssh` prints the negotiated algorithms, for example:

```text
Key exchange: mlkem768x25519-sha256 (post-quantum hybrid), host key: ssh-ed25519, cipher: aes256-ctr, strict KEX
```

Like OpenSSH 10.1+, it warns when a connection falls back to a key exchange that is not post-quantum.

### Supported algorithms

| Category | Algorithms (preference order) |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `curve25519-sha256@libssh.org` (+ `kex-strict-c-v00@openssh.com`) |
| Host key | `ssh-ed25519`, `rsa-sha2-256` (client); `ssh-ed25519` (server) |
| Cipher | `aes256-ctr`, `aes128-ctr` |
| MAC | `hmac-sha2-256` |
| Compression | `none` |

Algorithm lists can be overridden at build time in `common/noxssh_common_config.h` (`NETNOX_SSH_KEX_ALG_LIST`, `NETNOX_SSH_CIPHER_ALG_LIST`, ...). Only implemented algorithms are offered.

---

## Repository layout

```text
noxssh/
├── client/                 # noxssh CLI application
│   ├── main.c              # CLI, TCP connect, and SSH common integration
│   └── CMakeLists.txt
├── common/                 # Standalone SSH protocol layer used by noxssh
│   ├── noxssh_common.c     # Client protocol (transport, auth, channels)
│   ├── noxssh_common.h
│   ├── noxssh_common_config.h
│   ├── noxssh_kex.c        # Shared key exchange: negotiation, ML-KEM/sntrup761/X25519, hash, key derivation
│   ├── noxssh_kex.h
│   ├── noxssh_sntrup761.c  # Streamlined NTRU Prime sntrup761 KEM (constant time)
│   ├── noxssh_sntrup761.h
│   └── noxssh_server.c     # noxsshd protocol engine (POSIX)
├── server/                 # noxsshd daemon (Linux)
├── tests/                  # CTest unit and loopback tests
├── noxtls/                 # NoxTLS submodule (crypto)
├── bin/                    # Build output (noxssh executable)
├── CMakeLists.txt
├── CODE_STYLE_DOXYGEN.md   # Doxygen comment style for the codebase
└── README.md
```

The SSH protocol API is in `common/noxssh_common.h`. The CLI in `client/main.c` uses it with host TCP sockets and send/recv callbacks.

---

## Protocol library (noxssh_common)

The **noxssh_common** module provides a C API for SSH-2 client behavior without tying you to a specific transport:

- **Transport** — You supply `send` and `recv` callbacks (e.g., over a TCP socket or custom stream).
- **Crypto** — Uses root `noxtls` libraries directly (SHA-2, AES-CTR, X25519, Ed25519, RSA, ML-KEM);
- **Flow** — `netnox_ssh_client_set_kex_algorithms` (optional), `netnox_ssh_client_connect` (version + key exchange), `netnox_ssh_client_authenticate` (public key and/or password), `netnox_ssh_client_open_session`, then `netnox_ssh_client_exec` or send/recv channel data.
- **Introspection** — `netnox_ssh_client_get_kex_algorithm`, `netnox_ssh_client_kex_is_post_quantum`, `netnox_ssh_client_get_cipher`, `netnox_ssh_client_get_host_key_algorithm`, `netnox_ssh_client_kex_is_strict`.
- **Event loops** — check `netnox_ssh_client_has_buffered_data` before waiting for socket readability; data that arrived during a rekey or a window wait is buffered inside the client.

### Build options

| CMake option | Default | Meaning |
|---|---|---|
| `NOXSSH_ENABLE_PQC` | `ON` | Build ML-KEM in NoxTLS and offer `mlkem768x25519-sha256` |
| `NOXSSH_ENABLE_SNTRUP761` | `ON` | Offer `sntrup761x25519-sha512` (built-in sntrup761; needs NoxTLS SHA-512) |
| `NOXSSH_BUILD_SERVER` | `ON` on Linux | Build `noxsshd` (Cygwin/MSYS2 builds are for development only) |
| `NOXSSH_BUILD_TESTS` | `ON` | Build the CTest suite (`test_kex` and `test_sntrup761` everywhere; client/server loopback where the server builds) |

See `common/noxssh_common.h` for function and context documentation.

---

## License and attribution

Dual-licensed under GPL-2.0-or-later or commercial terms from Argenox Technologies LLC.
See `LICENSE.md`, `COPYING.md`, and source file SPDX headers for details.
