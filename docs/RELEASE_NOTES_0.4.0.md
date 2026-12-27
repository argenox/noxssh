# NoxSSH 0.4.0

**NoxTLS version:** 0.4.0
**Release type:** Feature, security and interoperability release

## Summary

NoxSSH 0.4.0 moves to NoxTLS 0.4.0 and adds post-quantum hybrid key exchange
(`mlkem768x25519-sha256`) to the client and to `noxsshd`, on by default and
interoperable with OpenSSH 9.9+, plus `sntrup761x25519-sha512` (Streamlined
NTRU Prime) for OpenSSH 8.5+ peers. It adds strict key exchange (Terrapin
mitigation), AES-256-CTR, real RFC 4253 algorithm negotiation, and fixes
several bugs that stopped sessions with OpenSSH servers from completing.

## New features

### Post-quantum key exchange
- `mlkem768x25519-sha256` (draft-ietf-sshm-mlkem-hybrid-kex): ML-KEM-768
  (FIPS 203) hybridized with X25519, K = SHA-256(K_PQ || K_CL). Preferred by
  default in the client and server; `curve25519-sha256` remains as fallback.
- `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com`
  (draft-ietf-sshm-ntruprime-ssh): sntrup761 hybridized with X25519, SHA-512
  exchange hash (64-byte session identifier), K = SHA-512(K_PQ || K_CL).
  NoxTLS has no sntrup761, so NoxSSH carries its own constant-time
  implementation of the round 3 scheme (`common/noxssh_sntrup761.c`), using
  NoxTLS for SHA-512 and its AES-256 DRBG. CMake option
  `NOXSSH_ENABLE_SNTRUP761` (default `ON`).
- The client prints the negotiated algorithms and warns, like OpenSSH 10.1+,
  when a connection is not post-quantum.
- `noxssh --kex-algorithms list`, `KexAlgorithms` in `~/.ssh/config`,
  `noxssh -Q kex`; `noxsshd --kex-algorithms list` (for example
  `mlkem768x25519-sha256` to accept post-quantum clients only).
- Library API: `netnox_ssh_client_set_kex_algorithms`,
  `netnox_ssh_client_get_kex_algorithm`, `netnox_ssh_client_kex_is_post_quantum`,
  `netnox_ssh_client_get_cipher`, `netnox_ssh_client_get_host_key_algorithm`,
  `netnox_ssh_client_kex_is_strict`, `netnox_ssh_server_set_kex_algorithms`.
- CMake option `NOXSSH_ENABLE_PQC` (default `ON`) enables NoxTLS ML-KEM.

### Transport
- Strict KEX (`kex-strict-c/s-v00@openssh.com`, CVE-2023-48795): sequence
  numbers restart after NEWKEYS and the initial exchange rejects stray messages.
- `aes256-ctr` (preferred) alongside `aes128-ctr`, client and server.
- Algorithm negotiation per RFC 4253 section 7.1 for every category. The
  client no longer advertises algorithms it does not implement
  (`diffie-hellman-group14-sha256`, `chacha20-poly1305@openssh.com`,
  `hmac-sha1`); `ssh-rsa` (SHA-1) is no longer offered by default.
- RSA host keys (`rsa-sha2-256`) now work: the client previously required
  `ssh-ed25519`. The signature algorithm must match the negotiated one.

## Fixes

- Rekey: the client overwrote the session identifier with each new exchange
  hash, so keys derived after a rekey did not match the server's. Per RFC 4253
  section 7.2 the session identifier is now the first exchange hash for the
  whole connection, and rekeys interoperate with OpenSSH. A rekey that presents
  a different host key is refused.
- After authentication the client sent `SERVICE_REQUEST("ssh-connection")`,
  which OpenSSH rejects, so sessions never started against OpenSSH servers.
- The client never sent `CHANNEL_WINDOW_ADJUST`, so output stopped after
  64 KiB; it now manages both channel windows and honours the peer's window.
- Command mode returned 0 when `exit-status` followed `CHANNEL_EOF`; the
  client now reads until `CHANNEL_CLOSE` (and answers with its own CLOSE).
- Channel data larger than the caller's buffer was truncated; the client now
  advertises a matching maximum packet size and buffers any remainder.
- Channel data arriving during a client-initiated rekey is no longer dropped.
- Global and channel requests that want a reply (OpenSSH keepalives) now get
  `REQUEST_FAILURE` / `CHANNEL_FAILURE`; `SSH_MSG_DISCONNECT` ends the session.
- Constant-time MAC comparison in the client; key material, shared secrets and
  passwords are wiped with `noxtls_secure_zero` when no longer needed.
- noxssh and noxsshd now identify as `SSH-2.0-noxssh_<version>` /
  `SSH-2.0-noxsshd_<version>`.

## NoxTLS 0.4.0 port

- Submodule moved to the `v0.4.0` tag. noxssh consumes NoxTLS 0.4.0's exported
  build configuration (`noxtls_build_config.h`), so the NoxTLS headers compile
  with the library's feature switches and context layouts instead of the
  hand-written `NOXTLS_FEATURE_AES*` defines.

## Tests

- `test_kex` (all platforms): negotiation, both key exchange methods,
  wrong-length and corrupted-ciphertext handling, and exchange hash / key
  derivation vectors computed independently.
- `test_sntrup761` (all platforms): exhaustive modular reduction, the
  constant-time sorting network, encoding lengths and round trips, both
  polynomial inversions checked by multiplication, short-polynomial weight,
  and KEM round trips with implicit rejection.
- `test_loopback` (POSIX): client and server over a socketpair for ML-KEM,
  sntrup761 (both names), classical and post-quantum-only configurations,
  including strict KEX, publickey auth, exec output and exit status.
- sntrup761x25519 interoperates with OpenSSH 10.3 in both directions
  (noxssh with OpenSSH sshd, OpenSSH ssh with the NoxSSH server), including
  repeated handshakes and mid-session rekeys.
- `scripts/ci_smoke_sshd.sh` checks post-quantum and classical noxssh sessions,
  the remote exit status, and OpenSSH post-quantum interop when the runner's
  OpenSSH supports it.

## Known limitations

- `noxsshd` still closes the connection at the 256 MiB rekey limit rather than
  rekeying in-session.
- `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` are not implemented.
- sntrup761 has no official known-answer test in the suite; its correctness
  is established by the internal algebraic checks and OpenSSH interop.
