# Key exchange unit tests run on every platform.
add_executable(test_kex
    test_kex.c
)
target_include_directories(test_kex
    PRIVATE
        ${CMAKE_SOURCE_DIR}/common
)
target_link_libraries(test_kex
    PRIVATE
        netnox_ssh
)
add_test(NAME kex COMMAND test_kex)

if(NOXSSH_ENABLE_SNTRUP761)
    # sntrup761 internals (includes the implementation directly).
    add_executable(test_sntrup761
        test_sntrup761.c
    )
    target_include_directories(test_sntrup761
        PRIVATE
            ${CMAKE_SOURCE_DIR}/common
    )
    target_link_libraries(test_sntrup761
        PRIVATE
            netnox_ssh
    )
    add_test(NAME sntrup761 COMMAND test_sntrup761)
endif()

if(NOXSSH_BUILD_SERVER)
add_executable(test_server_init
    test_server_init.c
)
target_include_directories(test_server_init
    PRIVATE
        ${CMAKE_SOURCE_DIR}/common
)
target_link_libraries(test_server_init
    PRIVATE
        netnox_ssh
)
add_test(NAME server_init COMMAND test_server_init)

# Client <-> server over a socketpair: negotiation, strict KEX, auth, exec.
add_executable(test_loopback
    test_loopback.c
)
target_include_directories(test_loopback
    PRIVATE
        ${CMAKE_SOURCE_DIR}/common
)
target_link_libraries(test_loopback
    PRIVATE
        netnox_ssh
)
add_test(NAME loopback_default
         COMMAND test_loopback "${NOXSSH_TEST_DEFAULT_KEX}" "${NOXSSH_TEST_DEFAULT_KEX}" "${NOXSSH_TEST_EXPECT_KEX}")
add_test(NAME loopback_curve25519
         COMMAND test_loopback "curve25519-sha256" "${NOXSSH_TEST_DEFAULT_KEX}" "curve25519-sha256")
if(NOXSSH_ENABLE_PQC)
    add_test(NAME loopback_pq_only_server
             COMMAND test_loopback "mlkem768x25519-sha256" "mlkem768x25519-sha256" "mlkem768x25519-sha256")
    add_test(NAME loopback_pq_only_server_rejects_classical
             COMMAND test_loopback "curve25519-sha256" "mlkem768x25519-sha256" "FAIL")
endif()
if(NOXSSH_ENABLE_SNTRUP761)
    # SHA-512 exchange hash: 64-byte session identifier signed by userauth.
    add_test(NAME loopback_sntrup761
             COMMAND test_loopback "sntrup761x25519-sha512" "${NOXSSH_TEST_DEFAULT_KEX},sntrup761x25519-sha512" "sntrup761x25519-sha512")
    add_test(NAME loopback_sntrup761_openssh_alias
             COMMAND test_loopback "sntrup761x25519-sha512@openssh.com" "sntrup761x25519-sha512@openssh.com" "sntrup761x25519-sha512")
    add_test(NAME loopback_sntrup761_only_server_rejects_classical
             COMMAND test_loopback "curve25519-sha256" "sntrup761x25519-sha512" "FAIL")
endif()
endif()
