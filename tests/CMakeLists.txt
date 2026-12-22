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
endif()
