function(download_test name library)
    add_executable(${name} ${name}.c ${ARGN})
    target_link_libraries(${name} PRIVATE ${library})
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    if(WIN32)
        target_link_libraries(${name} PRIVATE ws2_32)
    else()
        target_link_libraries(${name} PRIVATE Threads::Threads)
    endif()
    download_strict_warnings(${name})
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 180)
endfunction()

download_test(sha256_test download)

download_test(shipped_test download http_fixture.c)

# Links a call to a test hook against the shipped library, which must fail on that very symbol: a shipped library
# carrying the hooks would link, and this test would fail.
add_executable(shipped_hook_probe EXCLUDE_FROM_ALL shipped_hook_probe.c)
target_link_libraries(shipped_hook_probe PRIVATE download)
add_test(NAME shipped_carries_no_test_hook
    COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target shipped_hook_probe --config $<CONFIG>)
set_tests_properties(shipped_carries_no_test_hook PROPERTIES PASS_REGULAR_EXPRESSION "download_allow_plain_http"
    TIMEOUT 300)

download_test(request_test download)

download_test(origin_test download)

download_test(transport_test download_test_hooks http_fixture.c)
if(NOT WIN32)
    add_library(fake_curl MODULE fake_curl.c)
endif()

function(download_give_fake_curl name)
    if(NOT WIN32)
        add_dependencies(${name} fake_curl)
        target_compile_definitions(${name} PRIVATE DOWNLOAD_FAKE_CURL="$<TARGET_FILE:fake_curl>")
    endif()
endfunction()

download_give_fake_curl(transport_test)

download_test(stream_test download_test_hooks http_fixture.c)

download_test(answer_head_test download_test_hooks http_fixture.c)
download_give_fake_curl(answer_head_test)

download_test(bare_request_test download http_fixture.c)

download_test(proxy_test download http_fixture.c)

download_test(proxy_fault_test download_test_hooks http_fixture.c)

download_test(plain_proxy_test download_test_hooks http_fixture.c)

download_test(environment_proxy_test download_test_hooks http_fixture.c)
download_give_fake_curl(environment_proxy_test)

if(NOT WIN32)
    download_test(open_files_test download_test_hooks http_fixture.c scratch.c)
    target_compile_definitions(open_files_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")
endif()

if(NOT WIN32 AND NOT APPLE)
    download_test(silent_lookup_test download_test_hooks http_fixture.c)
    set_target_properties(silent_lookup_test PROPERTIES ENABLE_EXPORTS ON)
endif()

if(WIN32 AND CMAKE_SYSTEM_PROCESSOR STREQUAL "AMD64")
    download_test(pending_lookup_test download_test_hooks http_fixture.c)
endif()

if(WIN32)
    download_test(system_proxy_test download_test_hooks http_fixture.c)

    function(download_module name library)
        add_library(${name} MODULE kept_session_module.c)
        target_link_libraries(${name} PRIVATE ${library})
        target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
        download_strict_warnings(${name})
    endfunction()
    download_module(kept_session_shipped download)
    download_module(kept_session_hooked download_test_hooks)

    add_executable(kept_session_test kept_session_test.c http_fixture.c)
    target_include_directories(kept_session_test PRIVATE ${PROJECT_SOURCE_DIR}/include)
    target_link_libraries(kept_session_test PRIVATE ws2_32)
    target_compile_definitions(kept_session_test PRIVATE
        MODULE_AS_SHIPPED="$<TARGET_FILE:kept_session_shipped>" MODULE_WITH_HOOKS="$<TARGET_FILE:kept_session_hooked>")
    add_dependencies(kept_session_test kept_session_shipped kept_session_hooked)
    download_strict_warnings(kept_session_test)
    foreach(case requests reloads copies threads refused)
        add_test(NAME kept_session_${case} COMMAND kept_session_test ${case})
        set_tests_properties(kept_session_${case} PROPERTIES TIMEOUT 180)
    endforeach()
endif()

download_test(memory_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(memory_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(overwrite_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(overwrite_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(file_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(file_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(store_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(store_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

find_program(DOWNLOAD_OPENSSL openssl)
if(DOWNLOAD_OPENSSL)
    download_test(certificate_test download http_fixture.c openssl_program.c scratch.c)
    set_target_properties(certificate_test PROPERTIES ENABLE_EXPORTS ON)
    target_compile_definitions(certificate_test PRIVATE DOWNLOAD_TEST_OPENSSL="${DOWNLOAD_OPENSSL}"
        DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")
else()
    message(WARNING "certificate_test is left out: it makes its certificates with the openssl program, which is missing")
endif()

download_test(network_test download http_fixture.c)
set_tests_properties(network_test PROPERTIES LABELS network)
