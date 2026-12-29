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

download_test(proxy_test download http_fixture.c)

download_test(plain_proxy_test download_test_hooks http_fixture.c)

download_test(environment_proxy_test download_test_hooks http_fixture.c)
download_give_fake_curl(environment_proxy_test)

if(NOT WIN32)
    download_test(open_files_test download_test_hooks http_fixture.c scratch.c)
    target_compile_definitions(open_files_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")
endif()

if(WIN32)
    download_test(system_proxy_test download_test_hooks http_fixture.c)
endif()

download_test(memory_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(memory_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(overwrite_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(overwrite_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(file_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(file_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(store_test download_test_hooks http_fixture.c scratch.c)
target_compile_definitions(store_test PRIVATE DOWNLOAD_TEST_SCRATCH="${CMAKE_CURRENT_BINARY_DIR}")

download_test(network_test download http_fixture.c)
set_tests_properties(network_test PROPERTIES LABELS network)
