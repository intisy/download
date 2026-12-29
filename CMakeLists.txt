cmake_minimum_required(VERSION 3.19)
project(download C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(download_is_top_level ON)
else()
    set(download_is_top_level OFF)
endif()
option(DOWNLOAD_TESTS "Build download's tests" ${download_is_top_level})
option(DOWNLOAD_TEST_HOOKS_LIBRARY "Define download_test_hooks for a consumer's tests, without download's own" OFF)

function(download_strict_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /utf-8 /D_CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

if(WIN32)
    set(download_platform_sources src/transport_windows.c src/kept_session_windows.c src/file_system_windows.c)
    set(download_platform_libraries Winhttp Shlwapi Crypt32 Bcrypt)
else()
    find_package(Threads REQUIRED)
    set(download_platform_sources src/transport_curl.c src/file_system_posix.c)
    set(download_platform_libraries ${CMAKE_DL_LIBS} Threads::Threads)
endif()
set(download_sources src/memory.c src/sha256.c src/text.c src/address.c src/url.c src/cancel.c src/request.c
    src/proxy.c src/certificate.c src/transfer.c src/fetch.c src/headers.c src/file.c src/store.c ${download_platform_sources})

function(download_library name)
    target_include_directories(${name} PUBLIC include PRIVATE src)
    target_link_libraries(${name} PUBLIC ${download_platform_libraries})
    set_target_properties(${name} PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
    download_strict_warnings(${name})
endfunction()

add_library(download STATIC ${download_sources})
download_library(download)

include(GNUInstallDirs)
install(TARGETS download ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/download DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# The same sources with the test hooks compiled in: plain http, failing allocations, a stand-in libcurl, a fixed partial
# name. Defined only for tests, download's own or a consumer's, so no other build can link it in place of the shipped
# library.
if(DOWNLOAD_TESTS OR DOWNLOAD_TEST_HOOKS_LIBRARY)
    add_library(download_test_hooks STATIC EXCLUDE_FROM_ALL ${download_sources})
    download_library(download_test_hooks)
    target_compile_definitions(download_test_hooks PUBLIC DOWNLOAD_TEST_HOOKS)
endif()
if(DOWNLOAD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
