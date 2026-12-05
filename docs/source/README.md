The repo root of download: one CMake project, C11 with warnings as errors on every compiler (`/W4 /WX` on MSVC, `-Wall -Wextra -Wpedantic -Werror` elsewhere), that builds the library twice from the same sources: `download`, the shipped static library, and `download_test_hooks`, built only for tests with `DOWNLOAD_TEST_HOOKS` set, which compiles in plain http, failing allocations, a stand-in libcurl and a WinHTTP close point. The shipped library carries none of those symbols, and `shipped_test` links it to prove plain http stays refused. Build and test with `cmake -S . -B build`, `cmake --build build --config Debug` and `ctest --test-dir build --output-on-failure -C Debug`; `-L network` selects the one test that reaches the internet.

<!-- generated: source-children -->
- [CMakeLists.txt](../../CMakeLists.txt) - the project: the C11 settings, the strict warnings, the platform sources and libraries, and the two builds of the library
- [src/](src/) - the library: the shared request, transfer and file logic, and one transport and one file system layer per platform
- [test/](test/) - the tests, the loopback HTTP server and CONNECT proxy they run against, and how each regression test was shown red
<!-- end generated -->
