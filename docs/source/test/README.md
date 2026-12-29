The tests. Every rule of the design is a test against `http_fixture.c`, a loopback HTTP/1.1 server on its own thread that answers routes (whole, cut short, stalled, dripped byte by byte, or chunked with pauses for a server-sent event stream) and doubles as a CONNECT proxy that refuses, records its tunnel, demands credentials, or relays to a real host. The server takes one connection at a time and notices a client that has gone, so a test that stops early never leaves the next one waiting. Each regression test was first shown red by putting its defect back into the one source file that prevents it, watching the test fail, and restoring that file; the runs are recorded in the commit that added the tests. `network_test` alone reaches the internet and carries the `network` label.

<!-- generated: source-children -->
- [CMakeLists.txt](../../../test/CMakeLists.txt) - one executable per test, which library each links (the shipped one or the test-hooks one), and the stand-in libcurl
- [allocation_failure.h](../../../test/allocation_failure.h) - when a loop that fails each allocation in turn is over, and that it tried every one
- [answer_head_test.c](../../../test/answer_head_test.c) - every header with its repeats and its own bytes, the limit of a head, and a redirect that is the answer
- [certificate_test.c](../../../test/certificate_test.c) - a certificate of an unknown issuer, out of date, of another name, and a good one, from local servers and with nothing installed
- [check.h](../../../test/check.h) - the CHECK macro and the summary each test ends with
- [environment_proxy_test.c](../../../test/environment_proxy_test.c) - the proxy variables: one table of names, values and NO_PROXY entries for both stacks, and no password told or left in freed memory
- [environment_support.h](../../../test/environment_support.h) - setting and clearing the proxy variables of the test's own process
- [fake_curl.c](../../../test/fake_curl.c) - a stand-in libcurl that reports a stopped transfer as macOS does, any version a test names, and localhost resolved elsewhere
- [file_test.c](../../../test/file_test.c) - the file path: the pinned hash, the partial file never left, the destination kept on every failure
- [http_fixture.c](../../../test/http_fixture.c) - the loopback server and CONNECT proxy
- [http_fixture.h](../../../test/http_fixture.h) - the routes and proxy modes a test describes
- [kept_session_module.c](../../../test/kept_session_module.c) - a DLL with its own copy of the library, for the test below
- [kept_session_test.c](../../../test/kept_session_test.c) - on Windows, the handles of a process counted over many requests, 1000 loads of a DLL, two copies, threads and a kept session refused at first
- [lateness.h](../../../test/lateness.h) - how late this PC wakes a thread, and the repeat of a test that checks a time and failed then; any other test runs once
- [memory_test.c](../../../test/memory_test.c) - every allocation a fetch makes, failed one at a time, answers OUT_OF_MEMORY carrying nothing; a declared length reserves no more than a step
- [network_test.c](../../../test/network_test.c) - a pinned file fetched over the real stack, directly and through a relayed tunnel
- [open_files_test.c](../../../test/open_files_test.c) - on Linux and macOS, a process with too few files free is told its limit, before libcurl was loaded and after
- [openssl_program.c](../../../test/openssl_program.c) - running the openssl program, which makes that test's certificates and serves them
- [openssl_program.h](../../../test/openssl_program.h) - starting, awaiting and ending it
- [origin_test.c](../../../test/origin_test.c) - the public origin reader through its header alone: the text of an origin, a refused url, one that does not fit, and two urls compared
- [overwrite_test.c](../../../test/overwrite_test.c) - every place of a request and an answer holding a secret in turn, and no block freed with it
- [plain_proxy_test.c](../../../test/plain_proxy_test.c) - the plain http hook through a named proxy: carried with it on, refused unsent with it off
- [proxy_test.c](../../../test/proxy_test.c) - the tunnel the proxy cannot read, a refused tunnel, credentials, and every proxy that is refused
- [request_support.h](../../../test/request_support.h) - building a request and an empty answer
- [request_test.c](../../../test/request_test.c) - the url rules both stacks share: origins, loopback, and what a proxied request may follow
- [scratch.c](../../../test/scratch.c) - the scratch folders the file and store tests write into
- [scratch.h](../../../test/scratch.h) - those scratch helpers
- [sha256_test.c](../../../test/sha256_test.c) - SHA-256 against the FIPS vectors
- [shipped_hook_probe.c](../../../test/shipped_hook_probe.c) - a call to a test hook, linked against the shipped library to prove it carries none
- [shipped_test.c](../../../test/shipped_test.c) - the shipped library taking plain http to the three loopback hosts and a listed private address, past any proxy, refusing it elsewhere, and telling no secret of a url
- [silent_lookup_test.c](../../../test/silent_lookup_test.c) - on Linux, a stop and a deadline that end a request while its name is still looked up
- [store_test.c](../../../test/store_test.c) - two processes fetching one hash download it once, and a store file holding other bytes is removed
- [stream_test.c](../../../test/stream_test.c) - chunks as they arrive, a stop from the sink and from a token, the idle cut, and the limit on a stream
- [system_proxy_test.c](../../../test/system_proxy_test.c) - on Windows, a system proxy's refusal of the tunnel answered as a refusal, not the target's status, plain http sent past it, and the Windows sign-in handed to it alone
- [thread_support.h](../../../test/thread_support.h) - starting and joining a thread on both platforms
- [transport_test.c](../../../test/transport_test.c) - the transport rules lifted from naula: validators, statuses, deadlines, redirects, writes, headers; on Windows localhost reached without a wait
<!-- end generated -->
