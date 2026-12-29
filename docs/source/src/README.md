The library's sources. A request is checked in `request.c` before anything is sent, its url and hosts read by `url.c` and `address.c`, then `transfer.c` takes it to its full shape and owns everything the two stacks share: the asked headers, the validators, the byte limit, the running hash, and settling the answer from why the transfer ended. Each public way of taking an answer is a consumer of that transfer (memory and stream in `fetch.c`, the partial file in `file.c`), so the stacks never know which one they feed. `transport_windows.c` and `transport_curl.c` are the only files that know a stack; each follows redirects by hand, so the origin rules are the library's and not the stack's, and WinHTTP runs asynchronously so its transfer thread alone opens, uses and closes each handle. `file_system_*.c` hold the few file operations the file path and the store need, on UTF-8 paths. Lifted from naula af1c702: `transport_windows.c`, `transport_curl.c`, `sha256.c`, the sink that became `transfer.c`, and `request.c`'s checks; from `spisor/library`: `file.c`'s partial file and pinned hash.

<!-- generated: source-children -->
- [address.c](../../../src/address.c) - reading a host as a name or a literal address, IPv6 included, and every form of loopback
- [address.h](../../../src/address.h) - the host kinds and the loopback rule
- [cancel.c](../../../src/cancel.c) - the cancellation token: a stop from any thread, and the action a running transfer registers to be stopped
- [cancel_internal.h](../../../src/cancel_internal.h) - claiming a token for one transfer and setting what a stop does to it
- [certificate.c](../../../src/certificate.c) - what an answer says of a certificate the system refused: its faults, and what to do about them
- [certificate.h](../../../src/certificate.h) - that refusal, which both stacks word through it
- [fetch.c](../../../src/fetch.c) - the common run of a transfer with its token claimed, and the memory and stream consumers
- [file.c](../../../src/file.c) - the file path: the partial file, the hash check, the rename into place, and hashing a stored file
- [file_internal.h](../../../src/file_internal.h) - hashing a file, shared by the file path and the store
- [file_system.h](../../../src/file_system.h) - the file operations and the per-file lock the file path and the store need
- [file_system_posix.c](../../../src/file_system_posix.c) - those operations on POSIX, the lock an flock so two threads exclude each other
- [file_system_windows.c](../../../src/file_system_windows.c) - those operations on Windows over UTF-16 paths, the lock a LockFileEx
- [headers.c](../../../src/headers.c) - the headers of an answer kept in the order they came until its consumer has heard them
- [headers.h](../../../src/headers.h) - that list, and which headers HTTP allows
- [hooks.h](../../../src/hooks.h) - the test hooks, compiled only into the test build of the library
- [kept_session_windows.c](../../../src/kept_session_windows.c) - the one WinHTTP session a process keeps open, so its requests leave no handle behind
- [kept_session_windows.h](../../../src/kept_session_windows.h) - keeping it, asked before every request
- [memory.c](../../../src/memory.c) - the one allocator, which overwrites each block before it frees it, and which the test build can make fail at any allocation
- [memory_internal.h](../../../src/memory_internal.h) - the allocator, and the overwrite of what stands outside its blocks
- [proxy.c](../../../src/proxy.c) - which proxy a hop takes: the request's, the one the variables name by libcurl's rules, the system's or none, and what a refused one is told
- [proxy.h](../../../src/proxy.h) - that choice, and the refusals both stacks word through it
- [request.c](../../../src/request.c) - the checks a request passes before anything is sent, the proxy form, origins and loopback
- [request.h](../../../src/request.h) - those checks and the url helpers both stacks use
- [sha256.c](../../../src/sha256.c) - SHA-256, lifted from naula
- [store.c](../../../src/store.c) - the verified store: lookup by hash, the per-hash lock, and fetching under it
- [text.c](../../../src/text.c) - case folding of A to Z only
- [text.h](../../../src/text.h) - the folding the hosts and header names are compared with
- [transfer.c](../../../src/transfer.c) - what both stacks share: headers by name, validators, the limit, the hash, and settling the answer
- [transfer.h](../../../src/transfer.h) - the transfer, its consumers and the stops that end it early
- [transport.h](../../../src/transport.h) - the one function each stack defines, and the common run
- [transport_curl.c](../../../src/transport_curl.c) - libcurl loaded at run time: the hops, the tunnel, and the idle deadline and token polled in its progress callback
- [transport_windows.c](../../../src/transport_windows.c) - WinHTTP: the hops, the tunnel, and the deadline, idle and token timers that close the request handle
- [url.c](../../../src/url.c) - a url's origin, whether two urls share one, and which url a request may take first or after a redirect
- [url.h](../../../src/url.h) - the origin and the rules for what a request may reach, beside the public `download/origin.h`
<!-- end generated -->
