#ifndef DOWNLOAD_HOOKS_H
#define DOWNLOAD_HOOKS_H

/**
 * @file
 * Test hooks, defined only when DOWNLOAD_TEST_HOOKS is set, which only the download_test_hooks library does: the shipped
 * library carries none of these symbols, so it takes http: to loopback alone and can fail no allocation on purpose.
 */

#include <stddef.h>
#include <stdint.h>

/**
 * Lets the transport take plain http: urls to any host, where the shipped library takes them to loopback alone, directly
 * and through a named proxy, so a test can carry a request through a proxy fixture to a server it can answer without
 * TLS. A loopback host is still never reached through a proxy.
 */
void download_allow_plain_http(int allowed);

/** Makes the given allocation from now fail, 1 being the next; 0 disarms. Starts the two counts below anew either way. */
void download_fail_allocation_at(uint64_t attempt);

uint64_t download_allocation_attempts(void);

/** The most bytes any one allocation asked for. */
size_t download_largest_allocation(void);

/**
 * From now on looks into every block the library releases, as it is freed, for `text`, in UTF-8 and in wide characters.
 * The text, of at most 64 characters, stays the caller's; NULL ends it. Resets the count either way.
 */
void download_watch_for(const char *text);

/** How many blocks were freed while they still held the watched text. */
uint64_t download_released_with_text(void);

/** Names every partial file `<destination's folder>.download-<suffix>.partial`, so a test can plant a link there; NULL restores it. */
void download_use_partial_suffix(const char *suffix);

#if defined(_WIN32)
/**
 * Closes each request's handle as the deadline would, at point: DOWNLOAD_CLOSE_AFTER_RECEIVE once the answer's head
 * arrived and before it is read, DOWNLOAD_CLOSE_AFTER_EXCHANGE once the answer is settled; 0 never.
 */
void download_windows_close_at(int point);

/**
 * Wakes the thread whose wait for the server ran out only once what it waited for has come, as a loaded PC may, or after
 * a minute; 0 wakes it at once.
 */
void download_windows_wake_late(int late);

#define DOWNLOAD_CLOSE_AFTER_RECEIVE 1
#define DOWNLOAD_CLOSE_AFTER_EXCHANGE 2

#include <wchar.h>

/** Makes the session kept for the whole process fail to open `count` times. */
void download_windows_refuse_kept_session(int count);

/** Makes WinHTTP seem to refuse to go over to IPv4 early, as an older Windows does; 0 restores it. */
void download_windows_refuse_fast_fallback(int refused);

/**
 * Makes WinHTTP seem to refuse the first `count` forms a header is taken and handed out in: 1 the header's own bytes,
 * as an older Windows, 2 text as well when handed out; 0 restores it.
 */
void download_windows_refuse_header_forms(int count);

/** Has the library take `code_page` for the one WinHTTP reads and writes headers in; 0 restores the machine's own. */
void download_windows_write_in_code_page(unsigned code_page);

/**
 * Makes WinHTTP seem to refuse the first `count` options that withhold the Windows user's sign-in, as an older Windows
 * may refuse the first; 0 restores them.
 */
void download_windows_refuse_sign_in_options(int count);

/**
 * Stands in for the proxy the system's settings would name, for a request that names none: host_and_port, as WinHTTP
 * reads a named proxy, and the bypass list beside it, NULL for none; host_and_port NULL restores the system's own.
 */
void download_windows_use_system_proxy(const wchar_t *host_and_port, const wchar_t *bypass);

/**
 * Has WinHTTP look up `name` in place of every url's own host, so a test's listener on this machine is reached under a
 * name no rule reads as this machine; NULL restores it.
 */
void download_windows_resolve_as(const wchar_t *name);
#else
/** Forgets any loaded libcurl and makes the next fetch open library_name instead of the platform's own; NULL restores it. */
void download_curl_use_library(const char *library_name);
#endif

#endif
