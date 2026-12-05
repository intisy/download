#ifndef DOWNLOAD_HOOKS_H
#define DOWNLOAD_HOOKS_H

/**
 * @file
 * Test hooks, defined only when DOWNLOAD_TEST_HOOKS is set, which only the download_test_hooks library does: the shipped
 * library carries none of these symbols, so it refuses http: always and can fail no allocation on purpose.
 */

#include <stdint.h>

/** Lets the transport take plain http: urls, which only a loopback test fixture serves, since it carries no TLS. */
void download_allow_plain_http(int allowed);

/** Makes the given allocation from now fail, 1 being the next; 0 disarms. Resets the attempt count either way. */
void download_fail_allocation_at(uint64_t attempt);

uint64_t download_allocation_attempts(void);

#if defined(_WIN32)
/**
 * Closes each request's handle as the deadline would, at point: DOWNLOAD_CLOSE_AFTER_RECEIVE once the answer's head
 * arrived and before it is read, DOWNLOAD_CLOSE_AFTER_EXCHANGE once the answer is settled; 0 never.
 */
void download_windows_close_at(int point);

#define DOWNLOAD_CLOSE_AFTER_RECEIVE 1
#define DOWNLOAD_CLOSE_AFTER_EXCHANGE 2
#else
/** Forgets any loaded libcurl and makes the next fetch open library_name instead of the platform's own; NULL restores it. */
void download_curl_use_library(const char *library_name);
#endif

#endif
