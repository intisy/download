#ifndef DOWNLOAD_ADDRESS_H
#define DOWNLOAD_ADDRESS_H

#include <stddef.h>

typedef enum host_kind {
    HOST_INVALID,
    HOST_NAME,
    HOST_IPV4,
    HOST_IPV6
} host_kind;

/** A host as the library reads one: its kind, and the address bytes of a literal (4 for IPv4, 16 for IPv6). */
typedef struct host_address {
    host_kind kind;
    unsigned char bytes[16];
} host_address;

/**
 * Reads the length bytes of host as a url writes one: an IPv6 literal in brackets, an IPv4 literal in its standard
 * dotted form, or a name of ASCII letters, digits, hyphens and dots. Anything else is HOST_INVALID, a numeric host in
 * any other form and any byte past ASCII included.
 *
 * @implNote A host whose last label starts with a digit is read as an address and must be the standard dotted form:
 * resolvers read `2130706433`, `0x7f000001`, `0177.0.0.1` and `127.1` as 127.0.0.1, so any other numeric spelling
 * would carry a loopback address past a check that compares text. A byte past ASCII is refused for the same reason:
 * WinHTTP (measured) and a libcurl built with IDN map fullwidth letters, digits and stops onto ASCII before they
 * connect, so a fullwidth localhost or 127.0.0.1 reaches loopback; a caller gives an international name as punycode.
 */
host_address download_read_host(const char *host, size_t length);

/**
 * Whether the host is this machine: the name localhost or one under it, any IPv4 127/8 or 0.0.0.0, and any IPv6
 * loopback, unspecified, or IPv4-mapped or -compatible form of those.
 */
int download_is_loopback(const host_address *host, const char *text, size_t length);

#endif
