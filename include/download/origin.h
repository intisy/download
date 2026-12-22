#ifndef DOWNLOAD_ORIGIN_H
#define DOWNLOAD_ORIGIN_H

/**
 * @file
 * A url's origin as the library reads it, for a caller deciding what a url may reach before it sends anything: the
 * same reading a transfer gives `authorization` and `secret_header_lines`, so the caller and the transfer can never take
 * one url two ways.
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most bytes download_origin_text writes: `https://`, a host of 255 bytes, `:65535` and the NUL. */
#define DOWNLOAD_ORIGIN_TEXT_SIZE 270

/**
 * Whether two urls are one origin: the same scheme, the same host with A to Z folded and nothing else (a literal
 * address compared by its bytes, so `[::1]` and `[0:0:0:0:0:0:0:1]` are one), and the same port, the scheme's own
 * standing in for one a url does not name. A url the library takes as none (see download_origin_text) shares no
 * origin with anything.
 */
int download_same_origin(const char *first, const char *other);

/**
 * Whether `url` names this machine, however its host is spelled: `localhost` or a name under it, any address of 127/8,
 * `0.0.0.0`, and every IPv6 form of loopback, unspecified or IPv4-mapped 127/8. No request to one goes through a named
 * proxy.
 */
int download_is_loopback_url(const char *url);

/**
 * Whether `url` names, by any scheme and in any spelling, an address where a cloud machine hands its own credentials to
 * whoever asks: 169.254.169.254, 169.254.170.2, fd00:ec2::254 and fd20:ce::254. No request takes one, listed or not,
 * and none goes through a proxy there.
 */
int download_is_metadata_url(const char *url);

/**
 * Whether `url` is plain http to an address of the private network, so everything a request there sends and reads, a
 * key included, can be read by other devices in that network: IPv4 10/8, 172.16/12, 192.168/16 and link-local
 * 169.254/16, IPv6 fc00::/7 and link-local fe80::/10, but for download_is_metadata_url's. A request takes one only when its caller says the user listed it
 * (`user_listed` in fetch.h).
 *
 * @implNote The host must be written as the address: a name, such as `nas.local`, can resolve to any machine, and an
 * IPv4-mapped form is no spelling a user has a reason to write, so both are plain http to nowhere. An IPv6 zone is no
 * host the library reads, so a link-local address is reached only where the system needs none.
 */
int download_travels_in_clear(const char *url);

/**
 * Whether a request naming no proxy may take `url`, whoever named it: an https url, or a plain http one whose host is
 * `localhost`, `127.0.0.1` or `[::1]`, and none download_is_metadata_url names. A caller keeping a list of what may be
 * reached asks this of each entry, so it keeps none that a request then refuses. NULL is taken by no request.
 *
 * @implNote Those three hosts are compared as an origin's host is, so `LOCALHOST` and `[0:0:0:0:0:0:0:1]` count, and no
 * other loopback does: not `localhost.`, `x.localhost`, `127.0.0.2`, `0.0.0.0` or `[::ffff:127.0.0.1]`. Plain http
 * carries a key in clear text, so what it may reach is named; where loopback is refused instead, it is by every
 * spelling.
 */
int download_may_request(const char *url);

/**
 * Writes `url`'s origin into `text` of `size` bytes as `scheme://host:port`, the host as the url writes it and the port
 * always named. Answers 1; or 0, with `text` empty when `size` is above 0, for a url the library takes as none (a
 * scheme other than http or https; a blank, a control character or a backslash anywhere; credentials before the host;
 * a host that is neither a name of letters, digits, hyphens and dots nor a literal address in its standard form; a
 * port outside 1 to 65535) and for an origin that does not fit in `size` bytes.
 */
int download_origin_text(const char *url, char *text, size_t size);

#ifdef __cplusplus
}
#endif

#endif
