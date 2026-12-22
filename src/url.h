#ifndef DOWNLOAD_URL_H
#define DOWNLOAD_URL_H

#include "address.h"
#include "download/fetch.h"
#include "download/origin.h"

#define DOWNLOAD_HOST_LIMIT 256

/** What decides whether two urls are one origin: the scheme, the host as written and as read, and the port. */
typedef struct download_origin {
    char scheme[8];
    char host[DOWNLOAD_HOST_LIMIT];
    host_address address;
    unsigned port;
} download_origin;

/**
 * Reads url's origin; 0 when url is not one the library takes at all: a scheme other than http or https, a blank, a
 * control character or a backslash anywhere, credentials before the host, a host download_read_host refuses (any byte
 * past ASCII among them), or a port
 * outside 1 to 65535. The scheme's own port stands in when the url names none.
 */
int download_url_origin(const char *url, download_origin *origin);

/** Whether url names this machine's loopback, however its host is spelled. */
int download_url_is_loopback(const char *url);

/** Whether url is plain http to localhost, 127.0.0.1 or [::1], which a transport sends straight there, past any proxy. */
int download_url_is_plain_loopback(const char *url);

/**
 * Writes url into shown, of DOWNLOAD_DETAIL_SIZE bytes, as a detail may tell it, and answers shown: without its user
 * part, query and fragment, where a key may sit; `(no url)` for NULL. Of a url the library does not take, everything
 * between its scheme and its last `@` is left out, and everything after the scheme when that `@` may sit in a query,
 * since where the user part ends cannot be known.
 */
const char *download_show_url(const char *url, char *shown);

/**
 * Whether request may take url, as its first (from NULL) or after a redirect from `from`: one download_may_request
 * allows, and after a redirect one the request's hop check, when it has one, allows too. A loopback url is never taken
 * through a named proxy, which WinHTTP would go around, and never after a redirect from a host that is not loopback; a
 * plain http one never after a redirect from https.
 *
 * @implNote Loopback is judged by how the host is written, never by what it resolves to: a name that resolves to
 * 127.0.0.1, as any public DNS name may, is followed. So a redirect cannot name this machine by its address or as
 * localhost, but a remote server can still lead the client to a local service through such a name.
 */
int download_may_follow(const download_request *request, const char *from, const char *url);

#endif
