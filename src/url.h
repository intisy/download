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

/** Whether a transport sends url straight to its host, past any proxy: plain http to this machine or its network. */
int download_goes_direct(const char *url);

/**
 * Whether the connected address may carry a request to url, which goes direct: the very address the url writes, or any
 * loopback one for `localhost`.
 */
int download_is_address_of(const char *url, const host_address *connected);

/** The most bytes of a url a detail tells, its NUL included. */
#define DOWNLOAD_SHOWN_URL_SIZE 1024

/**
 * Writes url into shown, of DOWNLOAD_SHOWN_URL_SIZE bytes, as a detail may tell it, and answers shown: without its user
 * part, query and fragment, where a key may sit; `(no url)` for NULL. Of a url the library does not take, everything
 * between its scheme and its last `@` is left out, and everything after the scheme when that `@` may sit in a query,
 * since where the user part ends cannot be known. A longer one ends in `...`, so what is said after it is never cut.
 */
const char *download_show_url(const char *url, char *shown);

/**
 * Whether request may take url, as its first (from NULL) or after a redirect from `from`: one download_may_request
 * allows, or one that travels in clear and the user listed, and after a redirect one the request's hop check, when it has
 * one, allows too. A loopback url is never taken
 * through a named proxy, which WinHTTP would go around, and never after a redirect from a host that is not loopback; a
 * plain http one never after a redirect from https.
 *
 * @implNote Loopback is judged by how the host is written, never by what it resolves to: a name that resolves to
 * 127.0.0.1, as any public DNS name may, is followed. So a redirect cannot name this machine by its address or as
 * localhost, but a remote server can still lead the client to a local service through such a name.
 */
int download_may_follow(const download_request *request, const char *from, const char *url);

#endif
