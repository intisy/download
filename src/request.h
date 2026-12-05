#ifndef DOWNLOAD_REQUEST_H
#define DOWNLOAD_REQUEST_H

#include "download/fetch.h"

#define DOWNLOAD_DEFAULT_CONNECT_MILLISECONDS 15000u

/** The method a request sends, "GET" when it names none. */
const char *download_request_method(const download_request *request);

/** Whether url's scheme is https, or http while the test hook allows it; the scheme only, case aside. */
int download_is_network_url(const char *url);

/** Whether url's scheme is https, case aside. */
int download_is_https_url(const char *url);

/** Checks a full-shape request before anything is sent; 0 with the answer REFUSED naming what is wrong. */
int download_request_is_usable(const download_request *request, download_answer *answer);

/** The proxy's host and port split from its `http://host:port`; 0 when it is not of that form. */
int download_split_proxy(const char *proxy, char *host, size_t host_capacity, unsigned *port);

/** A url's host, brackets kept for an IPv6 one, and port, the scheme's own when it names none; 0 when it has none. */
int download_url_origin(const char *url, char *host, size_t host_capacity, unsigned *port);

/** Whether host names this machine's loopback: localhost, a name under it, 127.x.x.x, [::1] or 0.0.0.0. */
int download_is_loopback_host(const char *host);

/**
 * Whether url may be taken by this request, first or after a redirect: https, or the hook's http when no proxy is
 * named; through a proxy, https to a host that is not loopback.
 */
int download_may_follow(const download_request *request, const char *url);

/** The connect deadline: the request's own, 15 seconds when it names none, never past the overall deadline. */
unsigned download_connect_milliseconds(const download_request *request);

#endif
