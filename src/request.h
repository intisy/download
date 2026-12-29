#ifndef DOWNLOAD_REQUEST_H
#define DOWNLOAD_REQUEST_H

#include <stddef.h>

#include "download/fetch.h"

#define DOWNLOAD_DEFAULT_CONNECT_MILLISECONDS 15000u

/** The request a caller built before `secret_header_lines` was appended; a smaller one is refused. */
#define DOWNLOAD_REQUEST_FIRST_SHAPE (offsetof(download_request, cancel) + sizeof(download_cancel *))

/** The method a request sends, "GET" when it names none. */
const char *download_request_method(const download_request *request);

int download_request_is_get(const download_request *request);

int download_request_is_head(const download_request *request);

/** Whether the request sends `Content-Length: 0`: an empty body was given, or a POST or a PUT was given none. */
int download_request_tells_an_empty_body(const download_request *request);

/**
 * Checks a full-shape request before anything is sent; 0 with the answer REFUSED naming what is wrong, the url as
 * `shown_url` tells it.
 */
int download_request_is_usable(const download_request *request, const char *shown_url, download_answer *answer);

/**
 * The proxy's host as the stacks are given it, a name or `[...]` IPv6 literal, and its port, from `http://host:port`;
 * 0 when it is not of that form or its host is neither a name of letters, digits, hyphens and dots nor a literal
 * address.
 *
 * @implNote WinHTTP reads its proxy setting as a list, where `http=host` names a proxy for http alone, so a host holding
 * `=`, `;` or a blank would leave an https request with no proxy at all, sent directly.
 */
int download_split_proxy(const char *proxy, char *host, size_t host_capacity, unsigned *port);

/** The connect deadline: the request's own, 15 seconds when it names none, never past the overall deadline. */
unsigned download_connect_milliseconds(const download_request *request);

#endif
