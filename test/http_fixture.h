#ifndef DOWNLOAD_TEST_HTTP_FIXTURE_H
#define DOWNLOAD_TEST_HTTP_FIXTURE_H

#include <stddef.h>

#define HTTP_ROUTE_BODY_LENGTH (-1LL)
#define HTTP_ROUTE_UNTIL_CLOSE (-2LL)
#define HTTP_ROUTE_DRIP (-3LL)
#define HTTP_ROUTE_CHUNKED (-4LL)
#define HTTP_ROUTE_BODY_ALONE (-5LL)
#define HTTP_ROUTE_LIMITED_COUNT 128
#define HTTP_ROUTE_NUL '\x06'

/**
 * How the fixture answers a request for path. declared_length is the Content-Length it sends:
 * HTTP_ROUTE_BODY_LENGTH sends the body's own, HTTP_ROUTE_UNTIL_CLOSE sends none and ends the body by closing,
 * HTTP_ROUTE_DRIP sends the body's own and the whole answer one byte at a time with stall_milliseconds between bytes,
 * HTTP_ROUTE_BODY_ALONE sends the body with no head before it, so the body is the whole answer as written,
 * HTTP_ROUTE_CHUNKED sends `parts` in chunked encoding with stall_milliseconds before each part after the first, and
 * any larger number makes the answer end early, as a connection cut mid-body does. A chunked answer ends with
 * `trailers`, whole header lines, when given. Otherwise stall_milliseconds is a
 * pause before the answer. A request whose If-None-Match equals etag, or whose If-Modified-Since equals
 * last_modified, is answered 304. A route with an answer_limit above zero answers that many requests and is then
 * skipped, so a later route with the same path answers next. HTTP_ROUTE_NUL in extra_headers is sent as a zero byte.
 */
typedef struct http_route {
    const char *path;
    int status;
    const char *extra_headers;
    const char *body;
    size_t body_length;
    long long declared_length;
    const char *etag;
    const char *last_modified;
    unsigned stall_milliseconds;
    unsigned answer_limit;
    const char *const *parts;
    const char *trailers;
} http_route;

/** How a proxy fixture answers a CONNECT. */
typedef enum http_proxy_mode {
    HTTP_PROXY_REFUSES,
    HTTP_PROXY_RECORDS_TUNNEL,
    HTTP_PROXY_WANTS_CREDENTIALS,
    HTTP_PROXY_WANTS_SIGN_IN,
    HTTP_PROXY_KEEPS_SILENT,
    HTTP_PROXY_TAKES_NO_SOCKS_SIGN_IN,
    HTTP_PROXY_OPENS_A_SILENT_TUNNEL,
    HTTP_PROXY_RELAYS,
    HTTP_PROXY_CARRIES
} http_proxy_mode;

typedef struct http_fixture http_fixture;

/** A loopback HTTP/1.1 server on its own thread, one connection at a time, closing each after one answer. */
http_fixture *http_fixture_start(const http_route *routes, size_t count);

/** The same server on `address`, an IPv4 one such as 127.0.0.2; NULL where this machine has no such address. */
http_fixture *http_fixture_start_on(const char *address, const http_route *routes, size_t count);

/**
 * Writes an IPv4 address of the private network this machine itself has, read from its interfaces, so a connection to it
 * stays on the machine; 0 when it has none.
 */
int http_fixture_private_address(char *address, size_t capacity);

/** The same server on [::1]; NULL where this machine has no IPv6 loopback. */
http_fixture *http_fixture_start_ipv6(const http_route *routes, size_t count);

/**
 * A loopback proxy recording every request head. REFUSES answers 502. RECORDS_TUNNEL answers 200 and then records
 * the raw bytes the client sends into the tunnel. WANTS_CREDENTIALS answers 407 to a CONNECT without the
 * Proxy-Authorization `expected` names and records like RECORDS_TUNNEL one that carries it. WANTS_SIGN_IN answers every
 * CONNECT 407 asking for NTLM or Negotiate. KEEPS_SILENT answers nothing and records as tunnel bytes whatever comes,
 * of any protocol; OPENS_A_SILENT_TUNNEL answers 200 first. Both hold the connection until the client goes. RELAYS
 * opens the tunnel to the host the CONNECT names and relays both ways, recording what the client sent. CARRIES carries
 * every request to
 * the authority `expected` names, `host:port`, whatever host it names: a CONNECT tunnelled there as RELAYS tunnels one,
 * and an absolute-form request, as a client sends plain http to a proxy, forwarded there in origin form.
 */
http_fixture *http_fixture_start_proxy(http_proxy_mode mode, const char *expected);

unsigned short http_fixture_port(const http_fixture *fixture);

/** How many connections the fixture has accepted so far, whatever they sent. */
unsigned http_fixture_connections(http_fixture *fixture);

/** Stops the thread and answers every request head it received, in order, freed with free; the tunnel bytes stay. */
char *http_fixture_stop(http_fixture *fixture);

/** The bytes a proxy fixture saw inside its tunnels, after stop; *length is how many. Freed with the fixture. */
const unsigned char *http_fixture_tunnel_bytes(const http_fixture *fixture, size_t *length);

void http_fixture_free(http_fixture *fixture);

/** Whether length bytes hold needle anywhere. */
int http_bytes_contain(const unsigned char *bytes, size_t length, const char *needle);

/**
 * A loopback port nothing listens on, for a program to take.
 *
 * @implNote Never connected to: a connection's end stays on its port for a minute, and Linux refuses the port to a
 * listener for so long.
 */
unsigned short http_free_port(void);

void http_pause(unsigned milliseconds);

unsigned long long http_now_milliseconds(void);

#endif
