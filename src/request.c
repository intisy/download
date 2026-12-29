#include "request.h"
#include "address.h"
#include "headers.h"
#include "hooks.h"
#include "proxy.h"
#include "text.h"
#include "transfer.h"
#include "url.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define METHOD_LENGTH_LIMIT 16u
#define PROXY_SCHEME "http://"

static int plain_http_allowed = 0;

#ifdef DOWNLOAD_TEST_HOOKS
void download_allow_plain_http(int allowed) {
    plain_http_allowed = allowed;
}
#endif

int download_plain_http_is_allowed(void) {
    return plain_http_allowed;
}

const char *download_request_method(const download_request *request) {
    return request->method != NULL ? request->method : "GET";
}

int download_request_is_get(const download_request *request) {
    return strcmp(download_request_method(request), "GET") == 0;
}

int download_request_is_head(const download_request *request) {
    return strcmp(download_request_method(request), "HEAD") == 0;
}

int download_request_tells_an_empty_body(const download_request *request) {
    const char *method = download_request_method(request);
    int is_told_without_one = strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0;
    return request->body_length == 0 && !download_request_is_head(request) &&
           (request->body != NULL || is_told_without_one);
}

static int is_method_text(const char *method) {
    size_t length = strlen(method);
    if (length == 0 || length > METHOD_LENGTH_LIMIT) {
        return 0;
    }
    for (size_t index = 0; index < length; index++) {
        if (method[index] < 'A' || method[index] > 'Z') {
            return 0;
        }
    }
    return 1;
}

static int is_one_line(const char *text) {
    return text == NULL || strpbrk(text, "\r\n") == NULL;
}

static int is_header_value(const char *value) {
    return value == NULL || download_header_value_is_allowed(value, strlen(value));
}

static int names_one_of(const char *name, size_t length, const char *const *forbidden) {
    for (size_t index = 0; forbidden[index] != NULL; index++) {
        if (download_equal_ignoring_case(name, length, forbidden[index])) {
            return 1;
        }
    }
    return 0;
}

/** Whole `Name: value` lines HTTP allows, none naming a header in forbidden. */
static int are_header_lines(const char *const *lines, const char *const *forbidden) {
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        const char *colon = strchr(lines[index], ':');
        size_t name_length = colon == NULL ? 0 : (size_t)(colon - lines[index]);
        if (colon == NULL ||
            !download_header_is_allowed(lines[index], name_length, colon + 1, strlen(colon + 1)) ||
            names_one_of(lines[index], name_length, forbidden)) {
            return 0;
        }
    }
    return 1;
}

static int are_header_names(const char *const *names) {
    for (size_t index = 0; names != NULL && names[index] != NULL; index++) {
        if (!download_header_name_is_allowed(names[index], strlen(names[index]))) {
            return 0;
        }
    }
    return 1;
}

static int is_usable_body(const download_request *request) {
    int carries_a_body = request->body != NULL || request->body_length != 0 || request->content_type != NULL;
    if (strcmp(download_request_method(request), "GET") == 0 && carries_a_body) {
        return 0;
    }
    return is_method_text(download_request_method(request)) && (request->body != NULL || request->body_length == 0);
}

/**
 * @implNote Header lines go to every host a redirect leads to, so the headers that carry a credential are refused in
 * them; a credential belongs in `authorization` or `secret_header_lines`, which stay with the url's own origin.
 */
static int are_headers(const download_request *request) {
    static const char *const shared_forbidden[] = {"authorization", "proxy-authorization", "cookie", NULL};
    static const char *const secret_forbidden[] = {"proxy-authorization", NULL};
    return is_header_value(request->content_type) && is_header_value(request->authorization) &&
           is_header_value(request->etag) && is_header_value(request->last_modified) &&
           is_one_line(request->proxy_user) &&
           is_one_line(request->proxy_password) && are_header_lines(request->header_lines, shared_forbidden) &&
           are_header_lines(request->secret_header_lines, secret_forbidden) &&
           are_header_names(request->response_header_names);
}

/** The header among lines that tells where the body ends, NULL for none. */
static const char *framing_header(const char *const *lines) {
    static const char *const framing[] = {"Content-Length", "Transfer-Encoding"};
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        size_t name_length = strcspn(lines[index], ":");
        for (size_t at = 0; at < sizeof framing / sizeof framing[0]; at++) {
            if (download_equal_ignoring_case(lines[index], name_length, framing[at])) {
                return framing[at];
            }
        }
    }
    return NULL;
}

/** @implNote Beside the length the library sends, a second one is read differently by a proxy and the server behind. */
static int refuse_framing(const download_request *request, const char *shown_url, download_answer *answer) {
    const char *shared = framing_header(request->header_lines);
    const char *name = shared != NULL ? shared : framing_header(request->secret_header_lines);
    if (name == NULL) {
        return 0;
    }
    download_refuse(answer, "leave the header out: the library sends the length of the body it is given",
                    "the request for %s carries a %s of its own", shown_url, name);
    return 1;
}

int download_split_proxy(const char *proxy, char *host, size_t host_capacity, unsigned *port) {
    if (proxy == NULL || !download_starts_with_ignoring_case(proxy, PROXY_SCHEME)) {
        return 0;
    }
    const char *authority = proxy + strlen(PROXY_SCHEME);
    const char *closing = authority[0] == '[' ? strchr(authority, ']') : NULL;
    const char *colon = strchr(closing != NULL ? closing : authority, ':');
    size_t host_length = colon == NULL ? 0 : (size_t)(colon - authority);
    if (host_length == 0 || host_length >= host_capacity ||
        download_read_host(authority, host_length).kind == HOST_INVALID) {
        return 0;
    }
    const char *digits = colon + 1;
    size_t digit_count = strspn(digits, "0123456789");
    const char *rest = digits + digit_count;
    if (digit_count == 0 || digit_count > 5 || !(rest[0] == 0 || (rest[0] == '/' && rest[1] == 0))) {
        return 0;
    }
    unsigned long number = strtoul(digits, NULL, 10);
    if (number == 0 || number > 65535) {
        return 0;
    }
    memcpy(host, authority, host_length);
    host[host_length] = 0;
    *port = (unsigned)number;
    return 1;
}

static int is_usable_proxy(const download_request *request) {
    char host[DOWNLOAD_HOST_LIMIT];
    unsigned port;
    if (request->proxy == NULL) {
        return request->proxy_user == NULL && request->proxy_password == NULL;
    }
    int credentials_whole = (request->proxy_user == NULL) == (request->proxy_password == NULL) &&
                            (request->proxy_user == NULL || strchr(request->proxy_user, ':') == NULL);
    return download_split_proxy(request->proxy, host, sizeof host, &port) && credentials_whole &&
           !download_is_metadata_url(request->proxy) &&
           download_may_follow(request, NULL, request->url);
}

static int are_deadlines_usable(const download_request *request) {
    unsigned largest = (unsigned)INT_MAX;
    return (request->deadline_milliseconds != 0 || request->idle_milliseconds != 0) &&
           request->deadline_milliseconds <= largest && request->idle_milliseconds <= largest &&
           request->connect_milliseconds <= largest;
}

static int refuse_metadata(const char *url, const char *shown_url, download_answer *answer) {
    if (!download_is_metadata_url(url)) {
        return 0;
    }
    download_refuse(answer, "name the server itself: no request goes to this address, listed or not",
                    "%s is where a cloud machine hands out its own credentials", shown_url);
    return 1;
}

static void refuse_url(const download_request *request, const char *shown_url, download_answer *answer) {
    const char *fix = "name the file by an https url with a host name or address and no blank, control character or "
                      "credentials, and no loopback host through a proxy; plain http reaches localhost, 127.0.0.1 and "
                      "[::1] alone, and an address of the private network when the user listed it: write the address, as in "
                      "http://192.168.1.5, since a name can lead elsewhere";
    if (request->proxy != NULL) {
        char proxy[DOWNLOAD_SHOWN_URL_SIZE];
        download_refuse(answer, fix, "%s is not a url a request through the proxy %s may reach", shown_url,
                        download_show_url(request->proxy, proxy));
    } else {
        download_refuse(answer, fix, "%s is not a usable url", shown_url);
    }
}

int download_request_is_usable(const download_request *request, const char *shown_url, download_answer *answer) {
    if (refuse_metadata(request->url, shown_url, answer)) {
        return 0;
    }
    if (request->url == NULL || !download_may_follow(request, NULL, request->url)) {
        refuse_url(request, shown_url, answer);
        return 0;
    }
    if (refuse_framing(request, shown_url, answer)) {
        return 0;
    }
    if (!is_usable_body(request) || !are_headers(request)) {
        download_refuse(answer,
                        "name the method in capital letters, give a write its body, every header a name and a value "
                        "HTTP allows, and a credential in authorization or secret_header_lines",
                        "the request for %s has an unusable method, body or header", shown_url);
        return 0;
    }
    if (!are_deadlines_usable(request)) {
        download_refuse(answer, "set a deadline, an idle deadline or both, each at most INT_MAX milliseconds",
                        "the request for %s sets no usable deadline, so it could wait for ever", shown_url);
        return 0;
    }
    if (!is_usable_proxy(request)) {
        download_refuse(answer,
                        "name the proxy as http://host:port, its host a name or an address, with a user and password "
                        "both or neither, for an https url whose host is not this machine's loopback",
                        "the proxy the request for %s names is not usable", shown_url);
        download_mark_unusable_proxy(answer, request->proxy);
        return 0;
    }
    return 1;
}

unsigned download_connect_milliseconds(const download_request *request) {
    unsigned connect = request->connect_milliseconds != 0 ? request->connect_milliseconds
                                                          : DOWNLOAD_DEFAULT_CONNECT_MILLISECONDS;
    unsigned deadline = request->deadline_milliseconds;
    return deadline != 0 && deadline < connect ? deadline : connect;
}
