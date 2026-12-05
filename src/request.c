#include "request.h"
#include "hooks.h"
#include "transfer.h"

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

static int starts_with_ignoring_case(const char *text, const char *prefix) {
    for (size_t index = 0; prefix[index] != 0; index++) {
        if (text[index] == 0 || (text[index] | 0x20) != prefix[index]) {
            return 0;
        }
    }
    return 1;
}

int download_is_https_url(const char *url) {
    return url != NULL && starts_with_ignoring_case(url, "https:");
}

int download_is_network_url(const char *url) {
    return download_is_https_url(url) || (url != NULL && plain_http_allowed && starts_with_ignoring_case(url, "http:"));
}

const char *download_request_method(const download_request *request) {
    return request->method != NULL ? request->method : "GET";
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

static int are_lines(const char *const *lines) {
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        if (!is_one_line(lines[index])) {
            return 0;
        }
    }
    return 1;
}

static int is_header_name(const char *name) {
    if (name == NULL || name[0] == 0) {
        return 0;
    }
    for (const char *at = name; *at != 0; at++) {
        if (*at <= ' ' || *at == ':' || *at == 0x7f) {
            return 0;
        }
    }
    return 1;
}

static int are_header_names(const char *const *names) {
    for (size_t index = 0; names != NULL && names[index] != NULL; index++) {
        if (!is_header_name(names[index])) {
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

static int are_header_values(const download_request *request) {
    return is_one_line(request->content_type) && is_one_line(request->authorization) && is_one_line(request->etag) &&
           is_one_line(request->last_modified) && are_lines(request->header_lines) &&
           is_one_line(request->proxy_user) && is_one_line(request->proxy_password);
}

int download_split_proxy(const char *proxy, char *host, size_t host_capacity, unsigned *port) {
    if (proxy == NULL || !starts_with_ignoring_case(proxy, PROXY_SCHEME)) {
        return 0;
    }
    const char *authority = proxy + strlen(PROXY_SCHEME);
    size_t host_length = strcspn(authority, ":/?#@[");
    const char *after = authority + host_length;
    if (host_length == 0 || host_length >= host_capacity || *after != ':') {
        return 0;
    }
    const char *digits = after + 1;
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

int download_url_origin(const char *url, char *host, size_t host_capacity, unsigned *port) {
    const char *separator = url == NULL ? NULL : strstr(url, "://");
    if (separator == NULL) {
        return 0;
    }
    int secure = download_is_https_url(url);
    const char *authority = separator + 3;
    size_t length = strcspn(authority, "/?#");
    const char *at = memchr(authority, '@', length);
    if (at != NULL) {
        length -= (size_t)(at + 1 - authority);
        authority = at + 1;
    }
    const char *closing = authority[0] == '[' ? memchr(authority, ']', length) : NULL;
    const char *host_end = closing != NULL ? closing + 1 : authority + strcspn(authority, ":/?#");
    if (host_end > authority + length) {
        host_end = authority + length;
    }
    size_t host_length = (size_t)(host_end - authority);
    if (host_length == 0 || host_length >= host_capacity) {
        return 0;
    }
    memcpy(host, authority, host_length);
    host[host_length] = 0;
    *port = *host_end == ':' ? (unsigned)strtoul(host_end + 1, NULL, 10) : (secure ? 443u : 80u);
    return 1;
}

static int ends_with_ignoring_case(const char *text, const char *suffix) {
    size_t length = strlen(text);
    size_t suffix_length = strlen(suffix);
    return length >= suffix_length && starts_with_ignoring_case(text + length - suffix_length, suffix);
}

int download_is_loopback_host(const char *host) {
    if (host[0] == '[') {
        host++;
    }
    return starts_with_ignoring_case(host, "localhost") ? host[9] == 0 || (host[9] == '.' && host[10] == 0)
           : ends_with_ignoring_case(host, ".localhost") || strncmp(host, "127.", 4) == 0 ||
               strncmp(host, "::1", 3) == 0 || starts_with_ignoring_case(host, "::ffff:127.") ||
               strcmp(host, "0.0.0.0") == 0;
}

/**
 * @implNote WinHTTP goes straight to a loopback host whatever proxy is named and whatever bypass list it is given
 * (measured on Windows 11 with an empty list and with `<-loopback>`), so a proxied request to one is refused on every
 * platform, and so is a redirect to one: a request that names a proxy never goes around it.
 */
static int names_reachable_target(const char *url) {
    char host[256];
    unsigned port;
    return download_url_origin(url, host, sizeof host, &port) && !download_is_loopback_host(host);
}

int download_may_follow(const download_request *request, const char *url) {
    if (request->proxy == NULL) {
        return download_is_network_url(url);
    }
    return download_is_https_url(url) && names_reachable_target(url);
}

static int is_usable_proxy(const download_request *request) {
    char host[256];
    unsigned port;
    if (request->proxy == NULL) {
        return request->proxy_user == NULL && request->proxy_password == NULL;
    }
    int credentials_whole = (request->proxy_user == NULL) == (request->proxy_password == NULL) &&
                            (request->proxy_user == NULL || strchr(request->proxy_user, ':') == NULL);
    return download_split_proxy(request->proxy, host, sizeof host, &port) && credentials_whole &&
           download_may_follow(request, request->url);
}

int download_request_is_usable(const download_request *request, download_answer *answer) {
    if (request->url == NULL || !download_is_network_url(request->url)) {
        download_refuse(answer, "name the file by an https url", "%s is not an https url",
                        request->url == NULL ? "(no url)" : request->url);
        return 0;
    }
    if (!is_usable_body(request) || !are_header_values(request) || !are_header_names(request->response_header_names)) {
        download_refuse(answer,
                        "name the method in capital letters, give a write its body, and every header on one line",
                        "the request for %s has an unusable method, body or header", request->url);
        return 0;
    }
    if (request->deadline_milliseconds == 0 && request->idle_milliseconds == 0) {
        download_refuse(answer, "set a deadline, an idle deadline or both",
                        "the request for %s sets no deadline, so it could wait for ever", request->url);
        return 0;
    }
    if (!is_usable_proxy(request)) {
        download_refuse(answer,
                        "name the proxy as http://host:port, with a user and password both or neither, for an https "
                        "url whose host is not this machine's loopback",
                        "the proxy the request for %s names is not usable", request->url);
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
