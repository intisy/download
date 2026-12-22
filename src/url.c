#include "url.h"
#include "text.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int holds_only_url_bytes(const char *url) {
    for (const unsigned char *at = (const unsigned char *)url; *at != 0; at++) {
        if (*at <= 0x20 || *at == 0x7f || *at == '\\') {
            return 0;
        }
    }
    return 1;
}

/** The port after a colon: 1 to 5 digits naming 1 to 65535, ending the authority; 0 for anything else. */
static unsigned read_port(const char *digits, size_t length) {
    if (length == 0 || length > 5 || strspn(digits, "0123456789") < length) {
        return 0;
    }
    unsigned long value = strtoul(digits, NULL, 10);
    return value <= 65535 ? (unsigned)value : 0;
}

static int read_scheme(const char *url, download_origin *origin, const char **authority) {
    if (download_starts_with_ignoring_case(url, "https://")) {
        strcpy(origin->scheme, "https");
        *authority = url + 8;
        origin->port = 443;
        return 1;
    }
    if (download_starts_with_ignoring_case(url, "http://")) {
        strcpy(origin->scheme, "http");
        *authority = url + 7;
        origin->port = 80;
        return 1;
    }
    return 0;
}

/** Where the host ends inside an authority of length bytes: after the bracket of an IPv6 literal, else at a colon. */
static size_t host_length(const char *authority, size_t length) {
    if (authority[0] == '[') {
        const char *closing = memchr(authority, ']', length);
        return closing == NULL ? length : (size_t)(closing - authority) + 1;
    }
    const char *colon = memchr(authority, ':', length);
    return colon == NULL ? length : (size_t)(colon - authority);
}

int download_url_origin(const char *url, download_origin *origin) {
    const char *authority;
    memset(origin, 0, sizeof *origin);
    if (url == NULL || !holds_only_url_bytes(url) || !read_scheme(url, origin, &authority)) {
        return 0;
    }
    size_t length = strcspn(authority, "/?#");
    if (memchr(authority, '@', length) != NULL) {
        return 0;
    }
    size_t host = host_length(authority, length);
    if (host == 0 || host >= sizeof origin->host) {
        return 0;
    }
    memcpy(origin->host, authority, host);
    origin->host[host] = 0;
    origin->address = download_read_host(origin->host, host);
    if (origin->address.kind == HOST_INVALID) {
        return 0;
    }
    if (host < length) {
        if (authority[host] != ':') {
            return 0;
        }
        origin->port = read_port(authority + host + 1, length - host - 1);
    }
    return origin->port != 0;
}

static int same_address(const host_address *first, const host_address *other) {
    return first->kind == other->kind && memcmp(first->bytes, other->bytes, sizeof first->bytes) == 0;
}

static int same_host(const download_origin *first, const download_origin *other) {
    if (first->address.kind == HOST_NAME && other->address.kind == HOST_NAME) {
        return download_equal_ignoring_case(first->host, strlen(first->host), other->host);
    }
    return same_address(&first->address, &other->address);
}

int download_same_origin(const char *first, const char *other) {
    download_origin first_origin;
    download_origin other_origin;
    return download_url_origin(first, &first_origin) && download_url_origin(other, &other_origin) &&
           strcmp(first_origin.scheme, other_origin.scheme) == 0 && first_origin.port == other_origin.port &&
           same_host(&first_origin, &other_origin);
}

int download_origin_text(const char *url, char *text, size_t size) {
    download_origin origin;
    if (size > 0) {
        text[0] = '\0';
    }
    if (!download_url_origin(url, &origin)) {
        return 0;
    }
    int length = snprintf(text, size, "%s://%s:%u", origin.scheme, origin.host, origin.port);
    if (length < 0 || (size_t)length >= size) {
        if (size > 0) {
            text[0] = '\0';
        }
        return 0;
    }
    return 1;
}

/** Where what stands after the scheme of a url the library does not take begins; its start when it names no scheme. */
static size_t after_scheme(const char *url) {
    size_t letters = strspn(url, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    return letters > 0 && strncmp(url + letters, "://", 3) == 0 ? letters + 3 : 0;
}

const char *download_show_url(const char *url, char *shown) {
    download_origin origin;
    if (url == NULL) {
        url = "(no url)";
    }
    size_t scheme = 0;
    const char *rest = url;
    const char *user_end = strrchr(url, '@');
    if (user_end != NULL && !download_url_origin(url, &origin)) {
        scheme = after_scheme(url);
        rest = url + strcspn(url, "?#") < user_end ? "..." : user_end + 1;
    }
    int length = snprintf(shown, DOWNLOAD_SHOWN_URL_SIZE, "%.*s%.*s", (int)scheme, url, (int)strcspn(rest, "?#"), rest);
    if (length >= DOWNLOAD_SHOWN_URL_SIZE) {
        memcpy(shown + DOWNLOAD_SHOWN_URL_SIZE - sizeof "...", "...", sizeof "...");
    }
    return shown;
}

int download_is_loopback_url(const char *url) {
    download_origin origin;
    return download_url_origin(url, &origin) &&
           download_is_loopback(&origin.address, origin.host, strlen(origin.host));
}

static int is_plain_http(const download_origin *origin) {
    return strcmp(origin->scheme, "http") == 0;
}

static int is_named_loopback(const download_origin *origin) {
    static const unsigned char ipv4[16] = {127, 0, 0, 1};
    static const unsigned char ipv6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    switch (origin->address.kind) {
    case HOST_NAME:
        return download_equal_ignoring_case(origin->host, strlen(origin->host), "localhost");
    case HOST_IPV4:
        return memcmp(origin->address.bytes, ipv4, sizeof ipv4) == 0;
    case HOST_IPV6:
        return memcmp(origin->address.bytes, ipv6, sizeof ipv6) == 0;
    default:
        return 0;
    }
}

/** An IPv4-mapped form counts too, since https takes one. */
static int is_metadata_address(const host_address *address) {
    static const unsigned char ipv4[][4] = {{169, 254, 169, 254}, {169, 254, 170, 2}};
    static const unsigned char ipv6[][16] = {{0xfd, 0, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54},
                                             {0xfd, 0x20, 0, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54}};
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    int is_ipv4 = address->kind == HOST_IPV4;
    int is_mapped = address->kind == HOST_IPV6 && memcmp(address->bytes, mapped, sizeof mapped) == 0;
    const unsigned char *four = is_mapped ? address->bytes + sizeof mapped : address->bytes;
    for (size_t index = 0; index < sizeof ipv4 / sizeof ipv4[0]; index++) {
        if (((is_ipv4 || is_mapped) && memcmp(four, ipv4[index], sizeof ipv4[index]) == 0) ||
            (address->kind == HOST_IPV6 && memcmp(address->bytes, ipv6[index], sizeof ipv6[index]) == 0)) {
            return 1;
        }
    }
    return 0;
}

int download_is_metadata_url(const char *url) {
    download_origin origin;
    return download_url_origin(url, &origin) && is_metadata_address(&origin.address);
}

/** An address of the private network, link-local ones included, in its own form alone: no IPv4 one inside an IPv6 one. */
static int is_private_address(const host_address *address) {
    const unsigned char *bytes = address->bytes;
    if (is_metadata_address(address)) {
        return 0;
    }
    if (address->kind == HOST_IPV4) {
        return bytes[0] == 10 || (bytes[0] == 172 && (bytes[1] & 0xf0) == 16) || (bytes[0] == 192 && bytes[1] == 168) ||
               (bytes[0] == 169 && bytes[1] == 254);
    }
    return address->kind == HOST_IPV6 &&
           ((bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80));
}

int download_travels_in_clear(const char *url) {
    download_origin origin;
    return download_url_origin(url, &origin) && is_plain_http(&origin) && is_private_address(&origin.address);
}

int download_goes_direct(const char *url) {
    download_origin origin;
    return download_url_origin(url, &origin) && is_plain_http(&origin) &&
           (is_named_loopback(&origin) || is_private_address(&origin.address));
}

int download_is_address_of(const char *url, const host_address *connected) {
    download_origin origin;
    if (!download_url_origin(url, &origin)) {
        return 0;
    }
    if (origin.address.kind == HOST_NAME) {
        return is_named_loopback(&origin) && download_is_loopback(connected, "", 0);
    }
    return same_address(&origin.address, connected);
}

int download_may_request(const char *url) {
    download_origin origin;
    return download_url_origin(url, &origin) && !is_metadata_address(&origin.address) &&
           (!is_plain_http(&origin) || is_named_loopback(&origin) || download_plain_http_is_allowed());
}

static int leaves_https(const char *from, const char *url) {
    download_origin from_origin;
    download_origin origin;
    return from != NULL && download_url_origin(from, &from_origin) && download_url_origin(url, &origin) &&
           !is_plain_http(&from_origin) && is_plain_http(&origin);
}

/** Whether the caller's hop check, when it set one, lets a redirect go to `url`. */
static int is_hop_allowed(const download_request *request, const char *url) {
    return request->hop_check == NULL || request->hop_check(request->hop_context, url) != 0;
}

/** Whether the caller's word that the user listed it covers url: the request's own origin, or one its hop check judges. */
static int is_listed_in_clear(const download_request *request, const char *from, const char *url) {
    return request->user_listed && request->proxy == NULL && download_travels_in_clear(url) &&
           (from == NULL || request->hop_check != NULL || download_same_origin(request->url, url));
}

int download_may_follow(const download_request *request, const char *from, const char *url) {
    int unlisted_in_clear = download_travels_in_clear(url) && !is_listed_in_clear(request, from, url);
    int allowed = !unlisted_in_clear && !leaves_https(from, url) &&
                  (download_may_request(url) || download_travels_in_clear(url));
    if (allowed && download_is_loopback_url(url)) {
        allowed = request->proxy == NULL && (from == NULL || download_is_loopback_url(from));
    }
    return allowed && (from == NULL || is_hop_allowed(request, url));
}
