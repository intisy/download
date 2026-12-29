#include "proxy.h"
#include "address.h"
#include "memory_internal.h"
#include "request.h"
#include "text.h"
#include "transport.h"

#include <stdio.h>
#include <string.h>

#define IPV6_TEXT_LIMIT 64
#define SCHEME_END "://"
#define PROXY_TOLD_SIZE (DOWNLOAD_PROXY_SIZE + 48)
#define ENCODING "written as %40, %3A, %2F and %25 where it is @, :, / or %"
#define VALUE_FIX                                                                                                      \
    "set the variable to http://host:port, or http://user:password@host:port with every character of the two " ENCODING \
    ", or leave it empty"

#if defined(_WIN32)
/** @implNote Windows knows one variable whatever the case of its name, so only the usual spelling is told. */
static const char *const https_names[] = {"HTTPS_PROXY", NULL};
static const char *const all_names[] = {"ALL_PROXY", NULL};
static const char *const bypass_names[] = {"NO_PROXY", NULL};
#else
static const char *const https_names[] = {"https_proxy", "HTTPS_PROXY", NULL};
static const char *const all_names[] = {"all_proxy", "ALL_PROXY", NULL};
static const char *const bypass_names[] = {"no_proxy", "NO_PROXY", NULL};
#endif

/** The schemes a proxy may have, with the port libcurl takes for one that names none. */
typedef struct proxy_scheme {
    const char *name;
    unsigned port;
} proxy_scheme;

static const proxy_scheme schemes[] = {{"http", 1080},   {"https", 443},    {"socks4", 1080},
                                       {"socks4a", 1080}, {"socks5", 1080}, {"socks5h", 1080}};

typedef enum found {
    FOUND_NONE,
    FOUND_ONE,
    FOUND_OUT_OF_MEMORY
} found;

/** The first of names that is set and not empty, its text in *value to release. */
static found find_variable(const char *const *names, const char **name, char **value) {
    for (size_t index = 0; names[index] != NULL; index++) {
        int out_of_memory = 0;
        *value = download_environment_text(names[index], &out_of_memory);
        if (*value != NULL) {
            *name = names[index];
            return FOUND_ONE;
        }
        if (out_of_memory) {
            return FOUND_OUT_OF_MEMORY;
        }
    }
    return FOUND_NONE;
}

static int is_separator(char character) {
    return character == ',' || character == ' ' || character == '\t';
}

static size_t without_trailing_dot(const char *name, size_t length) {
    return length > 0 && name[length - 1] == '.' ? length - 1 : length;
}

static int names_host_or_domain(const char *entry, size_t length, const char *host) {
    size_t host_length = without_trailing_dot(host, strlen(host));
    length = without_trailing_dot(entry, length);
    if (length > 0 && entry[0] == '.') {
        entry++;
        length--;
    }
    if (length == 0 || length > host_length) {
        return 0;
    }
    const char *end = host + host_length - length;
    for (size_t index = 0; index < length; index++) {
        if (download_ascii_lower(entry[index]) != download_ascii_lower(end[index])) {
            return 0;
        }
    }
    return end == host || end[-1] == '.';
}

/** The address of a NO_PROXY entry, an IPv6 one written without brackets. */
static host_address entry_address(const char *entry, size_t length) {
    char bracketed[IPV6_TEXT_LIMIT];
    if (memchr(entry, ':', length) == NULL || length + sizeof "[]" > sizeof bracketed) {
        return download_read_host(entry, length);
    }
    snprintf(bracketed, sizeof bracketed, "[%.*s]", (int)length, entry);
    return download_read_host(bracketed, strlen(bracketed));
}

/** The bits after the slash of a network, `whole` without one; -1 for anything but a number up to whole. */
static int network_bits(const char *slash, const char *end, int whole) {
    if (slash == NULL) {
        return whole;
    }
    int bits = 0;
    for (const char *digit = slash + 1; digit < end; digit++) {
        if (*digit < '0' || *digit > '9' || bits > whole) {
            return -1;
        }
        bits = bits * 10 + (*digit - '0');
    }
    return slash + 1 == end || bits > whole ? -1 : bits;
}

static int share_first_bits(const unsigned char *first, const unsigned char *other, int bits) {
    int bytes = bits / 8;
    int rest = bits % 8;
    return memcmp(first, other, (size_t)bytes) == 0 &&
           (rest == 0 || ((first[bytes] ^ other[bytes]) & (0xff << (8 - rest)) & 0xff) == 0);
}

static int names_address_or_network(const char *entry, size_t length, const host_address *address) {
    const char *slash = memchr(entry, '/', length);
    host_address named = entry_address(entry, slash == NULL ? length : (size_t)(slash - entry));
    int bits = network_bits(slash, entry + length, address->kind == HOST_IPV4 ? 32 : 128);
    return named.kind == address->kind && bits >= 0 && share_first_bits(named.bytes, address->bytes, bits);
}

static int is_in_bypass_list(const char *list, const download_origin *target) {
    if (strcmp(list, "*") == 0) {
        return 1;
    }
    while (*list != 0) {
        size_t length = 0;
        while (list[length] != 0 && !is_separator(list[length])) {
            length++;
        }
        if (length > 0 && (target->address.kind == HOST_NAME
                               ? names_host_or_domain(list, length, target->host)
                               : names_address_or_network(list, length, &target->address))) {
            return 1;
        }
        list += length + (list[length] != 0);
    }
    return 0;
}

static found find_bypass(const download_origin *target) {
    const char *name = NULL;
    char *list = NULL;
    found bypass = find_variable(bypass_names, &name, &list);
    if (bypass == FOUND_ONE && !is_in_bypass_list(list, target)) {
        bypass = FOUND_NONE;
    }
    download_release(list);
    return bypass;
}

static int hex_digit(char character) {
    const char *digits = "0123456789abcdef";
    const char *at = character == 0 ? NULL : strchr(digits, download_ascii_lower(character));
    return at == NULL ? -1 : (int)(at - digits);
}

/** Percent-decodes text in place, as libcurl does; 0 when it holds a control character then, which no header may. */
static int decode(char *text) {
    char *end = text;
    for (const char *at = text; *at != 0; at++) {
        int high = *at == '%' ? hex_digit(at[1]) : -1;
        int low = high < 0 ? -1 : hex_digit(at[2]);
        char character = low < 0 ? *at : (char)(high * 16 + low);
        at += low < 0 ? 0 : 2;
        if ((unsigned char)character < 0x20 || character == 0x7f) {
            return 0;
        }
        *end++ = character;
    }
    *end = 0;
    return 1;
}

/** Takes the user and the password in `credentials`, up to the @, which is already a NUL. */
static int read_credentials(char *credentials, hop_proxy *proxy) {
    char *colon = strchr(credentials, ':');
    char *password = colon == NULL ? credentials + strlen(credentials) : colon + 1;
    if (colon != NULL) {
        *colon = 0;
    }
    if (!decode(credentials) || !decode(password) || strchr(credentials, ':') != NULL) {
        return 0;
    }
    if (credentials[0] != 0 || password[0] != 0) {
        proxy->user = credentials;
        proxy->password = password;
    }
    return 1;
}

/** Takes the host and the port in `authority`, where nothing but a slash may follow them. */
static int read_place(const char *authority, unsigned default_port, hop_proxy *proxy) {
    char url[DOWNLOAD_HOST_LIMIT + sizeof "http://:65535/"];
    download_origin place;
    int length = snprintf(url, sizeof url, "http://%s", authority);
    size_t end = strcspn(authority, "/?#");
    if (length < 0 || (size_t)length >= sizeof url || strcmp(authority + end, authority[end] == '/' ? "/" : "") != 0 ||
        !download_url_origin(url, &place) || download_is_metadata_url(url)) {
        return 0;
    }
    memcpy(proxy->host, place.host, sizeof proxy->host);
    proxy->port = authority[strlen(place.host)] == ':' ? place.port : default_port;
    return 1;
}

static const proxy_scheme *read_scheme(const char *value, const char **authority) {
    const char *end = strstr(value, SCHEME_END);
    if (end == NULL) {
        *authority = value;
        return &schemes[0];
    }
    *authority = end + strlen(SCHEME_END);
    for (size_t index = 0; index < sizeof schemes / sizeof schemes[0]; index++) {
        if (download_equal_ignoring_case(value, (size_t)(end - value), schemes[index].name)) {
            return &schemes[index];
        }
    }
    return NULL;
}

/** Reads `scheme://user:password@host:port`, all but the host optional, out of the value, which it cuts up. */
static int read_value(hop_proxy *proxy) {
    const char *authority;
    const proxy_scheme *scheme = read_scheme(proxy->value, &authority);
    if (scheme == NULL) {
        return 0;
    }
    char *place = proxy->value + (authority - proxy->value);
    char *user_end = strchr(place, '@');
    if (user_end != NULL) {
        char *credentials = place;
        *user_end = 0;
        place = user_end + 1;
        if (strpbrk(credentials, "/?#") != NULL || !read_credentials(credentials, proxy)) {
            return 0;
        }
    }
    proxy->scheme = scheme->name;
    proxy->way = PROXY_NAMED;
    return read_place(place, scheme->port, proxy);
}

static download_proxy_source source_of(const hop_proxy *proxy) {
    return proxy->way != PROXY_NAMED  ? DOWNLOAD_PROXY_FROM_SYSTEM
           : proxy->variable != NULL ? DOWNLOAD_PROXY_FROM_VARIABLE
                                     : DOWNLOAD_PROXY_FROM_REQUEST;
}

static const char *namer_of(const hop_proxy *proxy) {
    return proxy->way != PROXY_NAMED ? "the system" : proxy->variable != NULL ? proxy->variable : "the request";
}

/**
 * The host in what a stack told as one, or an empty text when none can be read.
 *
 * @implNote WinHTTP hands out all before the port of the system's proxy as its host, a login without a colon included.
 */
static const char *host_alone(const char *told) {
    const char *login_end = strrchr(told, '@');
    const char *host = login_end == NULL ? told : login_end + 1;
    return download_read_host(host, strlen(host)).kind == HOST_INVALID ? "" : host;
}

/**
 * Writes the proxy into shown, of DOWNLOAD_PROXY_SIZE bytes, without its login, and answers shown: empty when it has no
 * host that can be read. Whatever an answer tells of a proxy's address goes through here.
 */
static const char *show_proxy(const hop_proxy *proxy, char *shown) {
    const char *scheme = proxy->scheme != NULL ? proxy->scheme : schemes[0].name;
    const char *host = host_alone(proxy->host);
    shown[0] = 0;
    if (host[0] != 0 && proxy->port != 0) {
        snprintf(shown, DOWNLOAD_PROXY_SIZE, "%s" SCHEME_END "%s:%u", scheme, host, proxy->port);
    } else if (host[0] != 0) {
        snprintf(shown, DOWNLOAD_PROXY_SIZE, "%s" SCHEME_END "%s", scheme, host);
    }
    return shown;
}

/** Writes the proxy and who names it into told, of PROXY_TOLD_SIZE bytes, and answers told. */
static const char *tell_proxy(const hop_proxy *proxy, char *told) {
    char shown[DOWNLOAD_PROXY_SIZE];
    show_proxy(proxy, shown);
    snprintf(told, PROXY_TOLD_SIZE, shown[0] == 0 ? "the proxy %s%s names" : "the proxy %s, which %s names,", shown,
             namer_of(proxy));
    return told;
}

static void mark(const transfer *state, const hop_proxy *proxy, download_proxy_fault fault) {
    char shown[DOWNLOAD_PROXY_SIZE];
    download_mark_proxy(state->answer, fault, source_of(proxy), proxy->variable, show_proxy(proxy, shown));
}

void download_mark_unusable_proxy(download_answer *answer, const char *proxy) {
    char shown[DOWNLOAD_PROXY_SIZE];
    hop_proxy named;
    memset(&named, 0, sizeof named);
    download_split_proxy(proxy, named.host, sizeof named.host, &named.port);
    download_mark_proxy(answer, DOWNLOAD_PROXY_UNUSABLE, DOWNLOAD_PROXY_FROM_REQUEST, NULL, show_proxy(&named, shown));
}

/** Whether the stack can send the user and the password; 0 with the answer settled when it cannot. */
static int takes_credentials(const transfer *state, const hop_proxy *proxy) {
    if (download_transport_takes_credential(proxy->user) && download_transport_takes_credential(proxy->password)) {
        return 1;
    }
    const char *fix = proxy->variable == NULL
                          ? "give proxy_user and proxy_password as UTF-8"
                          : "set the variable to http://user:password@host:port with every character past ASCII "
                            "written as its UTF-8 bytes, such as %C3%A9, or to http://host:port";
    download_refuse(state->answer, fix, "%s holds a user or a password that is not UTF-8, so %s was not sent",
                    proxy->variable == NULL ? "the request's proxy" : proxy->variable, state->shown_url);
    mark(state, proxy, DOWNLOAD_PROXY_UNUSABLE);
    return 0;
}

static int take_variable(const transfer *state, hop_proxy *proxy) {
    if (!read_value(proxy)) {
        proxy->way = PROXY_NAMED;
        download_refuse(state->answer, VALUE_FIX, "%s holds no proxy's address that can be read, so %s was not sent",
                        proxy->variable, state->shown_url);
        mark(state, proxy, DOWNLOAD_PROXY_UNUSABLE);
        return 0;
    }
    if (!download_transport_takes_proxy(proxy->scheme)) {
        download_refuse(state->answer, "set the variable to an http proxy, http://host:port, or leave it empty",
                        "%s names a %s proxy, which this system has no way to speak to, so %s was not sent",
                        proxy->variable, proxy->scheme, state->shown_url);
        mark(state, proxy, DOWNLOAD_PROXY_UNUSABLE);
        return 0;
    }
    return takes_credentials(state, proxy);
}

static int choose_by_environment(const transfer *state, const char *url, hop_proxy *proxy) {
    download_origin target;
    if (!download_url_origin(url, &target)) {
        return 1;
    }
    found named = find_bypass(&target);
    if (named == FOUND_ONE) {
        proxy->way = PROXY_NONE;
        return 1;
    }
    if (named == FOUND_NONE && strcmp(target.scheme, "https") == 0) {
        named = find_variable(https_names, &proxy->variable, &proxy->value);
    }
    if (named == FOUND_NONE) {
        named = find_variable(all_names, &proxy->variable, &proxy->value);
    }
    if (named == FOUND_OUT_OF_MEMORY) {
        download_out_of_memory(state->answer);
        return 0;
    }
    return named == FOUND_NONE || take_variable(state, proxy);
}

int download_choose_proxy(const transfer *state, const char *url, hop_proxy *proxy) {
    const download_request *request = &state->request;
    memset(proxy, 0, sizeof *proxy);
    if (request->proxy != NULL) {
        proxy->way = PROXY_NAMED;
        proxy->scheme = schemes[0].name;
        proxy->user = request->proxy_user;
        proxy->password = request->proxy_password;
        return download_split_proxy(request->proxy, proxy->host, sizeof proxy->host, &proxy->port) &&
               takes_credentials(state, proxy);
    }
    if (download_goes_direct(url) || download_is_loopback_url(url)) {
        proxy->way = PROXY_NONE;
        return 1;
    }
    return choose_by_environment(state, url, proxy);
}

void download_release_proxy(hop_proxy *proxy) {
    download_release(proxy->value);
    proxy->value = NULL;
    proxy->user = NULL;
    proxy->password = NULL;
}

static const char *credentials_fix(const hop_proxy *proxy) {
    if (proxy->way != PROXY_NAMED) {
        return "give the proxy's user and password in the variable HTTPS_PROXY, as http://user:password@host:port, with "
               "every character of the two " ENCODING;
    }
    if (proxy->variable == NULL) {
        return "check the proxy's user and password";
    }
    return "set the variable to http://user:password@host:port, with every character of the two " ENCODING;
}

void download_refuse_tunnel(const transfer *state, const hop_proxy *proxy, long status) {
    char told[PROXY_TOLD_SIZE];
    const char *reason = status != 407         ? ""
                         : proxy->user != NULL ? ": it did not take the user and password it was given"
                                               : ": it asks for a user and a password";
    download_refuse(state->answer,
                    status == 407 ? credentials_fix(proxy) : "check that the proxy accepts a CONNECT tunnel to this host",
                    "%s refused the tunnel to %s with status %ld%s", tell_proxy(proxy, told), state->shown_url, status,
                    reason);
    mark(state, proxy, status == 407 ? DOWNLOAD_PROXY_WANTS_SIGN_IN : DOWNLOAD_PROXY_REFUSED_TUNNEL);
}

void download_refuse_by_proxy(const transfer *state, const hop_proxy *proxy, int wants_sign_in, const char *reason) {
    char told[PROXY_TOLD_SIZE];
    download_refuse(state->answer,
                    wants_sign_in ? credentials_fix(proxy) : "check that the proxy lets this machine reach that host",
                    "%s refused to carry %s: %s", tell_proxy(proxy, told), state->shown_url, reason);
    mark(state, proxy, wants_sign_in ? DOWNLOAD_PROXY_WANTS_SIGN_IN : DOWNLOAD_PROXY_REFUSED_TUNNEL);
}

static const char *unreached_fix(const hop_proxy *proxy) {
    return proxy->way != PROXY_NAMED ? "check the network and the proxy in the system's settings, then try again"
           : proxy->variable != NULL
               ? "check the network and the proxy the variable names, then try again"
               : "check the network and the proxy the request names, then try again";
}

void download_refuse_unreached_proxy(const transfer *state, const hop_proxy *proxy, const char *reason) {
    char told[PROXY_TOLD_SIZE];
    download_refuse(state->answer, unreached_fix(proxy), "%s could not be fetched: %s was not reached: %s",
                    state->shown_url, tell_proxy(proxy, told), reason);
    mark(state, proxy, DOWNLOAD_PROXY_NOT_REACHED);
}

void download_blame_unreached_proxy(const transfer *state, const hop_proxy *proxy) {
    char told[PROXY_TOLD_SIZE];
    download_answer *answer = state->answer;
    size_t length = strlen(answer->detail);
    snprintf(answer->detail + length, sizeof answer->detail - length, ": %s was not reached", tell_proxy(proxy, told));
    answer->fix = unreached_fix(proxy);
    mark(state, proxy, DOWNLOAD_PROXY_NOT_REACHED);
}

void download_refuse_unfetched(const transfer *state, const hop_proxy *proxy, const char *reason) {
    if (proxy->variable != NULL) {
        download_refuse(state->answer, "check the network and the proxy the variable names, then try again",
                        "%s could not be fetched through the proxy %s names: %s", state->shown_url, proxy->variable,
                        reason);
    } else {
        download_refuse(state->answer, DOWNLOAD_NETWORK_FIX, "%s could not be fetched: %s", state->shown_url, reason);
    }
}
