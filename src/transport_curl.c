#define _POSIX_C_SOURCE 200809L

#include "certificate.h"
#include "file_system.h"
#include "hooks.h"
#include "memory_internal.h"
#include "proxy.h"
#include "request.h"
#include "text.h"
#include "transport.h"
#include "url.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ERROR_BUFFER_SIZE 256
#define PROXY_URL_LIMIT (DOWNLOAD_HOST_LIMIT + 32)
#define FILES_TO_BEGIN 8
#define FIRST_SUPPORTED_VERSION 0x073600u
#define FIRST_WITH_QUICK_EXIT 0x075700u
#define OLD_LIBCURL_FIX "upgrade libcurl to 7.54 or later"

/**
 * @implNote The option, info and code numbers below, and the layout of struct curl_slist, are libcurl's public ABI
 * from curl.h, kept by curl's compatibility promise, so nothing is needed at build time. CURLOPT_PROTOCOLS is the
 * bitmask form, deprecated in 7.85 in favour of a string form older libraries lack, and still honoured.
 */
enum {
    CURLOPT_WRITEDATA = 10001,
    CURLOPT_URL = 10002,
    CURLOPT_PROXY = 10004,
    CURLOPT_ERRORBUFFER = 10010,
    CURLOPT_POSTFIELDS = 10015,
    CURLOPT_USERAGENT = 10018,
    CURLOPT_HTTPHEADER = 10023,
    CURLOPT_HEADERDATA = 10029,
    CURLOPT_CUSTOMREQUEST = 10036,
    CURLOPT_XFERINFODATA = 10057,
    CURLOPT_OPENSOCKETDATA = 10164,
    CURLOPT_CLOSESOCKETDATA = 10209,
    CURLOPT_PROXYUSERNAME = 10175,
    CURLOPT_PROXYPASSWORD = 10176,
    CURLOPT_NOPROXY = 10177,
    CURLOPT_POSTFIELDSIZE_LARGE = 30120,
    CURLOPT_WRITEFUNCTION = 20011,
    CURLOPT_HEADERFUNCTION = 20079,
    CURLOPT_OPENSOCKETFUNCTION = 20163,
    CURLOPT_CLOSESOCKETFUNCTION = 20208,
    CURLOPT_XFERINFOFUNCTION = 20219,
    CURLOPT_NOPROGRESS = 43,
    CURLOPT_NOBODY = 44,
    CURLOPT_FOLLOWLOCATION = 52,
    CURLOPT_HTTPPROXYTUNNEL = 61,
    CURLOPT_NOSIGNAL = 99,
    CURLOPT_PROXYAUTH = 111,
    CURLOPT_TIMEOUT_MS = 155,
    CURLOPT_CONNECTTIMEOUT_MS = 156,
    CURLOPT_PROTOCOLS = 181,
    CURLOPT_REDIR_PROTOCOLS = 182,
    CURLOPT_HEADEROPT = 229,
    CURLOPT_QUICK_EXIT = 322,
    CURLOPT_SOCKS5_AUTH = 267,
    CURLOPT_SUPPRESS_CONNECT_HEADERS = 265
};

enum { CURLINFO_STRING = 0x100000, CURLINFO_LONG = 0x200000 };
enum { CURLINFO_REDIRECT_URL = CURLINFO_STRING + 31, CURLINFO_HTTP_CONNECTCODE = CURLINFO_LONG + 22 };
enum { CURLINFO_SSL_VERIFYRESULT = CURLINFO_LONG + 13, CURLINFO_PROXY_SSL_VERIFYRESULT = CURLINFO_LONG + 47 };
enum { CURLINFO_PROXY_ERROR = CURLINFO_LONG + 59 };
enum {
    CURLPX_LONG_PASSWORD = 10,
    CURLPX_LONG_USER = 11,
    CURLPX_NO_AUTH = 12,
    CURLPX_RESOLVE_HOST = 27,
    CURLPX_USER_REJECTED = 33
};
enum { CURLPROTO_HTTP = 1, CURLPROTO_HTTPS = 2 };
enum { CURLAUTH_BASIC = 1, CURLHEADER_SEPARATE = 1, CURL_GLOBAL_DEFAULT = 3 };
enum {
    CURLE_OK = 0,
    CURLE_FAILED_INIT = 2,
    CURLE_COULDNT_RESOLVE_PROXY = 5,
    CURLE_COULDNT_RESOLVE_HOST = 6,
    CURLE_COULDNT_CONNECT = 7,
    CURLE_PARTIAL_FILE = 18,
    CURLE_OUT_OF_MEMORY = 27,
    CURLE_OPERATION_TIMEDOUT = 28,
    CURLE_PEER_FAILED_VERIFICATION_BEFORE_7_62 = 51,
    CURLE_PEER_FAILED_VERIFICATION = 60,
    CURLE_SSL_CACERT_BADFILE = 77,
    CURLE_PROXY = 97,
    CURLE_TOO_LARGE = 100
};

typedef struct curl_slist {
    char *data;
    struct curl_slist *next;
} curl_slist;

/** curl.h's curl_off_t: long where long is 64 bits, as curl's own headers choose, so callback types match exactly. */
#if defined(__LP64__)
typedef long curl_off_t;
#else
typedef long long curl_off_t;
#endif

/** curl.h's enum and struct, under their own names as curl_version_info_data is. */
typedef enum { CURLSOCKTYPE_IPCXN } curlsocktype;
struct curl_sockaddr {
    int family;
    int socktype;
    int protocol;
    unsigned int addrlen;
    struct sockaddr addr;
};
#define CURL_SOCKET_BAD (-1)

typedef void curl_handle;
typedef int (*curl_socket_function)(void *, curlsocktype, struct curl_sockaddr *);
typedef int (*curl_close_function)(void *, int);
typedef size_t (*curl_data_function)(char *, size_t, size_t, void *);
typedef int (*curl_progress_function)(void *, curl_off_t, curl_off_t, curl_off_t, curl_off_t);

typedef enum { CURLVERSION_FIRST = 0 } CURLversion;

/**
 * The first members of curl.h's struct, which every age of it starts with.
 *
 * @implNote The struct and enum keep curl.h's names, so the pointer type matches the function's own, which
 * -fsanitize=function checks on every call.
 */
typedef struct curl_version_info_data {
    CURLversion age;
    const char *version;
    unsigned int version_num;
} curl_version_info_data;

typedef struct curl_api {
    void *handle;
    int (*global_init)(long);
    curl_version_info_data *(*version_info)(CURLversion);
    curl_handle *(*easy_init)(void);
    int (*easy_setopt)(curl_handle *, int, ...);
    int (*easy_perform)(curl_handle *);
    int (*easy_getinfo)(curl_handle *, int, ...);
    void (*easy_cleanup)(curl_handle *);
    const char *(*easy_strerror)(int);
    curl_slist *(*slist_append)(curl_slist *, const char *);
    void (*slist_free_all)(curl_slist *);
} curl_api;

#if defined(__APPLE__)
static const char *const default_library_names[] = {"/usr/lib/libcurl.4.dylib", NULL};
#define MISSING_LIBCURL_FIX "restore /usr/lib/libcurl.4.dylib, which macOS itself ships"
#else
static const char *const default_library_names[] = {"libcurl.so.4", "libcurl.so", NULL};
#define MISSING_LIBCURL_FIX "install the libcurl package (libcurl4 on Debian and Ubuntu)"
#endif

/**
 * libcurl, loaded and initialised on first use and kept for the life of the process.
 *
 * @implNote Every access goes through load_api, which holds api_lock, so any thread may fetch, and curl_global_init,
 * which is not thread safe on older libraries, runs once under it. A load that failed is not remembered: what kept it,
 * as a lack of files or of memory or a package not yet installed, passes, and cannot be told for certain afterwards.
 */
static curl_api loaded_api;
static const char *library_name_override;
static pthread_mutex_t api_lock = PTHREAD_MUTEX_INITIALIZER;

#ifdef DOWNLOAD_TEST_HOOKS
void download_curl_use_library(const char *library_name) {
    pthread_mutex_lock(&api_lock);
    if (loaded_api.handle != NULL) {
        dlclose(loaded_api.handle);
    }
    memset(&loaded_api, 0, sizeof loaded_api);
    library_name_override = library_name;
    pthread_mutex_unlock(&api_lock);
}
#endif

/**
 * Whether this process may open fewer files than a lookup, a transfer's start and libcurl itself need at once: a pair
 * of sockets, the resolver's own, its files and the certificates.
 *
 * @implNote Neither libcurl nor the resolver tells that reason from any other, and what they opened is closed again by
 * the time they answer, so it is asked of the system.
 */
static int lacks_files_to_begin(void) {
    return download_lacks_open_files(FILES_TO_BEGIN);
}

static void refuse_for_open_files(transfer *state) {
    download_refuse_for_open_files(state->answer, state->shown_url, "was not reached");
}

static int resolve(void *handle, const char *symbol, void *slot) {
    void *address = dlsym(handle, symbol);
    memcpy(slot, &address, sizeof address);
    return address != NULL;
}

static int resolve_all(curl_api *api) {
    void *handle = api->handle;
    return resolve(handle, "curl_global_init", &api->global_init) &&
           resolve(handle, "curl_version_info", &api->version_info) &&
           resolve(handle, "curl_easy_init", &api->easy_init) &&
           resolve(handle, "curl_easy_setopt", &api->easy_setopt) &&
           resolve(handle, "curl_easy_perform", &api->easy_perform) &&
           resolve(handle, "curl_easy_getinfo", &api->easy_getinfo) &&
           resolve(handle, "curl_easy_cleanup", &api->easy_cleanup) &&
           resolve(handle, "curl_easy_strerror", &api->easy_strerror) &&
           resolve(handle, "curl_slist_append", &api->slist_append) &&
           resolve(handle, "curl_slist_free_all", &api->slist_free_all);
}

/** Why libcurl can or cannot be used; the first two failures pass, so the next transfer tries again. */
typedef enum load_result {
    LOADED,
    LOAD_LACKED_FILES,
    LOAD_OUT_OF_MEMORY,
    LOAD_FAILED
} load_result;

/** Whether the loader's message gives the system's own text for `error`, the one place where glibc tells it. */
static int message_tells(const char *message, int error) {
    char text[128];
    return message != NULL && strerror_r(error, text, sizeof text) == 0 && strstr(message, text) != NULL;
}

static load_result open_named(const char *name, void **handle) {
    errno = 0;
    *handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);
    if (*handle != NULL) {
        return LOADED;
    }
    int error = errno;
    const char *message = dlerror();
    if (error == ENOMEM || message_tells(message, ENOMEM)) {
        return LOAD_OUT_OF_MEMORY;
    }
    return error == EMFILE || message_tells(message, EMFILE) ? LOAD_LACKED_FILES : LOAD_FAILED;
}

/** Opens the first of the names that opens; a failure that passes ends the search, since that name may be there. */
static load_result open_library(void **handle) {
    if (library_name_override != NULL) {
        return open_named(library_name_override, handle);
    }
    load_result result = LOAD_FAILED;
    for (size_t index = 0; result == LOAD_FAILED && default_library_names[index] != NULL; index++) {
        result = open_named(default_library_names[index], handle);
    }
    return result;
}

static load_result start_library(void) {
    if (lacks_files_to_begin()) {
        return LOAD_LACKED_FILES;
    }
    load_result result = open_library(&loaded_api.handle);
    if (result == LOADED && (!resolve_all(&loaded_api) || loaded_api.global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)) {
        dlclose(loaded_api.handle);
        memset(&loaded_api, 0, sizeof loaded_api);
        result = LOAD_FAILED;
    }
    return result == LOAD_FAILED && lacks_files_to_begin() ? LOAD_LACKED_FILES : result;
}

/**
 * Loads libcurl's functions once and hands them out in *api, NULL unless LOADED.
 *
 * @implNote The files are asked for first: macOS's libcurl ends the whole process when its TLS library starts without one.
 */
static load_result load_api(const curl_api **api) {
    pthread_mutex_lock(&api_lock);
    load_result result = loaded_api.handle != NULL ? LOADED : start_library();
    *api = result == LOADED ? &loaded_api : NULL;
    pthread_mutex_unlock(&api_lock);
    return result;
}

/** One hop's exchange: the transfer it feeds, whether its answer is a redirect to follow, and when a byte last came. */
typedef struct hop {
    const curl_api *api;
    transfer *state;
    const char *url;
    int is_authorized;
    const hop_proxy *proxy;
    int is_in_head;
    int location_seen;
    int redirecting;
    int lacked_a_socket;
    int was_connected;
    unsigned long long last_activity;
} hop;

static int is_redirect(long status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

static int is_whole_line(const char *line, size_t length) {
    return length > 0 && line[length - 1] == '\n';
}

static int ends_the_head(const char *line, size_t length) {
    return length == 1 || (length == 2 && line[0] == '\r');
}

/**
 * The three digits a whole status line names its status by, 0 for none; its line feed, not a zero, ends it. A tab after
 * them is taken for the blank, as WinHTTP does.
 */
static long status_in(const char *line, size_t length) {
    const char *at = memchr(line, ' ', length);
    long status = 0;
    int digits = 0;
    if (at == NULL) {
        return 0;
    }
    while (*at == ' ') {
        at++;
    }
    for (; digits < 3 && *at >= '0' && *at <= '9'; digits++, at++) {
        status = status * 10 + (*at - '0');
    }
    return digits == 3 && (*at == ' ' || *at == '\t' || *at == '\r' || *at == '\n') ? status : 0;
}

static int begin_head(hop *current, const char *line, size_t length) {
    transfer *state = current->state;
    transfer_begin_response(state, status_in(line, length));
    current->is_in_head = 1;
    current->location_seen = 0;
    state->stop = state->status == 0 ? STOP_HEADER_NOT_ALLOWED : STOP_NONE;
    return state->stop == STOP_NONE;
}

/** Whether no whole head of a final answer, nor of a redirect to follow, came. */
static int lacks_a_head(const hop *current) {
    return !current->state->head_taken && !current->redirecting;
}

static int name_is(const char *line, size_t length, const char *name) {
    size_t name_length = strlen(name);
    return length > name_length && line[name_length] == ':' && download_equal_ignoring_case(line, name_length, name);
}

/** At the end of a head: a 1xx waits for the next, a redirect to follow is noted, any other is the final head. */
static int headers_end(hop *current) {
    transfer *state = current->state;
    current->is_in_head = 0;
    if (!transfer_end_header_lines(state)) {
        return 0;
    }
    if (state->status >= 100 && state->status <= 199) {
        return 1;
    }
    if (is_redirect(state->status) && transfer_follows_redirects(state) && current->location_seen) {
        current->redirecting = 1;
        return 1;
    }
    return transfer_take_head(state);
}

static int take_line(hop *current, const char *line, size_t length) {
    length -= length > 0 && line[length - 1] == '\n';
    length -= length > 0 && line[length - 1] == '\r';
    return transfer_take_header_line(current->state, line, length);
}

/**
 * @implNote libcurl hands a chunked answer's trailers, and the blank line ending them, to this callback too; once the
 * final head is taken, or a redirect's, they are ignored, so a trailer can neither declare a length nor answer an asked
 * header. A line without its line feed is one the connection closed inside, which from 8.18.0 on can be the lone
 * carriage return of the blank line, so it neither ends the head nor counts.
 */
static size_t take_header(char *line, size_t size, size_t count, void *context) {
    hop *current = context;
    size_t length = size * count;
    current->last_activity = download_now_milliseconds();
    if (!lacks_a_head(current) || !is_whole_line(line, length)) {
        return length;
    }
    if (!current->is_in_head && length >= 5 && strncmp(line, "HTTP/", 5) == 0) {
        return begin_head(current, line, length) ? length : 0;
    }
    if (ends_the_head(line, length)) {
        return headers_end(current) ? length : 0;
    }
    current->location_seen = current->location_seen || name_is(line, length, "location");
    return take_line(current, line, length) ? length : 0;
}

static size_t take_body(char *bytes, size_t size, size_t count, void *context) {
    hop *current = context;
    size_t length = size * count;
    current->last_activity = download_now_milliseconds();
    if (current->redirecting) {
        return length;
    }
    if (lacks_a_head(current)) {
        current->state->stop = STOP_BODY_WITHOUT_HEAD;
        return 0;
    }
    return transfer_take(current->state, (const uint8_t *)bytes, length) ? length : 0;
}

/**
 * Polled by libcurl while it waits as well as while bytes flow, at least once a second: where the token and the idle
 * deadline are checked, since neither has an option of its own.
 */
static int watch_progress(void *context, curl_off_t download_total, curl_off_t download_now, curl_off_t upload_total,
                          curl_off_t upload_now) {
    hop *current = context;
    transfer *state = current->state;
    (void)download_total;
    (void)download_now;
    (void)upload_total;
    (void)upload_now;
    if (transfer_is_cancelled(state)) {
        state->stop = STOP_CANCELLED;
        return 1;
    }
    unsigned idle = state->request.idle_milliseconds;
    if (idle != 0 && download_now_milliseconds() - current->last_activity >= idle) {
        state->stop = STOP_IDLE;
        return 1;
    }
    return 0;
}

static void overwrite_header_lines(curl_slist *headers) {
    for (curl_slist *line = headers; line != NULL; line = line->next) {
        download_overwrite(line->data, strlen(line->data));
    }
}

/** @implNote libcurl takes `Name:` as an order to leave the header out, and `Name;` as one with an empty value. */
static void write_empty_value_for_libcurl(char *line) {
    char *colon = strchr(line, ':');
    if (colon != NULL && colon[1 + strspn(colon + 1, " \t")] == 0) {
        colon[0] = ';';
        colon[1] = 0;
    }
}

/** Appends name and value as one line; 0 when memory ran out, for the line or for libcurl's list. */
static int append_header(const curl_api *api, curl_slist **headers, const char *name, const char *value) {
    size_t size = strlen(name) + strlen(value) + 1;
    char *line = download_allocate(size);
    if (line == NULL) {
        return 0;
    }
    snprintf(line, size, "%s%s", name, value);
    write_empty_value_for_libcurl(line);
    curl_slist *grown = api->slist_append(*headers, line);
    download_release(line);
    *headers = grown != NULL ? grown : *headers;
    return grown != NULL;
}

/** Keeps libcurl from adding a header of its own, given as `Name:`; 0 when memory ran out. */
static int withhold(const curl_api *api, curl_slist **headers, const char *name) {
    curl_slist *grown = api->slist_append(*headers, name);
    *headers = grown != NULL ? grown : *headers;
    return grown != NULL;
}

/** @implNote Of a body the request gives no type libcurl says it is a form, and of a large one it asks leave first. */
static int withhold_unnamed_headers(const curl_api *api, const download_request *request, curl_slist **headers) {
    int names_no_type = !download_request_is_get(request) && request->content_type == NULL;
    return withhold(api, headers, "Accept:") && withhold(api, headers, "Expect:") &&
           (!names_no_type || withhold(api, headers, "Content-Type:"));
}

/** The request's header lines; *built is 0 when memory ran out. */
static curl_slist *request_headers(const curl_api *api, const hop *current, int *built) {
    const download_request *request = &current->state->request;
    curl_slist *headers = NULL;
    const char *const names[] = {"If-None-Match: ", "If-Modified-Since: ", "Authorization: ", "Content-Type: "};
    const char *const values[] = {request->etag, request->last_modified,
                                  current->is_authorized ? request->authorization : NULL, request->content_type};
    *built = withhold_unnamed_headers(api, request, &headers);
    for (size_t index = 0; index < sizeof names / sizeof names[0] && *built; index++) {
        *built = values[index] == NULL || append_header(api, &headers, names[index], values[index]);
    }
    for (size_t index = 0; request->header_lines != NULL && request->header_lines[index] != NULL && *built; index++) {
        *built = append_header(api, &headers, "", request->header_lines[index]);
    }
    const char *const *secret = current->is_authorized ? request->secret_header_lines : NULL;
    for (size_t index = 0; secret != NULL && secret[index] != NULL && *built; index++) {
        *built = append_header(api, &headers, "", secret[index]);
    }
    return headers;
}

/**
 * Sends the request's own method and body. POSTFIELDSIZE_LARGE comes first so libcurl never measures the body as
 * text, and an empty body is still sent as one so the request carries a Content-Length of 0.
 */
static int configure_write(const curl_api *api, curl_handle *curl, const download_request *request) {
    if (download_request_is_head(request)) {
        return api->easy_setopt(curl, CURLOPT_NOBODY, 1L) == CURLE_OK;
    }
    if (request->body_length == 0 && !download_request_tells_an_empty_body(request)) {
        return api->easy_setopt(curl, CURLOPT_CUSTOMREQUEST, download_request_method(request)) == CURLE_OK;
    }
    curl_off_t length = (curl_off_t)request->body_length;
    const char *bytes = request->body_length == 0 ? "" : (const char *)request->body;
    return api->easy_setopt(curl, CURLOPT_CUSTOMREQUEST, download_request_method(request)) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, length) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_POSTFIELDS, bytes) == CURLE_OK;
}

char *download_environment_text(const char *name, int *out_of_memory) {
    const char *text = getenv(name);
    if (text == NULL || text[0] == 0) {
        return NULL;
    }
    char *copy = download_copy_text(text, strlen(text));
    *out_of_memory = copy == NULL;
    return copy;
}

int download_transport_takes_credential(const char *text) {
    (void)text;
    return 1;
}

/** @implNote libcurl speaks to every kind; one built without TLS to a proxy says so when it is asked. */
int download_transport_takes_proxy(const char *scheme) {
    (void)scheme;
    return 1;
}

/**
 * Keeps a SOCKS5 proxy from being offered the user's own Kerberos sign-in, which libcurl offers unasked; 0 when this
 * libcurl cannot be kept from it.
 *
 * @implNote The option came with 7.55.0, so the one older version taken, 7.54, does not know it.
 */
static int withhold_own_sign_in(const curl_api *api, curl_handle *curl, const hop_proxy *proxy) {
    return proxy->way != PROXY_NAMED || strncmp(proxy->scheme, "socks5", strlen("socks5")) != 0 ||
           api->easy_setopt(curl, CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_BASIC) == CURLE_OK;
}

static void refuse_own_sign_in(const transfer *state, const hop_proxy *proxy) {
    download_refuse(state->answer,
                    "upgrade libcurl to 7.55 or later, or set the variable to a proxy that is not socks5",
                    "%s names a %s proxy, which this libcurl would offer your own sign-in, so %s was not sent",
                    proxy->variable, proxy->scheme, state->shown_url);
}

/**
 * @implNote A proxy is a tunnel and nothing else: an http one is always asked for a CONNECT. The empty proxy and the
 * empty no-proxy list keep libcurl from reading the environment, which proxy.c has read. The request's own headers stay
 * inside the tunnel and the proxy's answer never reaches the header callback by what is set in configure.
 */
static int configure_proxy(const curl_api *api, curl_handle *curl, const hop_proxy *proxy) {
    if (proxy->way != PROXY_NAMED) {
        return api->easy_setopt(curl, CURLOPT_PROXY, "") == CURLE_OK;
    }
    char url[PROXY_URL_LIMIT];
    snprintf(url, sizeof url, "%s://%s:%u", proxy->scheme, proxy->host, proxy->port);
    int set = api->easy_setopt(curl, CURLOPT_PROXY, url) == CURLE_OK &&
              api->easy_setopt(curl, CURLOPT_HTTPPROXYTUNNEL, 1L) == CURLE_OK &&
              api->easy_setopt(curl, CURLOPT_NOPROXY, "") == CURLE_OK;
    if (set && proxy->user != NULL) {
        set = api->easy_setopt(curl, CURLOPT_PROXYUSERNAME, proxy->user) == CURLE_OK &&
              api->easy_setopt(curl, CURLOPT_PROXYPASSWORD, proxy->password) == CURLE_OK &&
              api->easy_setopt(curl, CURLOPT_PROXYAUTH, (long)CURLAUTH_BASIC) == CURLE_OK;
    }
    return set;
}

static host_address address_of(const struct curl_sockaddr *resolved) {
    host_address host;
    memset(&host, 0, sizeof host);
    if (resolved->family == AF_INET) {
        host.kind = HOST_IPV4;
        memcpy(host.bytes, &((const struct sockaddr_in *)(const void *)&resolved->addr)->sin_addr, 4);
    } else if (resolved->family == AF_INET6) {
        host.kind = HOST_IPV6;
        memcpy(host.bytes, &((const struct sockaddr_in6 *)(const void *)&resolved->addr)->sin6_addr, 16);
    }
    return host;
}

/** @implNote Every socket is opened here, since libcurl does not tell why the system gave it none. */
static int open_socket(void *context, curlsocktype purpose, struct curl_sockaddr *resolved) {
    hop *current = context;
    (void)purpose;
    int opened = socket(resolved->family, resolved->socktype, resolved->protocol);
    current->lacked_a_socket = opened < 0 && errno == EMFILE;
    if (opened >= 0) {
        fcntl(opened, F_SETFD, FD_CLOEXEC);
    }
    return opened;
}

/** @implNote A closing socket still tells whether it ever connected, which every libcurl reports in its own way. */
static int close_socket(void *context, int opened) {
    hop *current = context;
    struct sockaddr_storage peer;
    socklen_t length = sizeof peer;
    if (getpeername(opened, (struct sockaddr *)&peer, &length) == 0) {
        current->was_connected = 1;
    }
    return close(opened);
}

static int open_direct_socket(void *context, curlsocktype purpose, struct curl_sockaddr *resolved) {
    const hop *current = context;
    host_address connected = address_of(resolved);
    return download_is_address_of(current->url, &connected) ? open_socket(context, purpose, resolved) : CURL_SOCKET_BAD;
}

/**
 * Opens the hop's sockets, a plain http one's only to the address its url writes.
 *
 * @implNote An older libcurl asks the resolver for localhost, which a DNS search domain can answer with another
 * machine, so the address is judged as the socket is opened.
 */
static int configure_sockets(const curl_api *api, curl_handle *curl, hop *current) {
    curl_socket_function opener = download_goes_direct(current->url) ? open_direct_socket : open_socket;
    return api->easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, opener) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_OPENSOCKETDATA, (void *)current) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_CLOSESOCKETFUNCTION, (curl_close_function)close_socket) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_CLOSESOCKETDATA, (void *)current) == CURLE_OK;
}

static long remaining_deadline(const transfer *state, unsigned long long started) {
    unsigned deadline = state->request.deadline_milliseconds;
    if (deadline == 0) {
        return 0;
    }
    unsigned long long spent = download_now_milliseconds() - started;
    return spent >= deadline ? 1L : (long)(deadline - spent);
}

static int configure_limits(const curl_api *api, curl_handle *curl, const transfer *state, hop *current,
                            unsigned long long started) {
    curl_progress_function progress = watch_progress;
    return api->easy_setopt(curl, CURLOPT_TIMEOUT_MS, remaining_deadline(state, started)) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)download_connect_milliseconds(&state->request)) ==
               CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_NOPROGRESS, 0L) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, progress) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_XFERINFODATA, (void *)current) == CURLE_OK;
}

/**
 * Lets a request that ends while its name is looked up leave the lookup behind, where libcurl can.
 *
 * @implNote libcurl otherwise waits until the resolver gives up. The thread left behind releases what it holds itself,
 * and libcurl stays loaded for it.
 */
static int leave_lookups_behind(const curl_api *api, curl_handle *curl) {
    return api->version_info(CURLVERSION_FIRST)->version_num < FIRST_WITH_QUICK_EXIT ||
           api->easy_setopt(curl, CURLOPT_QUICK_EXIT, 1L) == CURLE_OK;
}

static int configure(const curl_api *api, curl_handle *curl, hop *current, curl_slist *headers, char *error_buffer,
                     unsigned long long started) {
    const download_request *request = &current->state->request;
    long protocols = download_starts_with_ignoring_case(current->url, "http:") ? CURLPROTO_HTTP : CURLPROTO_HTTPS;
    curl_data_function header_function = take_header;
    curl_data_function body_function = take_body;
    return api->easy_setopt(curl, CURLOPT_URL, current->url) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_PROTOCOLS, protocols) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, protocols) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) == CURLE_OK &&
           (download_request_is_get(request) || configure_write(api, curl, request)) &&
           api->easy_setopt(curl, CURLOPT_HEADEROPT, (long)CURLHEADER_SEPARATE) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L) == CURLE_OK &&
           configure_proxy(api, curl, current->proxy) && configure_sockets(api, curl, current) &&
           configure_limits(api, curl, current->state, current, started) &&
           api->easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) == CURLE_OK && leave_lookups_behind(api, curl) &&
           (!current->state->consumer.names_the_library ||
            api->easy_setopt(curl, CURLOPT_USERAGENT, DOWNLOAD_USER_AGENT) == CURLE_OK) &&
           api->easy_setopt(curl, CURLOPT_ERRORBUFFER, error_buffer) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_function) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_HEADERDATA, (void *)current) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_WRITEFUNCTION, body_function) == CURLE_OK &&
           api->easy_setopt(curl, CURLOPT_WRITEDATA, (void *)current) == CURLE_OK &&
           (headers == NULL || api->easy_setopt(curl, CURLOPT_HTTPHEADER, headers) == CURLE_OK);
}

/** The proxy's answer to the CONNECT when it was not a 2xx, 0 when there was none or it opened the tunnel. */
static long refused_tunnel_status(const curl_api *api, curl_handle *curl) {
    long status = 0;
    if (api->easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &status) != CURLE_OK) {
        return 0;
    }
    return status >= 200 && status <= 299 ? 0 : status;
}

static void settle_timeout(transfer *state, unsigned long long started) {
    unsigned deadline = state->request.deadline_milliseconds;
    int past_deadline = deadline != 0 && download_now_milliseconds() - started + 50u >= deadline;
    transfer_settle_timed_out(state, past_deadline || state->head_taken ? DOWNLOAD_CUT_DEADLINE : DOWNLOAD_CUT_CONNECT);
}

/** @implNote libcurl reports a connection that closes inside the head as a success, or as short of a length it read. */
static int ended_before_its_head(const hop *current, int code) {
    return lacks_a_head(current) && (code == CURLE_OK || code == CURLE_PARTIAL_FILE);
}

/**
 * Whether a header line passed the 100 KB libcurl takes of one, which ends the transfer before the library sees it.
 *
 * @implNote An older libcurl, 8.5.0 among them, tells it as a lack of memory and nothing sets the two apart, so that
 * code counts only once the head has begun.
 */
static int met_a_line_too_long(const hop *current, int code) {
    return current->is_in_head && (code == CURLE_TOO_LARGE || code == CURLE_OUT_OF_MEMORY);
}

static int failed_to_begin(int code) {
    return code == CURLE_FAILED_INIT || code == CURLE_COULDNT_RESOLVE_PROXY || code == CURLE_COULDNT_RESOLVE_HOST ||
           code == CURLE_OUT_OF_MEMORY || code == CURLE_SSL_CACERT_BADFILE;
}

static int is_certificate_refused(int code) {
    return code == CURLE_PEER_FAILED_VERIFICATION || code == CURLE_PEER_FAILED_VERIFICATION_BEFORE_7_62;
}

/** The numbers OpenSSL's x509_vfy.h gives what a check of a certificate found, LibreSSL's as well. */
static unsigned fault_of_the_check(long result) {
    switch (result) {
        case 2:
        case 18:
        case 19:
        case 20:
        case 21:
            return DOWNLOAD_CERTIFICATE_UNTRUSTED;
        case 9:
        case 10:
            return DOWNLOAD_CERTIFICATE_OUT_OF_DATE;
        case 62:
        case 64:
            return DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME;
        default:
            return DOWNLOAD_CERTIFICATE_UNACCEPTABLE;
    }
}

/** @implNote libcurl compares the name itself, and says a mismatch only in its text. */
static int tells_another_name(const char *reason) {
    return strstr(reason, "subject name") != NULL && strstr(reason, "match") != NULL;
}

/** Whether the refused certificate is an https proxy's own: no tunnel stood yet. */
static int is_proxys_certificate(const curl_api *api, curl_handle *curl, const hop_proxy *proxy) {
    long tunnel = 0;
    return proxy->way == PROXY_NAMED && strcmp(proxy->scheme, "https") == 0 &&
           api->easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &tunnel) == CURLE_OK && tunnel == 0;
}

static void refuse_certificate(const curl_api *api, curl_handle *curl, const hop *current, const char *reason) {
    int is_proxys = is_proxys_certificate(api, curl, current->proxy);
    long result = 0;
    api->easy_getinfo(curl, is_proxys ? CURLINFO_PROXY_SSL_VERIFYRESULT : CURLINFO_SSL_VERIFYRESULT, &result);
    unsigned fault = tells_another_name(reason) ? DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME : fault_of_the_check(result);
    download_refuse_certificate(current->state, current->url,
                                is_proxys ? CERTIFICATE_OF_THE_PROXY : CERTIFICATE_OF_THE_SERVER, fault, reason);
}

/** @implNote Before 7.73 libcurl tells a SOCKS proxy's refusal as a connection that failed, and not why. */
static int refused_by_socks(const hop *current, int code) {
    return code == CURLE_PROXY || (code == CURLE_COULDNT_CONNECT && current->was_connected);
}

static int is_about_the_login(long proxy_error) {
    return proxy_error == CURLPX_NO_AUTH || proxy_error == CURLPX_USER_REJECTED || proxy_error == CURLPX_LONG_USER ||
           proxy_error == CURLPX_LONG_PASSWORD;
}

/** Settles a failure that was the named proxy's; 0 for one that was not. */
static int settle_proxy_failure(const curl_api *api, curl_handle *curl, const hop *current, int code,
                                const char *reason) {
    long proxy_error = 0;
    if (current->proxy->way != PROXY_NAMED) {
        return 0;
    }
    if (code == CURLE_PROXY) {
        api->easy_getinfo(curl, CURLINFO_PROXY_ERROR, &proxy_error);
    }
    if (proxy_error == CURLPX_RESOLVE_HOST) {
        return 0;
    }
    if (refused_by_socks(current, code)) {
        download_refuse_by_proxy(current->state, current->proxy, is_about_the_login(proxy_error), reason);
        return 1;
    }
    if (code == CURLE_COULDNT_RESOLVE_PROXY || code == CURLE_COULDNT_CONNECT) {
        download_refuse_unreached_proxy(current->state, current->proxy, reason);
        return 1;
    }
    return 0;
}

static void settle_failure(const curl_api *api, curl_handle *curl, const hop *current, int code,
                           const char *error_buffer, unsigned long long started) {
    transfer *state = current->state;
    long tunnel = refused_tunnel_status(api, curl);
    const char *reason = error_buffer[0] != 0 ? error_buffer : api->easy_strerror(code);
    if (tunnel != 0) {
        download_refuse_tunnel(state, current->proxy, tunnel);
    } else if (code == CURLE_PARTIAL_FILE && state->declared_known) {
        transfer_settle_cut(state, DOWNLOAD_CUT_SHORT);
    } else if (code == CURLE_OPERATION_TIMEDOUT) {
        settle_timeout(state, started);
    } else if (met_a_line_too_long(current, code)) {
        state->stop = STOP_HEAD_TOO_LARGE;
        transfer_settle_stopped(state);
    } else if (current->lacked_a_socket || (failed_to_begin(code) && lacks_files_to_begin())) {
        refuse_for_open_files(state);
    } else if (is_certificate_refused(code)) {
        refuse_certificate(api, curl, current, reason);
    } else if (!settle_proxy_failure(api, curl, current, code, reason)) {
        download_refuse_unfetched(state, current->proxy, reason);
        if (code == CURLE_COULDNT_RESOLVE_HOST) {
            download_mark_host_unresolved(state->answer);
        }
    }
}

typedef enum hop_outcome {
    HOP_SETTLED,
    HOP_REDIRECTED
} hop_outcome;

/** The url the redirect names, copied; NULL with the answer settled when it names none or memory ran out. */
static char *redirect_target(const curl_api *api, curl_handle *curl, transfer *state) {
    const char *target = NULL;
    if (api->easy_getinfo(curl, CURLINFO_REDIRECT_URL, &target) != CURLE_OK || target == NULL) {
        download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected to a url it may not follow",
                        state->shown_url);
        return NULL;
    }
    char *copy = download_copy_text(target, strlen(target));
    if (copy == NULL) {
        download_out_of_memory(state->answer);
    }
    return copy;
}

static int ran_out_of_time(const download_answer *answer) {
    return answer->outcome == DOWNLOAD_CUT_OFF && answer->cut != DOWNLOAD_CUT_SHORT;
}

static hop_outcome settle_hop(const curl_api *api, curl_handle *curl, hop *current, int code,
                              const char *error_buffer, unsigned long long started, char **next) {
    transfer *state = current->state;
    if (state->stop != STOP_NONE) {
        transfer_settle_stopped(state);
    } else if (ended_before_its_head(current, code)) {
        download_refuse_unfetched(state, current->proxy, "the connection closed before the head of its answer ended");
    } else if (code == CURLE_OK && current->redirecting) {
        *next = redirect_target(api, curl, state);
        return *next != NULL ? HOP_REDIRECTED : HOP_SETTLED;
    } else if (code == CURLE_OK) {
        transfer_settle_completed(state);
    } else {
        settle_failure(api, curl, current, code, error_buffer, started);
    }
    if (ran_out_of_time(state->answer) && current->proxy->way == PROXY_NAMED && !current->was_connected) {
        download_blame_unreached_proxy(state, current->proxy);
    }
    return HOP_SETTLED;
}

static hop_outcome perform_hop_through(const curl_api *api, hop *current, unsigned long long started, char **next) {
    curl_handle *curl = api->easy_init();
    if (curl == NULL && lacks_files_to_begin()) {
        refuse_for_open_files(current->state);
        return HOP_SETTLED;
    }
    if (curl == NULL) {
        download_refuse(current->state->answer, DOWNLOAD_NETWORK_FIX, "libcurl could not start a transfer for %s",
                        current->state->shown_url);
        return HOP_SETTLED;
    }
    char error_buffer[ERROR_BUFFER_SIZE] = "";
    int built = 0;
    hop_outcome outcome = HOP_SETTLED;
    curl_slist *headers = request_headers(api, current, &built);
    if (!built) {
        download_out_of_memory(current->state->answer);
    } else if (!withhold_own_sign_in(api, curl, current->proxy)) {
        refuse_own_sign_in(current->state, current->proxy);
    } else if (!configure(api, curl, current, headers, error_buffer, started)) {
        download_refuse(current->state->answer, OLD_LIBCURL_FIX, "libcurl refused the options for %s",
                        current->state->shown_url);
    } else {
        current->last_activity = download_now_milliseconds();
        outcome = settle_hop(api, curl, current, api->easy_perform(curl), error_buffer, started, next);
    }
    overwrite_header_lines(headers);
    api->slist_free_all(headers);
    api->easy_cleanup(curl);
    return outcome;
}

static hop_outcome perform_hop(const curl_api *api, hop *current, unsigned long long started, char **next) {
    hop_proxy proxy;
    current->proxy = &proxy;
    hop_outcome outcome = download_choose_proxy(current->state, current->url, &proxy)
                              ? perform_hop_through(api, current, started, next)
                              : HOP_SETTLED;
    download_release_proxy(&proxy);
    current->proxy = NULL;
    return outcome;
}

static int is_supported(const curl_api *api, transfer *state) {
    const curl_version_info_data *version = api->version_info(CURLVERSION_FIRST);
    if (version != NULL && version->version_num >= FIRST_SUPPORTED_VERSION) {
        return 1;
    }
    download_refuse(state->answer, OLD_LIBCURL_FIX, "libcurl %s is older than 7.54, so %s is not fetched with it",
                    version == NULL || version->version == NULL ? "of an unknown version" : version->version,
                    state->shown_url);
    return 0;
}

static void take_hops(const curl_api *api, transfer *state) {
    unsigned long long started = download_now_milliseconds();
    char *current_url = NULL;
    for (int hop_index = 0; hop_index <= DOWNLOAD_MAXIMUM_REDIRECTS; hop_index++) {
        const char *url = current_url != NULL ? current_url : state->request.url;
        hop current = {api, state, url, download_same_origin(state->request.url, url), NULL, 0, 0, 0, 0, 0, 0};
        char *next = NULL;
        hop_outcome outcome = perform_hop(api, &current, started, &next);
        int follows = outcome == HOP_REDIRECTED && download_may_follow(&state->request, url, next);
        download_release(current_url);
        current_url = next;
        if (outcome == HOP_SETTLED) {
            return;
        }
        if (!follows) {
            download_release(current_url);
            download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected to a url it may not follow",
                            state->shown_url);
            return;
        }
    }
    download_release(current_url);
    download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected more than %d times", state->shown_url,
                    DOWNLOAD_MAXIMUM_REDIRECTS);
}

static void refuse_unloaded(transfer *state, load_result result) {
    if (result == LOAD_OUT_OF_MEMORY) {
        download_out_of_memory(state->answer);
    } else if (result == LOAD_LACKED_FILES) {
        refuse_for_open_files(state);
    } else {
        download_refuse(state->answer, MISSING_LIBCURL_FIX, "libcurl could not be loaded, so %s cannot be fetched",
                        state->shown_url);
    }
}

void download_transport_run(transfer *state) {
    const curl_api *api = NULL;
    load_result result = load_api(&api);
    if (result != LOADED) {
        refuse_unloaded(state, result);
    } else if (is_supported(api, state)) {
        take_hops(api, state);
    }
}
