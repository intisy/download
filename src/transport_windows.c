#include "cancel_internal.h"
#include "certificate.h"
#include "hooks.h"
#include "kept_session_windows.h"
#include "memory_internal.h"
#include "proxy.h"
#include "request.h"
#include "transport.h"
#include "url.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <windows.h>
#include <shlwapi.h>
#include <winhttp.h>

#define READ_CHUNK 65536
#define URL_LIMIT 4096
#define METHOD_CAPACITY 17
#define BODY_LIMIT 0x7FFFFFFFu
#define PROXY_NAME_LIMIT (DOWNLOAD_HOST_LIMIT + 8)

#define SIGN_IN_FIX                                                                                               \
    "update Windows: this one can neither keep its user's sign-in to the system's own proxy nor send none at all"

/**
 * One request's handles; `sign_in_unkept` is set when Windows takes no option that keeps its user's sign-in, and
 * `out_of_memory` when memory ran out.
 */
typedef struct winhttp_handles {
    HINTERNET session;
    HINTERNET connection;
    HINTERNET request;
    int sign_in_unkept;
    int out_of_memory;
} winhttp_handles;

typedef struct url_parts {
    wchar_t *wide_url;
    wchar_t *host;
    wchar_t *path;
    INTERNET_PORT port;
    int secure;
} url_parts;

typedef enum split_result {
    SPLIT_OK,
    SPLIT_MALFORMED,
    SPLIT_OUT_OF_MEMORY
} split_result;

/** text as UTF-16, freed; NULL when it is not UTF-8, or with *out_of_memory set to 1 when memory ran out. */
static wchar_t *to_wide_reporting(const char *text, int *out_of_memory) {
    *out_of_memory = 0;
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    if (length <= 0) {
        return NULL;
    }
    wchar_t *wide = download_allocate((size_t)length * sizeof(wchar_t));
    *out_of_memory = wide == NULL;
    if (wide != NULL && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, wide, length) <= 0) {
        download_release(wide);
        return NULL;
    }
    return wide;
}

static char *to_utf8(const wchar_t *wide) {
    int length = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (length <= 0) {
        return NULL;
    }
    char *narrow = download_allocate((size_t)length);
    if (narrow != NULL && WideCharToMultiByte(CP_UTF8, 0, wide, -1, narrow, length, NULL, NULL) <= 0) {
        download_release(narrow);
        return NULL;
    }
    return narrow;
}

/** The variable `name` in UTF-16; NULL when it is empty or not set, or with *out_of_memory set when memory ran out. */
static wchar_t *wide_environment_text(const wchar_t *name, int *out_of_memory) {
    DWORD size = GetEnvironmentVariableW(name, NULL, 0);
    while (size > 1) {
        wchar_t *text = download_allocate(size * sizeof(wchar_t));
        if (text == NULL) {
            *out_of_memory = 1;
            return NULL;
        }
        DWORD length = GetEnvironmentVariableW(name, text, size);
        if (length > 0 && length < size) {
            return text;
        }
        download_release(text);
        size = length;
    }
    return NULL;
}

char *download_environment_text(const char *name, int *out_of_memory) {
    wchar_t *wide_name = to_wide_reporting(name, out_of_memory);
    wchar_t *wide = wide_name == NULL ? NULL : wide_environment_text(wide_name, out_of_memory);
    char *text = wide == NULL ? NULL : to_utf8(wide);
    *out_of_memory = *out_of_memory || (wide != NULL && text == NULL);
    download_release(wide_name);
    download_release(wide);
    return text;
}

/** @implNote WinHTTP takes a user and a password as UTF-16, which bytes that are no UTF-8 do not become. */
int download_transport_takes_credential(const char *text) {
    return text == NULL || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0) > 0;
}

/** @implNote WinHTTP speaks to an http proxy alone: neither SOCKS nor TLS to the proxy itself. */
int download_transport_takes_proxy(const char *scheme) {
    return strcmp(scheme, "http") == 0;
}

static wchar_t *copy_wide(const wchar_t *text, size_t length) {
    wchar_t *copy = download_allocate((length + 1) * sizeof(wchar_t));
    if (copy != NULL) {
        wmemcpy(copy, text, length);
        copy[length] = 0;
    }
    return copy;
}

static void free_parts(url_parts *parts) {
    download_release(parts->wide_url);
    download_release(parts->host);
    download_release(parts->path);
}

static size_t without_fragment(const wchar_t *path, size_t length) {
    for (size_t index = 0; index < length; index++) {
        if (path[index] == L'#') {
            return index;
        }
    }
    return length;
}

/** Splits wide_url, which parts then owns: MALFORMED when it is neither an https url nor an http one. */
static split_result split_url(wchar_t *wide_url, url_parts *parts) {
    memset(parts, 0, sizeof *parts);
    parts->wide_url = wide_url;
    URL_COMPONENTS components;
    memset(&components, 0, sizeof components);
    components.dwStructSize = sizeof components;
    components.dwHostNameLength = (DWORD)-1;
    components.dwUrlPathLength = (DWORD)-1;
    components.dwExtraInfoLength = (DWORD)-1;
    if (parts->wide_url == NULL || !WinHttpCrackUrl(parts->wide_url, 0, 0, &components)) {
        return SPLIT_MALFORMED;
    }
    int is_http = components.nScheme == INTERNET_SCHEME_HTTPS || components.nScheme == INTERNET_SCHEME_HTTP;
    if (!is_http || components.dwHostNameLength == 0) {
        return SPLIT_MALFORMED;
    }
    size_t path_length = without_fragment(components.lpszUrlPath,
                                          (size_t)components.dwUrlPathLength + components.dwExtraInfoLength);
    parts->host = copy_wide(components.lpszHostName, components.dwHostNameLength);
    parts->path = path_length == 0 ? copy_wide(L"/", 1) : copy_wide(components.lpszUrlPath, path_length);
    parts->port = components.nPort;
    parts->secure = components.nScheme == INTERNET_SCHEME_HTTPS;
    return parts->host != NULL && parts->path != NULL ? SPLIT_OK : SPLIT_OUT_OF_MEMORY;
}

/**
 * The idle and overall deadlines are the bounds of each wait below, so WinHTTP's own send and receive timeouts are
 * left unbounded; they fire only on a grid of about four seconds (measured on Windows 11), too coarse for either.
 */
static int set_timeouts(HINTERNET session, const download_request *request) {
    int connect = (int)download_connect_milliseconds(request);
    return WinHttpSetTimeouts(session, connect, connect, 0, 0) != 0;
}

/**
 * @implNote Redirects are followed by hand because WinHTTP answers a redirect loop and a redirect it will not follow
 * with the one error, and every hop must be checked against the request's rules before it is taken.
 */
static int disable_redirects(HINTERNET request) {
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    return WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof policy) != 0;
}

/** The method as UTF-16 in method, which holds the 16 capital letters a request may name and a terminator. */
static void wide_method(const download_request *request, wchar_t *method, size_t capacity) {
    const char *narrow = download_request_method(request);
    size_t index = 0;
    for (; narrow[index] != 0 && index + 1 < capacity; index++) {
        method[index] = (wchar_t)narrow[index];
    }
    method[index] = 0;
}

static int set_proxy_credentials(const hop_proxy *proxy, HINTERNET handle, int *out_of_memory) {
    int no_password_memory;
    wchar_t *user = to_wide_reporting(proxy->user, out_of_memory);
    wchar_t *password = to_wide_reporting(proxy->password, &no_password_memory);
    *out_of_memory = *out_of_memory || no_password_memory;
    int set = user != NULL && password != NULL &&
              WinHttpSetCredentials(handle, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, user, password,
                                    NULL);
    download_release(user);
    download_release(password);
    return set;
}

/**
 * @implNote The named proxy is set on the request as one `host:port`, its host a name or an address and nothing a
 * proxy list could read as more, with no bypass list, so WinHTTP sends an https request through it as a CONNECT
 * tunnel and runs TLS to the target inside it; the one host it still goes to directly, loopback, is refused before
 * this (url.c). Credentials are set before the request is sent, so the tunnel's first CONNECT already carries them.
 */
static int use_proxy(const hop_proxy *proxy, HINTERNET handle, int *out_of_memory) {
    wchar_t name[PROXY_NAME_LIMIT];
    _snwprintf(name, PROXY_NAME_LIMIT, L"%hs:%u", proxy->host, proxy->port);
    name[PROXY_NAME_LIMIT - 1] = 0;
    WINHTTP_PROXY_INFO info;
    info.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    info.lpszProxy = name;
    info.lpszProxyBypass = WINHTTP_NO_PROXY_BYPASS;
    if (!WinHttpSetOption(handle, WINHTTP_OPTION_PROXY, &info, sizeof info)) {
        return 0;
    }
    return proxy->user == NULL || set_proxy_credentials(proxy, handle, out_of_memory);
}

#ifdef DOWNLOAD_TEST_HOOKS
static const wchar_t *system_proxy_stand_in;
static const wchar_t *system_bypass_stand_in;

void download_windows_use_system_proxy(const wchar_t *host_and_port, const wchar_t *bypass) {
    system_proxy_stand_in = host_and_port;
    system_bypass_stand_in = bypass;
}

static const wchar_t *resolved_name;

void download_windows_resolve_as(const wchar_t *name) {
    resolved_name = name;
}

static int resolve_as_told(HINTERNET request) {
    return resolved_name == NULL || WinHttpSetOption(request, WINHTTP_OPTION_RESOLUTION_HOSTNAME, (LPVOID)resolved_name,
                                                     (DWORD)wcslen(resolved_name));
}

static int fast_fallback_refused;

void download_windows_refuse_fast_fallback(int refused) {
    fast_fallback_refused = refused;
}

static int is_fast_fallback_refused(void) {
    return fast_fallback_refused;
}

static int header_forms_refused;

void download_windows_refuse_header_forms(int count) {
    header_forms_refused = count;
}

static int is_wire_header_refused(void) {
    return header_forms_refused >= 1;
}

static int is_text_header_refused(void) {
    return header_forms_refused >= 2;
}

static unsigned code_page_stand_in;

void download_windows_write_in_code_page(unsigned code_page) {
    code_page_stand_in = code_page;
}

static unsigned machine_code_page(void) {
    return code_page_stand_in != 0 ? code_page_stand_in : CP_ACP;
}

static int refused_sign_in_options;

void download_windows_refuse_sign_in_options(int count) {
    refused_sign_in_options = count;
}

static int is_option_refused(int first_refusal) {
    return refused_sign_in_options >= first_refusal;
}

static HINTERNET open_session(int direct, const wchar_t *agent) {
    if (!direct && system_proxy_stand_in != NULL) {
        return WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_NAMED_PROXY, system_proxy_stand_in,
                           system_bypass_stand_in, WINHTTP_FLAG_ASYNC);
    }
    DWORD access = direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    return WinHttpOpen(agent, access, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
}
#else
static int resolve_as_told(HINTERNET request) {
    (void)request;
    return 1;
}

static int is_fast_fallback_refused(void) {
    return 0;
}

static int is_wire_header_refused(void) {
    return 0;
}

static int is_text_header_refused(void) {
    return 0;
}

static unsigned machine_code_page(void) {
    return CP_ACP;
}

static int is_option_refused(int first_refusal) {
    (void)first_refusal;
    return 0;
}

/**
 * @implNote A session that is not direct takes the proxy the user's system settings name, a PAC script or WPAD
 * included (Windows 8.1 and later), which is what lets a machine behind a corporate proxy fetch.
 */
static HINTERNET open_session(int direct, const wchar_t *agent) {
    DWORD access = direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    return WinHttpOpen(agent, access, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
}
#endif

static size_t text_length(const char *text) {
    return text == NULL ? 0 : strlen(text);
}

static size_t lines_length(const char *const *lines) {
    size_t length = 0;
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        length += strlen(lines[index]) + 2;
    }
    return length;
}

static int append_line(char *headers, size_t size, int length, const char *name, const char *value) {
    if (value == NULL) {
        return length;
    }
    return length + snprintf(headers + length, size - (size_t)length, "%s%s\r\n", name, value);
}

static int append_lines(char *headers, size_t size, int length, const char *const *lines) {
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        length = append_line(headers, size, length, "", lines[index]);
    }
    return length;
}

/** The request's headers as one block of lines, the credentials only when the hop is the url's own origin. */
static char *request_headers(const download_request *request, int is_authorized) {
    const char *authorization = is_authorized ? request->authorization : NULL;
    const char *const *secret = is_authorized ? request->secret_header_lines : NULL;
    size_t size = 128 + text_length(request->etag) + text_length(request->last_modified) + text_length(authorization) +
                  text_length(request->content_type) + lines_length(request->header_lines) + lines_length(secret);
    char *headers = download_allocate(size);
    if (headers == NULL) {
        return NULL;
    }
    headers[0] = 0;
    int length = append_line(headers, size, 0, "If-None-Match: ", request->etag);
    length = append_line(headers, size, length, "If-Modified-Since: ", request->last_modified);
    length = append_line(headers, size, length, "Authorization: ", authorization);
    length = append_line(headers, size, length, "Content-Type: ", request->content_type);
    length = append_line(headers, size, length, "Content-Length: ",
                         download_request_tells_an_empty_body(request) ? "0" : NULL);
    length = append_lines(headers, size, length, request->header_lines);
    append_lines(headers, size, length, secret);
    return headers;
}

static long status_of(HINTERNET handle) {
    DWORD status = 0;
    DWORD size = sizeof status;
    int known = WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    return known ? (long)status : 0;
}

/** The answer's head as `form` hands it out, a zero of any width behind its *size bytes; NULL when it does not. */
static void *query_head(HINTERNET handle, DWORD form, DWORD *size, int *out_of_memory) {
    *size = 0;
    WinHttpQueryHeaders(handle, WINHTTP_QUERY_RAW_HEADERS_CRLF | form, WINHTTP_HEADER_NAME_BY_INDEX, NULL, size,
                        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || *size == 0) {
        return NULL;
    }
    char *head = download_allocate(*size + sizeof(wchar_t));
    if (head == NULL) {
        *out_of_memory = 1;
        return NULL;
    }
    if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_RAW_HEADERS_CRLF | form, WINHTTP_HEADER_NAME_BY_INDEX, head, size,
                             WINHTTP_NO_HEADER_INDEX)) {
        download_release(head);
        return NULL;
    }
    memset(head + *size, 0, sizeof(wchar_t));
    return head;
}

/** The bytes that stand for text in this machine's code page, in which WinHTTP reads and writes a header. */
static char *to_code_page(const wchar_t *wide) {
    unsigned code_page = machine_code_page();
    int size = WideCharToMultiByte(code_page, 0, wide, -1, NULL, 0, NULL, NULL);
    char *bytes = size > 0 ? download_allocate((size_t)size) : NULL;
    if (bytes != NULL) {
        WideCharToMultiByte(code_page, 0, wide, -1, bytes, size, NULL, NULL);
    }
    return bytes;
}

static wchar_t *from_code_page(const char *bytes) {
    unsigned code_page = machine_code_page();
    int length = MultiByteToWideChar(code_page, 0, bytes, -1, NULL, 0);
    wchar_t *wide = length > 0 ? download_allocate((size_t)length * sizeof(wchar_t)) : NULL;
    if (wide != NULL) {
        MultiByteToWideChar(code_page, 0, bytes, -1, wide, length);
    }
    return wide;
}

/** The head read as text and written back in the machine's code page, its length in *length. */
static char *code_page_head(HINTERNET handle, size_t *length, int *out_of_memory) {
    DWORD size = 0;
    wchar_t *wide = is_text_header_refused() ? NULL : query_head(handle, 0, &size, out_of_memory);
    if (wide == NULL) {
        return NULL;
    }
    size_t letters = size / sizeof(wchar_t);
    for (size_t index = 0; index < letters; index++) {
        wide[index] = wide[index] == 0 ? L'\x01' : wide[index];
    }
    char *bytes = to_code_page(wide);
    *out_of_memory = bytes == NULL;
    *length = bytes == NULL ? 0 : strlen(bytes);
    download_release(wide);
    return bytes;
}

/**
 * The answer's head as the bytes sent, the status line first, its length in *length; NULL with *out_of_memory set when
 * memory ran out.
 *
 * @implNote An older Windows does not know the form that hands out the bytes, and answers it with an error or as wide
 * characters, whose second byte is a zero.
 */
static char *raw_headers(HINTERNET handle, size_t *length, int *out_of_memory) {
    DWORD size = 0;
    char *sent = is_wire_header_refused()
                     ? NULL
                     : query_head(handle, WINHTTP_QUERY_FLAG_WIRE_ENCODING, &size, out_of_memory);
    if (*out_of_memory || (sent != NULL && sent[1] != 0)) {
        *length = size;
        return sent;
    }
    download_release(sent);
    return code_page_head(handle, length, out_of_memory);
}

/** The end of the line at `line`, which is `end` where no line end follows. */
static const char *line_end(const char *line, const char *end) {
    const char *at = line;
    while (at < end && !(at[0] == '\r' && at + 1 < end && at[1] == '\n')) {
        at++;
    }
    return at;
}

/** Feeds each header line after the status line to the transfer; 0 with the stop set when it takes no more. */
static int take_header_lines(transfer *state, const char *head, size_t length) {
    const char *end = head + length;
    const char *line = line_end(head, end) + 2;
    while (line < end) {
        const char *next = line_end(line, end);
        if (next > line && !transfer_take_header_line(state, line, (size_t)(next - line))) {
            return 0;
        }
        line = next + 2;
    }
    return transfer_end_header_lines(state);
}

/** @implNote Behind a named proxy the one name WinHTTP looks up is the proxy's, so the url's host is not to blame. */
static void refuse_error(transfer *state, const hop_proxy *proxy, DWORD error) {
    char reason[48];
    snprintf(reason, sizeof reason, "WinHTTP error %lu", (unsigned long)error);
    if (error == ERROR_WINHTTP_HEADER_SIZE_OVERFLOW) {
        state->stop = STOP_HEAD_TOO_LARGE;
        transfer_settle_stopped(state);
        return;
    }
    download_refuse_unfetched(state, proxy, reason);
    if (error == ERROR_WINHTTP_NAME_NOT_RESOLVED && proxy->way != PROXY_NAMED) {
        download_mark_host_unresolved(state->answer);
    }
}

static int is_redirect(long status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

/** Room for the two urls a redirect is read through. */
typedef struct redirect_urls {
    wchar_t location[URL_LIMIT];
    wchar_t target[URL_LIMIT];
} redirect_urls;

static int read_redirect(HINTERNET handle, const wchar_t *current, redirect_urls *urls) {
    DWORD size = sizeof urls->location;
    DWORD length = URL_LIMIT;
    return WinHttpQueryHeaders(handle, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, urls->location, &size,
                               WINHTTP_NO_HEADER_INDEX) &&
           UrlCombineW(current, urls->location, urls->target, &length, 0) == S_OK;
}

/** The url a redirect names in UTF-8, NULL when it names none it can be resolved to, *out_of_memory set if memory ran out. */
static char *redirect_target(HINTERNET handle, const wchar_t *current, int *out_of_memory) {
    redirect_urls urls;
    int is_read = read_redirect(handle, current, &urls);
    char *narrow = is_read ? to_utf8(urls.target) : NULL;
    *out_of_memory = is_read && narrow == NULL;
    download_overwrite(&urls, sizeof urls);
    return narrow;
}

/**
 * One hop's asynchronous calls: WinHTTP's completion callback records each call's result and signals `completed`,
 * `connected` once the request itself is on its way, and `closed` once the request handle is gone; WinHTTP signals
 * `left` once the session's last callback has returned, and a token's stop `stop`. The headers and the read buffer the calls were given live here until `closed`.
 *
 * @implNote The transfer's own thread opens, uses and closes every handle, and nothing else ever closes one: a stop,
 * the idle deadline and the overall deadline end a wait, and the thread then closes the handle itself. So no handle
 * is ever closed between reading it and the call that uses it, which a close from another thread could not rule out,
 * and the hop waits for the handle's last callback before anything the callbacks touch is released.
 */
typedef struct hop_io {
    HANDLE completed;
    HANDLE connected;
    HANDLE closed;
    HANDLE left;
    HANDLE stop;
    DWORD error;
    DWORD bytes;
    DWORD certificate_flags;
    int callback_set;
    int tells_when_left;
    SRWLOCK place_lock;
    wchar_t looked_up[DOWNLOAD_HOST_LIMIT];
    int was_connected;
    wchar_t *headers;
    uint8_t *chunk;
} hop_io;

static void record_completion(hop_io *io, DWORD error, DWORD bytes) {
    io->error = error;
    io->bytes = bytes;
    SetEvent(io->completed);
}

/** Stands for a host too long to be one, whose cut could show a login: nothing follows its last @. */
#define UNREADABLE_HOST L"@"

/** @implNote The place is read while a call that ran out of time may still be connecting, so a lock keeps it whole. */
static void record_looked_up(hop_io *io, const wchar_t *name) {
    AcquireSRWLockExclusive(&io->place_lock);
    wcscpy_s(io->looked_up, DOWNLOAD_HOST_LIMIT, wcslen(name) < DOWNLOAD_HOST_LIMIT ? name : UNREADABLE_HOST);
    io->was_connected = 0;
    ReleaseSRWLockExclusive(&io->place_lock);
}

static void record_connected(hop_io *io) {
    AcquireSRWLockExclusive(&io->place_lock);
    io->was_connected = 1;
    ReleaseSRWLockExclusive(&io->place_lock);
}

static void CALLBACK on_status(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID information, DWORD length) {
    hop_io *io = (hop_io *)context;
    (void)handle;
    if (io == NULL) {
        return;
    }
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE || status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) {
        record_completion(io, ERROR_SUCCESS, 0);
    } else if (status == WINHTTP_CALLBACK_STATUS_SENDING_REQUEST) {
        SetEvent(io->connected);
    } else if (status == WINHTTP_CALLBACK_STATUS_RESOLVING_NAME) {
        record_looked_up(io, information);
    } else if (status == WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER) {
        record_connected(io);
    } else if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE) {
        io->certificate_flags = *(const DWORD *)information;
    } else if (status == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE) {
        record_completion(io, ERROR_SUCCESS, *(const DWORD *)information);
    } else if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE) {
        record_completion(io, ERROR_SUCCESS, length);
    } else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
        const WINHTTP_ASYNC_RESULT *result = information;
        record_completion(io, result->dwError != ERROR_SUCCESS ? result->dwError : ERROR_WINHTTP_INTERNAL_ERROR, 0);
    } else if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        SetEvent(io->closed);
    }
}

static void signal_stop(void *context) {
    SetEvent(((hop_io *)context)->stop);
}

static int start_io(hop_io *io) {
    memset(io, 0, sizeof *io);
    io->completed = CreateEventW(NULL, FALSE, FALSE, NULL);
    io->connected = CreateEventW(NULL, TRUE, FALSE, NULL);
    io->closed = CreateEventW(NULL, TRUE, FALSE, NULL);
    io->left = CreateEventW(NULL, TRUE, FALSE, NULL);
    io->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    io->chunk = download_allocate(READ_CHUNK);
    return io->completed != NULL && io->connected != NULL && io->closed != NULL && io->left != NULL &&
           io->stop != NULL && io->chunk != NULL;
}

static void end_io(hop_io *io) {
    HANDLE events[] = {io->completed, io->connected, io->closed, io->left, io->stop};
    for (size_t index = 0; index < sizeof events / sizeof events[0]; index++) {
        if (events[index] != NULL) {
            CloseHandle(events[index]);
        }
    }
    download_release(io->headers);
    download_release(io->chunk);
}

typedef enum wait_end {
    WAIT_COMPLETED,
    WAIT_STOPPED,
    WAIT_CONNECTED,
    WAIT_CONNECT,
    WAIT_IDLE,
    WAIT_DEADLINE
} wait_end;

#ifdef DOWNLOAD_TEST_HOOKS
#define LONGEST_LATENESS_MILLISECONDS 60000u

static int test_wakes_late;

void download_windows_wake_late(int late) {
    test_wakes_late = late;
}

static void wake_late(HANDLE completed) {
    if (test_wakes_late && WaitForSingleObject(completed, LONGEST_LATENESS_MILLISECONDS) == WAIT_OBJECT_0) {
        SetEvent(completed);
    }
}
#else
static void wake_late(HANDLE completed) {
    (void)completed;
}
#endif

/** When a wait runs out, 0 never, and what it then ends as. */
typedef struct wait_limit {
    ULONGLONG at;
    wait_end end;
} wait_limit;

static wait_limit earlier(wait_limit first, ULONGLONG at, wait_end end) {
    wait_limit other = {at, end};
    return at != 0 && (first.at == 0 || at < first.at) ? other : first;
}

static DWORD until(ULONGLONG at) {
    ULONGLONG now = GetTickCount64();
    ULONGLONG left = at == 0 ? INFINITE : (at > now ? at - now : 0);
    return left >= INFINITE ? INFINITE : (DWORD)left;
}

/**
 * Waits until the limit for the call in flight, or for the connection when `connecting`.
 *
 * @implNote On a loaded PC the thread wakes some time after its wait ran out, so what came until then is looked for
 * once more: an answer that is there is not reported as missing.
 */
static wait_end wait_until(hop_io *io, wait_limit limit, int connecting) {
    HANDLE events[] = {io->completed, io->stop, io->connected};
    static const wait_end ends[] = {WAIT_COMPLETED, WAIT_STOPPED, WAIT_CONNECTED};
    DWORD count = connecting ? 3 : 2;
    DWORD got = WaitForMultipleObjects(count, events, FALSE, until(limit.at));
    if (got == WAIT_TIMEOUT) {
        wake_late(io->completed);
        got = WaitForMultipleObjects(count, events, FALSE, 0);
    }
    return got < WAIT_OBJECT_0 + count ? ends[got - WAIT_OBJECT_0] : limit.end;
}

/**
 * Waits for the call in flight, bounded by the idle deadline, what is left of the overall one and, until the connection
 * stands, by `connect_deadline`, 0 for none.
 *
 * @implNote WinHTTP's own connect timeout fires on a grid of four seconds and is not over a TLS handshake or a proxy's
 * answer, so it bounds no connection as a whole.
 */
static wait_end wait_for(hop_io *io, const transfer *state, ULONGLONG deadline, ULONGLONG connect_deadline) {
    DWORD idle = state->request.idle_milliseconds;
    wait_limit limit = {deadline, WAIT_DEADLINE};
    limit = earlier(limit, idle == 0 ? 0 : GetTickCount64() + idle, WAIT_IDLE);
    if (connect_deadline != 0) {
        wait_end end = wait_until(io, earlier(limit, connect_deadline, WAIT_CONNECT), 1);
        if (end != WAIT_CONNECTED) {
            return end;
        }
    }
    return wait_until(io, limit, 0);
}

typedef enum call_end {
    CALL_DONE,
    CALL_FAILED,
    CALL_ENDED
} call_end;

/** A hop's state as its calls see it. */
typedef struct hop {
    const char *url;
    int is_authorized;
    char *next;
    int redirected;
    ULONGLONG deadline;
    ULONGLONG connect_deadline;
    HINTERNET handle;
    hop_io io;
    const url_parts *parts;
    const hop_proxy *proxy;
} hop;

/**
 * Copies the proxy the hop left through into seen, the system's own with the host WinHTTP told; 0 when it left through
 * none. *was_connected tells whether the proxy took the connection.
 *
 * @implNote WinHTTP never says that the system's settings gave it a proxy, but the one name it looks up is then not the
 * url's.
 */
static int proxy_left_through(hop *current, hop_proxy *seen, int *was_connected) {
    hop_io *io = &current->io;
    wchar_t looked_up[DOWNLOAD_HOST_LIMIT];
    AcquireSRWLockExclusive(&io->place_lock);
    memcpy(looked_up, io->looked_up, sizeof looked_up);
    *was_connected = io->was_connected;
    ReleaseSRWLockExclusive(&io->place_lock);
    *seen = *current->proxy;
    if (seen->way != PROXY_OF_THE_SYSTEM) {
        return seen->way == PROXY_NAMED;
    }
    if (looked_up[0] == 0 || _wcsicmp(looked_up, current->parts->host) == 0) {
        return 0;
    }
    return WideCharToMultiByte(CP_UTF8, 0, looked_up, -1, seen->host, sizeof seen->host, NULL, NULL) != 0;
}

/** Settles a wait that ended without its call completing: the token's stop or one of the three deadlines. */
static void settle_wait(transfer *state, hop *current, wait_end end) {
    hop_proxy proxy;
    int was_connected;
    if (end == WAIT_STOPPED) {
        state->stop = STOP_CANCELLED;
        transfer_settle_stopped(state);
    } else {
        transfer_settle_timed_out(state, end == WAIT_IDLE      ? DOWNLOAD_CUT_IDLE
                                         : end == WAIT_CONNECT ? DOWNLOAD_CUT_CONNECT
                                                               : DOWNLOAD_CUT_DEADLINE);
        if (proxy_left_through(current, &proxy, &was_connected) && !was_connected) {
            download_blame_unreached_proxy(state, &proxy);
        }
    }
}

/**
 * Waits for the call just started, called is 0 when it failed at once; CALL_DONE when it completed, CALL_FAILED with
 * *error set when it failed, CALL_ENDED with the answer settled when a wait ran out or the token was stopped.
 */
static call_end finish_call(transfer *state, hop *current, BOOL called, DWORD *error) {
    if (!called) {
        *error = GetLastError();
        return CALL_FAILED;
    }
    wait_end end = wait_for(&current->io, state, current->deadline, current->connect_deadline);
    if (end != WAIT_COMPLETED) {
        settle_wait(state, current, end);
        return CALL_ENDED;
    }
    *error = current->io.error;
    return *error == ERROR_SUCCESS ? CALL_DONE : CALL_FAILED;
}

#ifdef DOWNLOAD_TEST_HOOKS
static int test_close_point;

void download_windows_close_at(int point) {
    test_close_point = point;
}

/** Whether the test asked for the deadline to end the hop at point; the answer is then settled as it would be. */
static int deadline_struck_at(transfer *state, int point) {
    if (test_close_point != point) {
        return 0;
    }
    transfer_settle_timed_out(state, DOWNLOAD_CUT_DEADLINE);
    return 1;
}
#else
static int deadline_struck_at(transfer *state, int point) {
    (void)state;
    (void)point;
    return 0;
}
#endif

typedef DWORD(WINAPI *add_headers_function)(HINTERNET, DWORD, ULONGLONG, ULONGLONG, DWORD, WINHTTP_EXTENDED_HEADER *);

/** What takes a header as bytes; NULL on a Windows without it. */
static add_headers_function wire_headers_function(void) {
    HMODULE library = is_wire_header_refused() ? NULL : GetModuleHandleW(L"winhttp.dll");
    return library == NULL ? NULL
                           : (add_headers_function)(void *)GetProcAddress(library, "WinHttpAddRequestHeadersEx");
}

static DWORD count_lines(const char *lines) {
    DWORD count = 0;
    for (const char *end = strstr(lines, "\r\n"); end != NULL; end = strstr(end + 2, "\r\n")) {
        count++;
    }
    return count;
}

/** Splits each of the `count` lines in place into its name and its value. */
static void split_lines(char *lines, WINHTTP_EXTENDED_HEADER *headers, DWORD count) {
    char *line = lines;
    for (DWORD index = 0; index < count; index++) {
        char *end = strstr(line, "\r\n");
        char *colon = strchr(line, ':');
        *end = 0;
        *colon = 0;
        headers[index].pszName = line;
        headers[index].pszValue = colon + 1 + strspn(colon + 1, " \t");
        line = end + 2;
    }
}

static DWORD add_as_bytes(HINTERNET request, add_headers_function add_headers, char *lines) {
    DWORD count = count_lines(lines);
    WINHTTP_EXTENDED_HEADER *headers = download_allocate(count * sizeof *headers);
    if (headers == NULL) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    split_lines(lines, headers, count);
    DWORD error = add_headers(request, WINHTTP_ADDREQ_FLAG_ADD, 0, 0, count, headers);
    download_release(headers);
    return error;
}

/** Refuses the request by the name of the first of `lines` that `written` holds with other bytes. */
static void refuse_unwritable_header(const transfer *state, const char *lines, const char *written) {
    const char *name = lines;
    for (size_t index = 0; lines[index] == written[index]; index++) {
        name = lines[index] == '\n' ? lines + index + 1 : name;
    }
    download_refuse(state->answer, "write the header in ASCII, or fetch on a newer Windows",
                    "this Windows cannot send the bytes of the header %.*s, so %s was not sent",
                    (int)strcspn(name, ":"), name, state->shown_url);
}

/**
 * The lines in the characters WinHTTP writes back as the same bytes; NULL with the answer settled when there are none
 * or memory ran out.
 */
static wchar_t *in_code_page(const transfer *state, const char *lines) {
    wchar_t *wide = from_code_page(lines);
    char *written = wide == NULL ? NULL : to_code_page(wide);
    int is_same = written != NULL && strcmp(written, lines) == 0;
    if (written == NULL) {
        download_out_of_memory(state->answer);
    } else if (!is_same) {
        refuse_unwritable_header(state, lines, written);
    }
    download_release(written);
    if (!is_same) {
        download_release(wide);
        return NULL;
    }
    return wide;
}

/** Hands the lines to the request as the bytes the caller gave; 0 with the answer settled when it cannot. */
static int add_lines(transfer *state, hop *current, char *lines) {
    add_headers_function add_headers = wire_headers_function();
    if (add_headers == NULL) {
        current->io.headers = in_code_page(state, lines);
        return current->io.headers != NULL;
    }
    DWORD error = add_as_bytes(current->handle, add_headers, lines);
    if (error == ERROR_NOT_ENOUGH_MEMORY) {
        download_out_of_memory(state->answer);
    } else if (error != ERROR_SUCCESS) {
        refuse_error(state, current->proxy, error);
    }
    return error == ERROR_SUCCESS;
}

static int add_request_headers(transfer *state, hop *current) {
    char *lines = request_headers(&state->request, current->is_authorized);
    if (lines == NULL) {
        download_out_of_memory(state->answer);
        return 0;
    }
    int is_added = lines[0] == 0 || add_lines(state, current, lines);
    download_release(lines);
    return is_added;
}

/** The faults WinHTTP's flags tell; 0 when they tell of the connection and of no certificate. */
static unsigned certificate_faults(DWORD flags) {
    const DWORD unacceptable = WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED | WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT |
                               WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED | WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE;
    return ((flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA) != 0 ? DOWNLOAD_CERTIFICATE_UNTRUSTED : 0u) |
           ((flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID) != 0 ? DOWNLOAD_CERTIFICATE_OUT_OF_DATE : 0u) |
           ((flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID) != 0 ? DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME : 0u) |
           ((flags & unacceptable) != 0 ? DOWNLOAD_CERTIFICATE_UNACCEPTABLE : 0u);
}

static int is_connection_error(DWORD error) {
    return error == ERROR_WINHTTP_CANNOT_CONNECT || error == ERROR_WINHTTP_NAME_NOT_RESOLVED;
}

static void refuse_unanswered(transfer *state, hop *current, DWORD error) {
    hop_proxy proxy;
    int was_connected;
    unsigned faults = error == ERROR_WINHTTP_SECURE_FAILURE ? certificate_faults(current->io.certificate_flags) : 0;
    if (faults != 0) {
        char reason[48];
        snprintf(reason, sizeof reason, "WinHTTP flags 0x%lx", (unsigned long)current->io.certificate_flags);
        download_refuse_certificate(state, current->url, CERTIFICATE_OF_THE_SERVER, faults, reason);
    } else if (is_connection_error(error) && proxy_left_through(current, &proxy, &was_connected) && !was_connected) {
        char reason[48];
        snprintf(reason, sizeof reason, "WinHTTP error %lu", (unsigned long)error);
        download_refuse_unreached_proxy(state, &proxy, reason);
    } else {
        refuse_error(state, current->proxy, error);
    }
}

/** Sends the request and waits for its head; 1 when the head is there, 0 with the answer settled. */
static int send_and_receive(transfer *state, hop *current) {
    const download_request *request = &state->request;
    if (request->body_length > BODY_LIMIT) {
        refuse_error(state, current->proxy, ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!add_request_headers(state, current)) {
        return 0;
    }
    LPVOID data = request->body_length == 0 ? WINHTTP_NO_REQUEST_DATA : (LPVOID)request->body;
    DWORD length = (DWORD)request->body_length;
    int has_headers = current->io.headers != NULL;
    DWORD error = ERROR_SUCCESS;
    current->connect_deadline = GetTickCount64() + download_connect_milliseconds(request);
    BOOL called = WinHttpSendRequest(current->handle, has_headers ? current->io.headers : WINHTTP_NO_ADDITIONAL_HEADERS,
                                     has_headers ? (DWORD)-1L : 0, data, length, length, (DWORD_PTR)&current->io);
    call_end sent = finish_call(state, current, called, &error);
    current->connect_deadline = 0;
    if (sent == CALL_DONE) {
        sent = finish_call(state, current, WinHttpReceiveResponse(current->handle, NULL), &error);
    }
    if (sent == CALL_FAILED && error == ERROR_WINHTTP_TIMEOUT) {
        settle_wait(state, current, WAIT_CONNECT);
    } else if (sent == CALL_FAILED) {
        refuse_unanswered(state, current, error);
    }
    return sent == CALL_DONE && !deadline_struck_at(state, DOWNLOAD_CLOSE_AFTER_RECEIVE);
}

typedef enum read_end {
    READ_DONE,
    READ_STOPPED,
    READ_FAILED,
    READ_ENDED
} read_end;

/** One wait for bytes and one read of what arrived; *read is 0 at the end of the body. */
static read_end read_some(transfer *state, hop *current, DWORD *read, DWORD *error) {
    call_end end = finish_call(state, current, WinHttpQueryDataAvailable(current->handle, NULL), error);
    if (end != CALL_DONE) {
        return end == CALL_ENDED ? READ_ENDED : READ_FAILED;
    }
    *read = 0;
    DWORD available = current->io.bytes;
    if (available == 0) {
        return READ_DONE;
    }
    DWORD wanted = available < READ_CHUNK ? available : READ_CHUNK;
    end = finish_call(state, current, WinHttpReadData(current->handle, current->io.chunk, wanted, NULL), error);
    *read = current->io.bytes;
    return end == CALL_DONE ? READ_DONE : (end == CALL_ENDED ? READ_ENDED : READ_FAILED);
}

/**
 * Reads the body as it arrives: each call asks only for what is available, so a chunk reaches the consumer as soon as
 * it lands instead of once a buffer fills.
 */
static read_end read_body(transfer *state, hop *current, DWORD *error) {
    for (;;) {
        DWORD read = 0;
        read_end end = read_some(state, current, &read, error);
        if (end != READ_DONE || read == 0) {
            return end;
        }
        if (!transfer_take(state, current->io.chunk, read)) {
            return READ_STOPPED;
        }
    }
}

static void settle_failed_read(transfer *state, const hop_proxy *proxy, DWORD error) {
    if (state->declared_known && state->bytes < state->declared) {
        transfer_settle_cut(state, DOWNLOAD_CUT_SHORT);
    } else {
        refuse_error(state, proxy, error);
    }
}

/** Takes the final head and body into the transfer and settles it. */
static void take_response(transfer *state, hop *current) {
    if (!transfer_take_head(state)) {
        transfer_settle_stopped(state);
        return;
    }
    DWORD error = ERROR_SUCCESS;
    read_end end = read_body(state, current, &error);
    if (end == READ_STOPPED) {
        transfer_settle_stopped(state);
    } else if (end == READ_FAILED) {
        settle_failed_read(state, current->proxy, error);
    } else if (end == READ_DONE) {
        transfer_settle_completed(state);
    }
}

/**
 * @implNote WinHTTP answers a proxy's refusal of the tunnel as if it were the target's response, the system's own
 * proxy as much as a named one, so an https answer counts only when it came over TLS: its server certificate is what
 * a proxy cannot forge.
 */
static int came_over_tls(const hop *current) {
    if (!current->parts->secure) {
        return 1;
    }
    PCCERT_CONTEXT certificate = NULL;
    DWORD size = sizeof certificate;
    if (!WinHttpQueryOption(current->handle, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate, &size) ||
        certificate == NULL) {
        return 0;
    }
    CertFreeCertificateContext(certificate);
    return 1;
}

/** Reads the head of the answer just received; 0 with the answer settled when it is not the target's or not kept. */
static int read_head(transfer *state, hop *current) {
    long status = status_of(current->handle);
    if (!came_over_tls(current)) {
        hop_proxy proxy;
        int was_connected;
        proxy_left_through(current, &proxy, &was_connected);
        download_refuse_tunnel(state, &proxy, status);
        return 0;
    }
    int out_of_memory = 0;
    size_t length = 0;
    transfer_begin_response(state, status);
    char *head = raw_headers(current->handle, &length, &out_of_memory);
    if (head == NULL && !out_of_memory) {
        download_refuse(state->answer, DOWNLOAD_NETWORK_FIX, "Windows did not hand out the headers %s answered with",
                        state->shown_url);
        return 0;
    }
    int is_taken = head == NULL || take_header_lines(state, head, length);
    download_release(head);
    if (!is_taken) {
        transfer_settle_stopped(state);
        return 0;
    }
    if (!out_of_memory && is_redirect(status) && transfer_follows_redirects(state)) {
        current->next = redirect_target(current->handle, current->parts->wide_url, &out_of_memory);
        current->redirected = 1;
    }
    if (out_of_memory) {
        download_release(current->next);
        current->next = NULL;
        current->redirected = 0;
        download_out_of_memory(state->answer);
        return 0;
    }
    return 1;
}

static void exchange(transfer *state, hop *current) {
    if (!download_cancel_set_action(state->request.cancel, signal_stop, &current->io)) {
        SetEvent(current->io.stop);
    }
    if (send_and_receive(state, current) && read_head(state, current) && !current->redirected) {
        take_response(state, current);
    }
    download_cancel_set_action(state->request.cancel, NULL, NULL);
}

static int set_sign_in_option(HINTERNET request, DWORD option, DWORD value, int first_refusal) {
    return !is_option_refused(first_refusal) && WinHttpSetOption(request, option, &value, sizeof value);
}

/** Whether anything on the hop may ask WinHTTP to authenticate: the system's own proxy, or a named one given credentials. */
static int may_authenticate(const hop_proxy *proxy) {
    return proxy->way == PROXY_NAMED ? proxy->user != NULL : proxy->way == PROXY_OF_THE_SYSTEM;
}

/**
 * Keeps the Windows user's sign-in from every origin and every proxy a request or a variable names; the
 * system's own proxy alone may be handed it. 0 when Windows takes neither option, so the request is not sent.
 *
 * @implNote Left to its default WinHTTP answers NTLM and Negotiate with that sign-in, unasked, for a server on this
 * machine or on the system proxy's bypass list, and for any proxy. Its HIGH policy is no fallback: it does not hold for a
 * server named by its address or as localhost, by Microsoft's documentation, so where the proxy-only policy is refused
 * authentication is disabled whole, which leaves out a named proxy's Basic credentials too. A named proxy given those is
 * answered with them alone, whatever it asks for (measured).
 */
static int withhold_windows_sign_in(HINTERNET request, int authenticates) {
    return (authenticates && set_sign_in_option(request, WINHTTP_OPTION_AUTOLOGON_POLICY,
                                          WINHTTP_AUTOLOGON_SECURITY_LEVEL_PROXY_ONLY, 1)) ||
           set_sign_in_option(request, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_AUTHENTICATION, 2);
}

/**
 * Lets a connection go over to IPv4 when IPv6 does not answer at once. A Windows that does not know the option refuses
 * it and connects as it always did, only slower.
 *
 * @implNote Windows tries a closed port again for about two seconds, and localhost is [::1] first, so each request to
 * a server that listens on 127.0.0.1 alone took that long. The option is taken by a session, not by a request.
 */
static void allow_fast_fallback(HINTERNET session) {
    BOOL allowed = TRUE;
    if (!is_fast_fallback_refused()) {
        WinHttpSetOption(session, WINHTTP_OPTION_IPV6_FAST_FALLBACK, &allowed, sizeof allowed);
    }
}

/**
 * Has WinHTTP tell when no thread of its own is inside this module's callback any more. A Windows that does not know
 * the option leaves the last moments of a callback unwatched.
 *
 * @implNote A callback that has signalled still has to return, and a DLL unloaded right after its request took the code
 * away under it: the process crashed once in about 5,000 unloads.
 */
static void ask_when_callbacks_have_left(HINTERNET session, hop_io *io) {
    io->tells_when_left = WinHttpSetOption(session, WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT, &io->left, sizeof io->left);
}

static int open_handles(const download_request *request, int names_the_library, hop *current,
                        winhttp_handles *handles) {
    wchar_t method[METHOD_CAPACITY];
    wide_method(request, method, METHOD_CAPACITY);
    memset(handles, 0, sizeof *handles);
    handles->session = open_session(current->proxy->way != PROXY_OF_THE_SYSTEM,
                                    names_the_library ? L"" DOWNLOAD_USER_AGENT : NULL);
    if (handles->session == NULL || !set_timeouts(handles->session, request)) {
        return 0;
    }
    allow_fast_fallback(handles->session);
    ask_when_callbacks_have_left(handles->session, &current->io);
    handles->connection = WinHttpConnect(handles->session, current->parts->host, current->parts->port, 0);
    if (handles->connection == NULL) {
        return 0;
    }
    handles->request = WinHttpOpenRequest(handles->connection, method, current->parts->path, NULL, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, current->parts->secure ? WINHTTP_FLAG_SECURE : 0);
    if (handles->request == NULL) {
        return 0;
    }
    DWORD_PTR context = (DWORD_PTR)&current->io;
    current->handle = handles->request;
    if (!WinHttpSetOption(handles->request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof context)) {
        return 0;
    }
    current->io.callback_set =
        WinHttpSetStatusCallback(handles->request, on_status,
                                 WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES |
                                     WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_SECURE_FAILURE |
                                     WINHTTP_CALLBACK_FLAG_RESOLVE_NAME | WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER,
                                 0) != WINHTTP_INVALID_STATUS_CALLBACK;
    if (!current->io.callback_set || !disable_redirects(handles->request) ||
        !resolve_as_told(handles->request)) {
        return 0;
    }
    handles->sign_in_unkept = !withhold_windows_sign_in(handles->request, may_authenticate(current->proxy));
    return !handles->sign_in_unkept && (current->proxy->way != PROXY_NAMED ||
                                        use_proxy(current->proxy, handles->request, &handles->out_of_memory));
}

/** Closes the hop's handles, waiting for the last callback before anything it touches, or its own code, goes. */
static void close_handles(winhttp_handles *handles, hop_io *io) {
    if (handles->request != NULL) {
        WinHttpCloseHandle(handles->request);
        if (io->callback_set) {
            WaitForSingleObject(io->closed, INFINITE);
        }
    }
    if (handles->connection != NULL) {
        WinHttpCloseHandle(handles->connection);
    }
    if (handles->session != NULL) {
        WinHttpCloseHandle(handles->session);
        if (io->tells_when_left) {
            WaitForSingleObject(io->left, INFINITE);
        }
    }
}

static void refuse_unopened(transfer *state, const hop *current, const winhttp_handles *handles, DWORD error) {
    if (handles->out_of_memory) {
        download_out_of_memory(state->answer);
    } else if (handles->sign_in_unkept) {
        download_refuse(state->answer, SIGN_IN_FIX,
                        "%s was not sent: Windows refused every option that keeps its user's sign-in from the server",
                        state->shown_url);
    } else {
        refuse_error(state, current->proxy, error);
    }
}

static void take_hop_through(transfer *state, hop *current) {
    int out_of_memory;
    url_parts parts;
    wchar_t *wide = to_wide_reporting(current->url, &out_of_memory);
    split_result split = wide == NULL ? (out_of_memory ? SPLIT_OUT_OF_MEMORY : SPLIT_MALFORMED)
                                      : split_url(wide, &parts);
    if (split != SPLIT_OK) {
        if (wide != NULL) {
            free_parts(&parts);
        }
        if (split == SPLIT_OUT_OF_MEMORY) {
            download_out_of_memory(state->answer);
        } else {
            char shown[DOWNLOAD_SHOWN_URL_SIZE];
            download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s is not a usable url",
                            download_show_url(current->url, shown));
        }
        return;
    }
    current->parts = &parts;
    winhttp_handles handles;
    memset(&handles, 0, sizeof handles);
    if (!start_io(&current->io)) {
        download_out_of_memory(state->answer);
    } else if (!open_handles(&state->request, state->consumer.names_the_library, current, &handles)) {
        refuse_unopened(state, current, &handles, GetLastError());
    } else {
        exchange(state, current);
    }
    close_handles(&handles, &current->io);
    end_io(&current->io);
    free_parts(&parts);
}

static void take_hop(transfer *state, hop *current) {
    hop_proxy proxy;
    current->proxy = &proxy;
    if (download_choose_proxy(state, current->url, &proxy)) {
        take_hop_through(state, current);
    }
    download_release_proxy(&proxy);
    current->proxy = NULL;
}

static void refuse_redirect(transfer *state) {
    download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected to a url it may not follow",
                    state->shown_url);
}

static void take_hops(transfer *state) {
    ULONGLONG deadline = state->request.deadline_milliseconds == 0
                             ? 0
                             : GetTickCount64() + state->request.deadline_milliseconds;
    char *current_url = NULL;
    for (int hop_index = 0; hop_index <= DOWNLOAD_MAXIMUM_REDIRECTS; hop_index++) {
        const char *url = current_url != NULL ? current_url : state->request.url;
        hop current;
        memset(&current, 0, sizeof current);
        current.url = url;
        current.is_authorized = download_same_origin(state->request.url, url);
        current.deadline = deadline;
        take_hop(state, &current);
        int follows = current.redirected && current.next != NULL &&
                      download_may_follow(&state->request, url, current.next);
        download_release(current_url);
        current_url = current.next;
        if (!current.redirected) {
            download_release(current_url);
            return;
        }
        if (!follows) {
            download_release(current_url);
            refuse_redirect(state);
            return;
        }
    }
    download_release(current_url);
    download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected more than %d times", state->shown_url,
                    DOWNLOAD_MAXIMUM_REDIRECTS);
}

void download_transport_run(transfer *state) {
    download_keep_session();
    take_hops(state);
}
