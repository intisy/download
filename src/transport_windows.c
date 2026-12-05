#include "cancel_internal.h"
#include "hooks.h"
#include "memory_internal.h"
#include "request.h"
#include "transport.h"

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
#define PROXY_HOST_LIMIT 256

typedef struct winhttp_handles {
    HINTERNET session;
    HINTERNET connection;
    HINTERNET request;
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

/** Splits wide_url, which parts then owns: MALFORMED when it is not an https url, or an http one the hook allows. */
static split_result split_url(int allow_plain_http, wchar_t *wide_url, url_parts *parts) {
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
    int allowed = components.nScheme == INTERNET_SCHEME_HTTPS ||
                  (allow_plain_http && components.nScheme == INTERNET_SCHEME_HTTP);
    if (!allowed || components.dwHostNameLength == 0) {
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

static void close_handles(winhttp_handles *handles) {
    if (handles->request != NULL) {
        WinHttpCloseHandle(handles->request);
    }
    if (handles->connection != NULL) {
        WinHttpCloseHandle(handles->connection);
    }
    if (handles->session != NULL) {
        WinHttpCloseHandle(handles->session);
    }
}

/**
 * The receive timeout bounds each wait for bytes on its own, which is the idle deadline; with none set it stands at
 * the overall deadline, which the watch below enforces as a whole.
 */
static int set_timeouts(HINTERNET session, const download_request *request) {
    int connect = (int)download_connect_milliseconds(request);
    unsigned wait = request->idle_milliseconds != 0 ? request->idle_milliseconds : request->deadline_milliseconds;
    return WinHttpSetTimeouts(session, connect, connect, (int)wait, (int)wait) != 0;
}

/**
 * @implNote Redirects are followed by hand because WinHTTP answers a redirect loop and a redirect it will not follow
 * with the one error, and every hop must be checked to be https before it is taken.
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

/**
 * @implNote The named proxy is set on the request, with no bypass list, so WinHTTP sends an https request through it
 * as a CONNECT tunnel and runs TLS to the target inside it; the one host it still goes to directly, loopback, is
 * refused before this (request.c). Credentials are set before the request is sent, so the tunnel's first CONNECT
 * already carries them.
 */
static int use_proxy(const download_request *request, HINTERNET handle) {
    char host[PROXY_HOST_LIMIT];
    unsigned port;
    if (!download_split_proxy(request->proxy, host, sizeof host, &port)) {
        return 0;
    }
    wchar_t name[PROXY_HOST_LIMIT + 8];
    _snwprintf(name, sizeof name / sizeof name[0], L"%hs:%u", host, port);
    name[sizeof name / sizeof name[0] - 1] = 0;
    WINHTTP_PROXY_INFO info;
    info.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    info.lpszProxy = name;
    info.lpszProxyBypass = WINHTTP_NO_PROXY_BYPASS;
    if (!WinHttpSetOption(handle, WINHTTP_OPTION_PROXY, &info, sizeof info)) {
        return 0;
    }
    if (request->proxy_user == NULL) {
        return 1;
    }
    int out_of_memory;
    wchar_t *user = to_wide_reporting(request->proxy_user, &out_of_memory);
    wchar_t *password = to_wide_reporting(request->proxy_password, &out_of_memory);
    int set = user != NULL && password != NULL &&
              WinHttpSetCredentials(handle, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, user, password,
                                    NULL);
    if (password != NULL) {
        download_overwrite(password, wcslen(password) * sizeof *password);
    }
    download_release(user);
    download_release(password);
    return set;
}

/**
 * @implNote With no proxy named the session takes the one the user's system settings name, a PAC script or WPAD
 * included (Windows 8.1 and later), which is what lets a machine behind a corporate proxy fetch. A request that names
 * a proxy opens its session with none, so nothing but the named one is ever used.
 */
static int open_handles(const download_request *request, const url_parts *parts, winhttp_handles *handles) {
    wchar_t method[METHOD_CAPACITY];
    wide_method(request, method, METHOD_CAPACITY);
    memset(handles, 0, sizeof *handles);
    DWORD access = request->proxy != NULL ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    handles->session = WinHttpOpen(L"download", access, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (handles->session == NULL || !set_timeouts(handles->session, request)) {
        return 0;
    }
    handles->connection = WinHttpConnect(handles->session, parts->host, parts->port, 0);
    if (handles->connection == NULL) {
        return 0;
    }
    handles->request = WinHttpOpenRequest(handles->connection, method, parts->path, NULL, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, parts->secure ? WINHTTP_FLAG_SECURE : 0);
    return handles->request != NULL && disable_redirects(handles->request) &&
           (request->proxy == NULL || use_proxy(request, handles->request));
}

static size_t text_length(const char *text) {
    return text == NULL ? 0 : strlen(text);
}

static int append_line(char *headers, size_t size, int length, const char *name, const char *value) {
    if (value == NULL) {
        return length;
    }
    return length + snprintf(headers + length, size - (size_t)length, "%s%s\r\n", name, value);
}

static wchar_t *request_headers(const download_request *request, int is_authorized) {
    const char *authorization = is_authorized ? request->authorization : NULL;
    const char *const *lines = request->header_lines;
    size_t size = 128 + text_length(request->etag) + text_length(request->last_modified) + text_length(authorization) +
                  text_length(request->content_type);
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        size += strlen(lines[index]) + 2;
    }
    char *headers = download_allocate(size);
    if (headers == NULL) {
        return NULL;
    }
    headers[0] = 0;
    int length = append_line(headers, size, 0, "If-None-Match: ", request->etag);
    length = append_line(headers, size, length, "If-Modified-Since: ", request->last_modified);
    length = append_line(headers, size, length, "Authorization: ", authorization);
    length = append_line(headers, size, length, "Content-Type: ", request->content_type);
    for (size_t index = 0; lines != NULL && lines[index] != NULL; index++) {
        length = append_line(headers, size, length, "", lines[index]);
    }
    int out_of_memory;
    wchar_t *wide = to_wide_reporting(headers, &out_of_memory);
    download_overwrite(headers, size);
    download_release(headers);
    return wide;
}

/** Sends the request and reads its answer's head: 1 when sent, 0 when it failed, -1 when memory ran out first. */
static int send_request(const download_request *request, HINTERNET handle, int is_authorized, int *sent_whole) {
    *sent_whole = 0;
    if (request->body_length > BODY_LIMIT) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    wchar_t *headers = request_headers(request, is_authorized);
    if (headers == NULL) {
        return -1;
    }
    LPVOID data = request->body_length == 0 ? WINHTTP_NO_REQUEST_DATA : (LPVOID)request->body;
    DWORD length = (DWORD)request->body_length;
    *sent_whole = WinHttpSendRequest(handle, headers[0] == 0 ? WINHTTP_NO_ADDITIONAL_HEADERS : headers,
                                     headers[0] == 0 ? 0 : (DWORD)-1L, data, length, length, 0) != 0;
    int received = *sent_whole && WinHttpReceiveResponse(handle, NULL);
    download_overwrite(headers, wcslen(headers) * sizeof *headers);
    download_release(headers);
    return received;
}

static long status_of(HINTERNET handle) {
    DWORD status = 0;
    DWORD size = sizeof status;
    int known = WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    return known ? (long)status : 0;
}

/** Every header line of the answer in UTF-8, the status line first; NULL with *out_of_memory set when memory ran out. */
static char *raw_headers(HINTERNET handle, int *out_of_memory) {
    DWORD size = 0;
    WinHttpQueryHeaders(handle, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, NULL, &size,
                        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        return NULL;
    }
    wchar_t *wide = download_allocate(size + sizeof(wchar_t));
    if (wide == NULL) {
        *out_of_memory = 1;
        return NULL;
    }
    char *text = NULL;
    if (WinHttpQueryHeaders(handle, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, wide, &size,
                            WINHTTP_NO_HEADER_INDEX)) {
        wide[size / sizeof(wchar_t)] = 0;
        text = to_utf8(wide);
        *out_of_memory = text == NULL;
    }
    download_release(wide);
    return text;
}

/** Feeds each header line after the status line to the transfer; 0 when memory ran out. */
static int keep_headers(transfer *state, const char *text) {
    const char *line = strstr(text, "\r\n");
    while (line != NULL && line[2] != 0) {
        line += 2;
        const char *end = strstr(line, "\r\n");
        size_t length = end == NULL ? strlen(line) : (size_t)(end - line);
        const char *colon = memchr(line, ':', length);
        if (colon != NULL &&
            !transfer_keep_header(state, line, (size_t)(colon - line), colon + 1, length - (size_t)(colon - line) - 1)) {
            return 0;
        }
        line = end;
    }
    return 1;
}

static void refuse_error(transfer *state, DWORD error) {
    download_refuse(state->answer, DOWNLOAD_NETWORK_FIX, "%s could not be fetched: WinHTTP error %lu",
                    state->request.url, (unsigned long)error);
    if (error == ERROR_WINHTTP_NAME_NOT_RESOLVED) {
        download_mark_host_unresolved(state->answer);
    }
}

static int is_redirect(long status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

/** The url a redirect names, NULL when it names none it can be resolved to, with *out_of_memory set if memory ran out. */
static wchar_t *redirect_target(HINTERNET handle, const wchar_t *current, int *out_of_memory) {
    wchar_t location[URL_LIMIT];
    DWORD size = sizeof location;
    if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, location, &size,
                             WINHTTP_NO_HEADER_INDEX)) {
        return NULL;
    }
    wchar_t *target = download_allocate(URL_LIMIT * sizeof(wchar_t));
    *out_of_memory = target == NULL;
    DWORD length = URL_LIMIT;
    if (target != NULL && UrlCombineW(current, location, target, &length, 0) != S_OK) {
        download_release(target);
        return NULL;
    }
    return target;
}

typedef enum hop_outcome {
    HOP_ANSWERED,
    HOP_REDIRECTED
} hop_outcome;

typedef enum close_reason {
    CLOSED_NOT,
    CLOSED_BY_DEADLINE,
    CLOSED_BY_IDLE,
    CLOSED_BY_CANCEL
} close_reason;

/**
 * Closes a request handle once the deadline passes, no byte arrives for the idle deadline, or the token is stopped,
 * which is how WinHTTP cancels a synchronous call. Its own receive timeout cannot serve as the idle deadline: it fires
 * only on a grid of about four seconds (measured on Windows 11: 300 ms, 600 ms, 1.2 s and 2.4 s all ended at 3.98 s,
 * and 5 s at 7.97 s), so each deadline is a thread pool timer, the idle one armed again on every chunk.
 *
 * @implNote `lock` guards `request` and `reason`. Every call that does not block (the header queries) runs holding it,
 * so a close never lands under one and none reads a value already closed. The blocking calls (send, receive, query,
 * read) cannot hold it, since closing the handle under them is what cancels them: each takes the value under the lock
 * just before the call. The one window no test can reach is a close between that read and the call, where WinHTTP may
 * be handed a closed value another thread has meanwhile been given again.
 */
typedef struct deadline_watch {
    PTP_TIMER deadline_timer;
    PTP_TIMER idle_timer;
    unsigned idle_milliseconds;
    SRWLOCK lock;
    HINTERNET request;
    close_reason reason;
} deadline_watch;

static void close_now(deadline_watch *watch, close_reason reason) {
    AcquireSRWLockExclusive(&watch->lock);
    if (watch->reason == CLOSED_NOT) {
        watch->reason = reason;
        WinHttpCloseHandle(watch->request);
        watch->request = NULL;
    }
    ReleaseSRWLockExclusive(&watch->lock);
}

static VOID CALLBACK close_at_deadline(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_TIMER timer) {
    (void)instance;
    (void)timer;
    close_now(context, CLOSED_BY_DEADLINE);
}

static VOID CALLBACK close_when_idle(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_TIMER timer) {
    (void)instance;
    (void)timer;
    close_now(context, CLOSED_BY_IDLE);
}

static void close_on_cancel(void *context) {
    close_now(context, CLOSED_BY_CANCEL);
}

#ifdef DOWNLOAD_TEST_HOOKS
static int test_close_point;

void download_windows_close_at(int point) {
    test_close_point = point;
}

static void close_at_test_point(deadline_watch *watch, int point) {
    if (test_close_point == point) {
        close_now(watch, CLOSED_BY_DEADLINE);
    }
}
#else
static void close_at_test_point(deadline_watch *watch, int point) {
    (void)watch;
    (void)point;
}
#endif

/** The request handle with the lock held, NULL once a close took it; release_request ends the hold. */
static HINTERNET hold_request(deadline_watch *watch) {
    AcquireSRWLockShared(&watch->lock);
    return watch->request;
}

static void release_request(deadline_watch *watch) {
    ReleaseSRWLockShared(&watch->lock);
}

/** The handle a blocking call is made on, NULL once a close took it. */
static HINTERNET blocking_request(deadline_watch *watch) {
    HINTERNET handle = hold_request(watch);
    release_request(watch);
    return handle;
}

static void arm_in(PTP_TIMER timer, ULONGLONG milliseconds) {
    ULARGE_INTEGER relative;
    relative.QuadPart = (ULONGLONG)(-(LONGLONG)(milliseconds * 10000u));
    FILETIME due;
    due.dwLowDateTime = relative.LowPart;
    due.dwHighDateTime = relative.HighPart;
    SetThreadpoolTimer(timer, &due, 0, 0);
}

/** Starts the idle deadline over, as a byte has just arrived; nothing when the request sets none. */
static void rearm_idle(deadline_watch *watch) {
    if (watch->idle_timer != NULL) {
        arm_in(watch->idle_timer, watch->idle_milliseconds);
    }
}

static void end_timer(PTP_TIMER timer) {
    if (timer != NULL) {
        SetThreadpoolTimer(timer, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(timer, TRUE);
        CloseThreadpoolTimer(timer);
    }
}

/** Starts the watch, with a timer for each deadline the request sets (0 for none); 0 when a timer cannot be made. */
static int start_watch(deadline_watch *watch, HINTERNET request, ULONGLONG deadline, const download_request *order) {
    InitializeSRWLock(&watch->lock);
    watch->request = request;
    watch->reason = CLOSED_NOT;
    watch->idle_milliseconds = order->idle_milliseconds;
    watch->deadline_timer = deadline == 0 ? NULL : CreateThreadpoolTimer(close_at_deadline, watch, NULL);
    watch->idle_timer = order->idle_milliseconds == 0 ? NULL : CreateThreadpoolTimer(close_when_idle, watch, NULL);
    int made = (deadline == 0 || watch->deadline_timer != NULL) && (order->idle_milliseconds == 0 || watch->idle_timer != NULL);
    if (!made) {
        end_timer(watch->deadline_timer);
        end_timer(watch->idle_timer);
        return 0;
    }
    if (watch->deadline_timer != NULL) {
        ULONGLONG now = GetTickCount64();
        arm_in(watch->deadline_timer, deadline > now ? deadline - now : 0);
    }
    rearm_idle(watch);
    if (!download_cancel_set_action(order->cancel, close_on_cancel, watch)) {
        close_now(watch, CLOSED_BY_CANCEL);
    }
    return 1;
}

/** Forgets the token's action and disarms the timers, waiting out a callback in flight, so nothing runs on the watch after. */
static close_reason stop_watch(deadline_watch *watch, download_cancel *token) {
    download_cancel_set_action(token, NULL, NULL);
    end_timer(watch->deadline_timer);
    end_timer(watch->idle_timer);
    return watch->reason;
}

typedef enum read_end {
    READ_DONE,
    READ_STOPPED,
    READ_FAILED
} read_end;

/** One wait for bytes and one read of what arrived; 0 bytes read at the end of the body. */
static int read_some(deadline_watch *watch, uint8_t *chunk, DWORD *read) {
    HINTERNET handle = blocking_request(watch);
    DWORD available = 0;
    if (handle == NULL || !WinHttpQueryDataAvailable(handle, &available)) {
        return 0;
    }
    *read = 0;
    if (available == 0) {
        return 1;
    }
    handle = blocking_request(watch);
    return handle != NULL && WinHttpReadData(handle, chunk, available < READ_CHUNK ? available : READ_CHUNK, read);
}

/**
 * Reads the body as it arrives: each wait asks only for what is available, so a chunk reaches the consumer as soon as
 * it lands instead of once a buffer fills.
 */
static read_end read_body(transfer *state, deadline_watch *watch, DWORD *error) {
    uint8_t *chunk = download_allocate(READ_CHUNK);
    if (chunk == NULL) {
        state->stop = STOP_OUT_OF_MEMORY;
        return READ_STOPPED;
    }
    read_end end = READ_DONE;
    for (;;) {
        DWORD read = 0;
        if (!read_some(watch, chunk, &read)) {
            *error = GetLastError();
            end = READ_FAILED;
            break;
        }
        if (read == 0) {
            break;
        }
        rearm_idle(watch);
        if (!transfer_take(state, chunk, read)) {
            end = READ_STOPPED;
            break;
        }
    }
    download_release(chunk);
    return end;
}

typedef struct response_head {
    long status;
    wchar_t *next;
    int out_of_memory;
    int through_tunnel;
} response_head;

/**
 * @implNote WinHTTP answers a proxy's refusal of the tunnel as if it were the target's response, so an answer to a
 * request through a proxy counts only when it came over TLS: its server certificate is what the proxy cannot forge.
 */
static int came_through_tunnel(const transfer *state, HINTERNET handle) {
    if (state->request.proxy == NULL) {
        return 1;
    }
    PCCERT_CONTEXT certificate = NULL;
    DWORD size = sizeof certificate;
    if (!WinHttpQueryOption(handle, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate, &size) || certificate == NULL) {
        return 0;
    }
    CertFreeCertificateContext(certificate);
    return 1;
}

/** Reads the head holding the lock; 0 when a close took the handle first. */
static int read_head(transfer *state, deadline_watch *watch, const wchar_t *current, response_head *head) {
    HINTERNET handle = hold_request(watch);
    if (handle != NULL) {
        head->status = status_of(handle);
        head->through_tunnel = came_through_tunnel(state, handle);
        if (!head->through_tunnel) {
            release_request(watch);
            return 1;
        }
        if (is_redirect(head->status) && transfer_follows_redirects(state)) {
            head->next = redirect_target(handle, current, &head->out_of_memory);
        } else {
            transfer_begin_response(state, head->status);
            char *text = raw_headers(handle, &head->out_of_memory);
            head->out_of_memory = head->out_of_memory || (text != NULL && !keep_headers(state, text));
            download_release(text);
        }
    }
    release_request(watch);
    return handle != NULL;
}

static void refuse_tunnel(transfer *state, long status) {
    download_refuse(state->answer, "check that the proxy accepts a CONNECT tunnel to this host, and its credentials",
                    "the proxy %s refused the tunnel to %s with status %ld", state->request.proxy,
                    state->request.url, status);
}

/** Settles a timeout by the phase it struck in: before the head the connection or idle wait, after it the idle wait. */
static void settle_timeout(transfer *state, int sent_whole) {
    if (!sent_whole) {
        transfer_settle_timed_out(state, DOWNLOAD_CUT_CONNECT);
    } else {
        transfer_settle_timed_out(state, state->request.idle_milliseconds != 0 ? DOWNLOAD_CUT_IDLE
                                                                                : DOWNLOAD_CUT_DEADLINE);
    }
}

static void settle_failed_read(transfer *state, DWORD error) {
    if (error == ERROR_WINHTTP_TIMEOUT) {
        settle_timeout(state, 1);
    } else if (state->declared_known && state->bytes < state->declared) {
        transfer_settle_cut(state, DOWNLOAD_CUT_SHORT);
    } else {
        refuse_error(state, error);
    }
}

/** Takes the final head and body into the transfer and settles it; 1 always, the answer being the host's own. */
static int take_response(transfer *state, deadline_watch *watch) {
    if (!transfer_take_head(state)) {
        transfer_settle_stopped(state);
        return 1;
    }
    DWORD error = ERROR_SUCCESS;
    read_end end = read_body(state, watch, &error);
    if (end == READ_STOPPED) {
        transfer_settle_stopped(state);
    } else if (end == READ_FAILED) {
        settle_failed_read(state, error);
        return 0;
    } else {
        transfer_settle_completed(state);
    }
    return 1;
}

typedef struct hop {
    const url_parts *parts;
    deadline_watch *watch;
    int is_authorized;
    wchar_t *next;
    hop_outcome outcome;
} hop;

/** Settles a head that is not the target's or ran out of memory, or follows a redirect; 0 when it was neither. */
static int took_special_head(transfer *state, response_head *head, hop *current) {
    if (!head->through_tunnel) {
        refuse_tunnel(state, head->status);
        return 1;
    }
    if (head->out_of_memory) {
        download_release(head->next);
        download_out_of_memory(state->answer);
        return 1;
    }
    if (is_redirect(head->status) && transfer_follows_redirects(state)) {
        current->next = head->next;
        current->outcome = HOP_REDIRECTED;
        return 1;
    }
    return 0;
}

/** One request and its answer; 1 when the answer is settled, 0 when a call failed. */
static int exchange(transfer *state, hop *current) {
    HINTERNET handle = blocking_request(current->watch);
    int sent_whole = 0;
    int sent = handle == NULL ? 0 : send_request(&state->request, handle, current->is_authorized, &sent_whole);
    if (sent < 0) {
        download_out_of_memory(state->answer);
        return 1;
    }
    if (sent == 0) {
        DWORD error = handle == NULL ? ERROR_WINHTTP_OPERATION_CANCELLED : GetLastError();
        if (error == ERROR_WINHTTP_TIMEOUT) {
            settle_timeout(state, sent_whole);
        } else {
            refuse_error(state, error);
        }
        return 0;
    }
    rearm_idle(current->watch);
    close_at_test_point(current->watch, DOWNLOAD_CLOSE_AFTER_RECEIVE);
    response_head head;
    memset(&head, 0, sizeof head);
    if (!read_head(state, current->watch, current->parts->wide_url, &head)) {
        refuse_error(state, ERROR_WINHTTP_OPERATION_CANCELLED);
        return 0;
    }
    if (took_special_head(state, &head, current)) {
        return 1;
    }
    return take_response(state, current->watch);
}

/** Settles a hop a close ended: the token's stop, the idle deadline, or the deadline. */
static void settle_closed(transfer *state, close_reason reason) {
    if (reason == CLOSED_BY_CANCEL) {
        state->stop = STOP_CANCELLED;
        transfer_settle_stopped(state);
    } else if (reason == CLOSED_BY_IDLE) {
        transfer_settle_timed_out(state, DOWNLOAD_CUT_IDLE);
    } else {
        transfer_settle_timed_out(state, DOWNLOAD_CUT_DEADLINE);
    }
}

static void take_hop(transfer *state, ULONGLONG deadline, hop *current) {
    winhttp_handles handles;
    deadline_watch watch;
    current->outcome = HOP_ANSWERED;
    current->watch = &watch;
    if (!open_handles(&state->request, current->parts, &handles)) {
        refuse_error(state, GetLastError());
    } else if (!start_watch(&watch, handles.request, deadline, &state->request)) {
        download_out_of_memory(state->answer);
    } else {
        int completed = exchange(state, current);
        close_at_test_point(&watch, DOWNLOAD_CLOSE_AFTER_EXCHANGE);
        close_reason reason = stop_watch(&watch, state->request.cancel);
        if (reason != CLOSED_NOT && !completed) {
            download_release(current->next);
            current->next = NULL;
            current->outcome = HOP_ANSWERED;
            settle_closed(state, reason);
        }
        handles.request = watch.request;
    }
    close_handles(&handles);
}

static void refuse_redirect(transfer *state) {
    download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected to a url it may not follow",
                    state->request.url);
}

typedef struct origin {
    wchar_t *host;
    INTERNET_PORT port;
} origin;

/** 0 when memory ran out, which leaves no origin to send the authorization to. */
static int remember_origin(origin *known, const url_parts *parts) {
    known->host = copy_wide(parts->host, wcslen(parts->host));
    known->port = parts->port;
    return known->host != NULL;
}

static int is_origin(const origin *known, const url_parts *parts) {
    return known->host != NULL && known->port == parts->port && _wcsicmp(known->host, parts->host) == 0;
}

/** The hook's plain http, never through a proxy, which carries https alone. */
static int allows_plain_http(const transfer *state) {
    return download_plain_http_is_allowed() && state->request.proxy == NULL;
}

/** Whether the request's rules let it take url, read as UTF-8: through a proxy, never to a loopback host. */
static split_result check_followable(const transfer *state, const wchar_t *url) {
    char *narrow = to_utf8(url);
    if (narrow == NULL) {
        return SPLIT_OUT_OF_MEMORY;
    }
    int follows = download_may_follow(&state->request, narrow);
    download_release(narrow);
    return follows ? SPLIT_OK : SPLIT_MALFORMED;
}

/** Splits the hop's url; 0 with the answer settled when it cannot be taken. */
static int split_hop(transfer *state, int hop_index, wchar_t *current, url_parts *parts) {
    split_result split = split_url(allows_plain_http(state), current, parts);
    if (split == SPLIT_OK) {
        split = check_followable(state, parts->wide_url);
    }
    if (split == SPLIT_OK) {
        return 1;
    }
    free_parts(parts);
    if (split == SPLIT_OUT_OF_MEMORY) {
        download_out_of_memory(state->answer);
    } else if (hop_index == 0) {
        download_refuse(state->answer, "name the file by a complete https url", "%s is not a usable https url",
                        state->request.url);
    } else {
        refuse_redirect(state);
    }
    return 0;
}

static void take_hops(transfer *state, origin *first) {
    ULONGLONG deadline = state->request.deadline_milliseconds == 0
                             ? 0
                             : GetTickCount64() + state->request.deadline_milliseconds;
    int out_of_memory;
    wchar_t *current = to_wide_reporting(state->request.url, &out_of_memory);
    if (out_of_memory) {
        download_out_of_memory(state->answer);
        return;
    }
    for (int hop_index = 0; hop_index <= DOWNLOAD_MAXIMUM_REDIRECTS; hop_index++) {
        url_parts parts;
        if (!split_hop(state, hop_index, current, &parts)) {
            return;
        }
        current = NULL;
        if (hop_index == 0 && !remember_origin(first, &parts)) {
            free_parts(&parts);
            download_out_of_memory(state->answer);
            return;
        }
        hop this_hop = {&parts, NULL, is_origin(first, &parts), NULL, HOP_ANSWERED};
        take_hop(state, deadline, &this_hop);
        free_parts(&parts);
        if (this_hop.outcome == HOP_ANSWERED) {
            return;
        }
        if (this_hop.next == NULL) {
            refuse_redirect(state);
            return;
        }
        current = this_hop.next;
    }
    download_release(current);
    download_refuse(state->answer, DOWNLOAD_PUBLISHED_FIX, "%s redirected more than %d times", state->request.url,
                    DOWNLOAD_MAXIMUM_REDIRECTS);
}

void download_transport_run(transfer *state) {
    origin first = {NULL, 0};
    take_hops(state, &first);
    download_release(first.host);
}
