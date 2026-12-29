#ifndef DOWNLOAD_FETCH_H
#define DOWNLOAD_FETCH_H

/**
 * @file
 * One request over the operating system's HTTPS stack (WinHTTP, or libcurl loaded at run time), its answer taken
 * whole into memory or streamed to the caller. download_request is read only up to its `size`; the caller sets
 * download_answer's `size` and the library fills the members that size covers. Every call is safe from any thread.
 */

#include <stddef.h>
#include <stdint.h>

#include "download/cancel.h"
#include "download/sha256.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Room for the longest detail whole: two urls as a detail tells them, 1024 bytes each, and what is said of them. */
#define DOWNLOAD_DETAIL_SIZE 2304
#define DOWNLOAD_PROXY_SIZE 280
#define DOWNLOAD_PROXY_VARIABLE_SIZE 16
/** The most an answer's headers may take, each counted as its name, its value and 4 bytes; a longer head is REFUSED. */
#define DOWNLOAD_HEAD_LIMIT 65536u
#define DOWNLOAD_NETWORK_FIX "check the network, then try again"
#define DOWNLOAD_PUBLISHED_FIX "check that the server still publishes this url"

/**
 * One request. `url` is https, or plain http to `localhost`, `127.0.0.1` or `[::1]` alone, which is sent straight there
 * past any proxy the system or the environment names, but for what `user_listed` adds. `method` NULL is GET, otherwise 1 to 16 capital letters; a GET
 * carries no body, and a HEAD answer is taken without one. `body` with `body_length` and `content_type` are what a write sends.
 * A `body` that is not NULL with a `body_length` of 0 is an empty one and sends `Content-Length: 0` with any method that
 * may carry a body; a NULL `body` sends none, except for POST and PUT, which say 0.
 * `header_lines`, NULL-terminated whole `Name: value` lines, are sent on every hop, so they may not carry
 * Authorization, Proxy-Authorization or Cookie. No line may carry Content-Length or Transfer-Encoding, which the
 * library sends itself. `authorization` is the whole value of an Authorization header.
 * A header whose value is empty is sent so; NULL sends none. A stream sends no header of the library's own beyond what a
 * connection needs, since its request may be someone else's; a whole fetch into memory, a file or the store sends
 * `User-Agent: download` where the caller names none.
 * `etag` and `last_modified` are validators a previous answer carried. `deadline_milliseconds` bounds the whole
 * transfer, `idle_milliseconds` the wait for any next byte, and `connect_milliseconds` the connection (0 is 15
 * seconds, never past the deadline); 0 sets none for the first two, at least one of them must be set, and none may
 * pass INT_MAX. `limited` with `byte_limit` bounds the body. `response_header_names`, NULL-terminated, are the headers
 * the answer carries by name. `proxy`, an `http://host:port` whose host is a name or a literal address, carries the
 * request through a CONNECT tunnel, with `proxy_user` and `proxy_password` sent as Basic credentials when given. NULL
 * takes the proxy the variables HTTPS_PROXY, ALL_PROXY and NO_PROXY name, else the system's own (docs/platforms.md).
 * `cancel`, when not NULL, stops the transfer from another thread. The first shape ends at `cancel`.
 * `secret_header_lines`, appended after it, are whole lines held to the rule `authorization` is held to: an API key
 * belongs there, never in `header_lines`. `hop_check`, appended after those, is asked with `hop_context` for every url
 * a redirect leads to before it is followed, once the rules below allowed it: answering 0 refuses that hop, ending the
 * transfer as REFUSED without contacting it. It runs on the transfer's thread; NULL follows every redirect the rules
 * allow. `user_listed`, appended after `hop_context`, is 1 when the caller's user listed the address themselves of
 * every url this request names, or its `hop_check` allows, that is plain http to an address of the private network
 * (download_travels_in_clear in origin.h). Such a url is refused without it, and a redirect to one without a
 * `hop_check` is too, unless it stays at the url's own origin; it is sent straight there, past any proxy, and never
 * through a named one. `redirects_answered`, appended after it, is 1 when a GET's redirect is to be the final answer,
 * as any other method's always is: nothing is followed and `hop_check` is not asked. It is as wide as it is so that no
 * byte of it stands in the padding an older caller's request ends with.
 *
 * @implNote A request whose method is not GET is never redirected: a 3xx answers STATUS, so a body is never sent to an
 * address the caller did not name. `authorization` and `secret_header_lines` reach only the scheme, host and port the
 * url names, never a hop a redirect leads elsewhere. A header value or url holding a line break is refused before
 * anything is sent. TLS is always verified against the system's trust store. A request naming a proxy never goes
 * around it: a proxy that refuses the tunnel is REFUSED, and nothing is sent directly or as plain proxying. Such a
 * proxy, or one a variable names, is never handed the Windows user's sign-in, only the credentials given with it, and no
 * server is; the
 * proxy the system's own settings name may be, as a corporate one asks.
 */
/** A caller's verdict on one redirect target: 1 lets the transfer follow it, 0 refuses it. */
typedef int (*download_hop_check)(void *context, const char *url);

typedef struct download_request {
    uint32_t size;
    const char *url;
    const char *method;
    const uint8_t *body;
    size_t body_length;
    const char *content_type;
    const char *const *header_lines;
    const char *authorization;
    const char *etag;
    const char *last_modified;
    unsigned deadline_milliseconds;
    unsigned idle_milliseconds;
    unsigned connect_milliseconds;
    int limited;
    uint64_t byte_limit;
    const char *const *response_header_names;
    const char *proxy;
    const char *proxy_user;
    const char *proxy_password;
    download_cancel *cancel;
    const char *const *secret_header_lines;
    download_hop_check hop_check;
    void *hop_context;
    int user_listed;
    uint64_t redirects_answered;
} download_request;

typedef enum download_outcome {
    DOWNLOAD_RECEIVED,
    DOWNLOAD_NOT_MODIFIED,
    DOWNLOAD_STATUS,
    DOWNLOAD_CUT_OFF,
    DOWNLOAD_TOO_LARGE,
    DOWNLOAD_STOPPED_BY_SINK,
    DOWNLOAD_CANCELLED,
    DOWNLOAD_HASH_MISMATCH,
    DOWNLOAD_UNWRITABLE,
    DOWNLOAD_REFUSED,
    DOWNLOAD_OUT_OF_MEMORY
} download_outcome;

/** Why a CUT_OFF answer ended: short of its declared length, past the deadline, idle too long, or never connected. */
typedef enum download_cut {
    DOWNLOAD_CUT_NONE,
    DOWNLOAD_CUT_SHORT,
    DOWNLOAD_CUT_DEADLINE,
    DOWNLOAD_CUT_IDLE,
    DOWNLOAD_CUT_CONNECT
} download_cut;

/** Why the system refused a certificate; one can have several faults at once. */
typedef enum download_certificate_fault {
    DOWNLOAD_CERTIFICATE_UNTRUSTED = 1,
    DOWNLOAD_CERTIFICATE_OUT_OF_DATE = 2,
    DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME = 4,
    DOWNLOAD_CERTIFICATE_UNACCEPTABLE = 8
} download_certificate_fault;

/** Why the proxy failed a request, before the server was asked. */
typedef enum download_proxy_fault {
    DOWNLOAD_PROXY_UNUSABLE = 1,
    DOWNLOAD_PROXY_NOT_REACHED = 2,
    DOWNLOAD_PROXY_WANTS_SIGN_IN = 3,
    DOWNLOAD_PROXY_REFUSED_TUNNEL = 4
} download_proxy_fault;

typedef enum download_proxy_source {
    DOWNLOAD_PROXY_FROM_REQUEST = 1,
    DOWNLOAD_PROXY_FROM_VARIABLE = 2,
    DOWNLOAD_PROXY_FROM_SYSTEM = 3
} download_proxy_source;

/**
 * What a transfer found. STATUS carries the final status; CUT_OFF its `cut`, and `declared` for a body cut short;
 * TOO_LARGE a body past the byte limit, refused before reading when `declared_known`; REFUSED and the other failures a
 * `detail` and a `fix`; a detail tells the url without its user part, query and fragment. `bytes` and `sha256` are the body taken. `etag` and `last_modified` are the validators the
 * final answer sent; `header_values` holds one value per name the request asked for, in its order, NULL for one not
 * sent. `body` is the body a whole fetch took into memory. `host_unresolved` marks a REFUSED answer whose host name did
 * not resolve; `already_stored` a store answer served without a transfer. The first shape ends there, and a member
 * appended since is filled only where `size` covers it. `open_file_limit` marks a REFUSED or UNWRITABLE answer that
 * needed one more file or socket than this process may open: it is that limit, which a system may set as low as 256,
 * and 0 for any other answer; Windows sets none. A name that does not resolve while fewer than 8 more files may be
 * opened carries that mark and not `host_unresolved`, since no system tells the two apart there. `head_too_large` is 1 for
 * a REFUSED answer whose headers passed DOWNLOAD_HEAD_LIMIT. `certificate_faults` holds every download_certificate_fault
 * the system told of the certificate of the server, or of an https proxy, for a REFUSED answer that failed on it, and 0
 * for any other answer; libcurl tells the first fault it finds alone. `proxy_fault` is the one download_proxy_fault a
 * REFUSED or CUT_OFF answer failed on, and 0 for any other answer; `proxy_source` is then the download_proxy_source that
 * named the proxy, `proxy_variable` the variable's name for one that did, and `proxy` the proxy as `scheme://host:port`,
 * never with its login: without the port for the system's own, and empty for a value no address can be read from.
 * Everything allocated is released with download_answer_release.
 */
typedef struct download_answer {
    uint32_t size;
    download_outcome outcome;
    download_cut cut;
    long status;
    int declared_known;
    uint64_t declared;
    uint64_t bytes;
    char sha256[DOWNLOAD_SHA256_HEX_SIZE];
    char *etag;
    char *last_modified;
    char **header_values;
    size_t header_count;
    uint8_t *body;
    char detail[DOWNLOAD_DETAIL_SIZE];
    const char *fix;
    int host_unresolved;
    int already_stored;
    uint64_t open_file_limit;
    uint64_t head_too_large;
    uint64_t certificate_faults;
    uint64_t proxy_fault;
    uint64_t proxy_source;
    char proxy_variable[DOWNLOAD_PROXY_VARIABLE_SIZE];
    char proxy[DOWNLOAD_PROXY_SIZE];
} download_answer;

/**
 * Overwrites and frees what the answer holds and leaves its members empty; its `size` is kept. What it holds goes only
 * here, never to free, and a member the caller points at a block of its own must be NULL again before: see
 * download_release.
 */
void download_answer_release(download_answer *answer);

/**
 * Takes a 2xx body whole into `answer->body`, bounded by the request's byte limit, which a whole fetch must set. Any
 * other status answers STATUS with no body.
 */
void download_fetch_into_memory(const download_request *request, download_answer *answer);

typedef enum download_verdict {
    DOWNLOAD_CONTINUE,
    DOWNLOAD_STOP
} download_verdict;

/**
 * Where a streamed answer goes. `head` hears the final status and the asked headers' values once, before any byte;
 * `bytes` each chunk in order as it arrives, of any final status; `end` the settled answer, once, whatever ended the
 * transfer, before download_fetch_streamed returns. A callback answering STOP ends the transfer as STOPPED_BY_SINK.
 * `header`, appended after `end`, hears every header of the final answer before `head`, one call each, the repeats of a
 * name in the order sent: the name in any case, the value's bytes as sent without the blanks around them. Both live for
 * the call only. An answer with a header HTTP does not allow is REFUSED and none of it heard, whoever takes it.
 * `size` is the caller's; members appended later are read only when it covers them.
 */
typedef struct download_stream {
    uint32_t size;
    void *context;
    download_verdict (*head)(void *context, long status, const char *const *header_values, size_t header_count);
    download_verdict (*bytes)(void *context, const uint8_t *bytes, size_t length);
    void (*end)(void *context, const download_answer *answer);
    download_verdict (*header)(void *context, const char *name, const char *value);
} download_stream;

/** Streams the answer to `stream` as it arrives, holding no more of it than one chunk. */
void download_fetch_streamed(const download_request *request, const download_stream *stream,
                             download_answer *answer);

/** Whether the test hook has allowed plain http to every host; always 0 in the shipped library. */
int download_plain_http_is_allowed(void);

#ifdef __cplusplus
}
#endif

#endif
