#ifndef DOWNLOAD_TRANSFER_H
#define DOWNLOAD_TRANSFER_H

#include <stddef.h>
#include <stdint.h>

#include "download/fetch.h"
#include "headers.h"
#include "url.h"

/** Why a transfer's own callbacks ended it early; NONE while it runs. Each settles the answer its own way. */
typedef enum transfer_stop {
    STOP_NONE,
    STOP_NO_BODY,
    STOP_TOO_LARGE,
    STOP_HEAD_TOO_LARGE,
    STOP_HEADER_NOT_ALLOWED,
    STOP_BODY_WITHOUT_HEAD,
    STOP_BY_SINK,
    STOP_UNWRITABLE,
    STOP_OUT_OF_MEMORY,
    STOP_CANCELLED,
    STOP_IDLE
} transfer_stop;

#define DOWNLOAD_USER_AGENT "download"

/**
 * What takes an answer's head and body: memory, a file or the caller's stream. `takes_every_status` is set for a
 * stream, which hears the body of any final status; the others take a 2xx body only. `names_the_library` is set for a
 * whole fetch, which sends DOWNLOAD_USER_AGENT where the caller names none; a stream may carry someone else's request.
 * `header`, NULL for one that wants none, hears each header of the final answer before `head`.
 */
typedef struct transfer_consumer {
    void *context;
    int takes_every_status;
    int names_the_library;
    transfer_stop (*head)(void *context, long status, const char *const *values, size_t count, int declared_known,
                          uint64_t declared);
    transfer_stop (*bytes)(void *context, const uint8_t *bytes, size_t length);
    transfer_stop (*header)(void *context, const char *name, const char *value);
} transfer_consumer;

/**
 * One transfer: the request read to its full shape, its url as a detail may tell it (download_show_url), the answer it
 * fills, and the body's running hash and count. The transports call into it as the answer arrives and settle it through
 * transfer_settle_*.
 */
typedef struct transfer {
    download_request request;
    char shown_url[DOWNLOAD_SHOWN_URL_SIZE];
    download_answer *answer;
    transfer_consumer consumer;
    download_sha256 hash;
    uint64_t bytes;
    long status;
    int declared_known;
    uint64_t declared;
    int head_taken;
    transfer_stop stop;
    size_t name_count;
    size_t head_size;
    header_line held;
    header_list headers;
} transfer;

/** Reads request to its full shape into the transfer and empties the answer; 0 with the answer settled when unusable. */
int transfer_start(transfer *state, const download_request *request, download_answer *answer,
                   const transfer_consumer *consumer);

/** Forgets the last response's head, as a redirect or a 1xx does before the next one, and takes status as the new one's. */
void transfer_begin_response(transfer *state, long status);

/**
 * Takes one header line of a response, its line end left out, and keeps the header when it is a validator, a name the
 * request asked for or the consumer hears them all; 0 with the stop set when memory ran out, the head has grown past
 * DOWNLOAD_HEAD_LIMIT or HTTP does not allow the line.
 *
 * @implNote libcurl before 8.18.0 hands on the rest of a folded line as a line of its own, so each is held until the
 * next one or transfer_end_header_lines tells that it is whole.
 */
int transfer_take_header_line(transfer *state, const char *line, size_t length);

/** Takes the last header line, once the head has ended; 0 as transfer_take_header_line. */
int transfer_end_header_lines(transfer *state);

/** Whether a redirect is followed: only a GET's is, and not where the request wants it answered. */
int transfer_follows_redirects(const transfer *state);

/**
 * Takes the final response's head once; 1 when its body is to be read, 0 when the transfer ends here, with the stop
 * saying why: no body wanted (a 304 or a status the consumer does not take), too large, or the sink's own stop.
 */
int transfer_take_head(transfer *state);

/** Takes one chunk of the body: limit, hash, then the consumer; 1 to continue, 0 with the stop set. */
int transfer_take(transfer *state, const uint8_t *bytes, size_t length);

/** Whether the request's token was stopped; a stop set by a transport's own poll sets STOP_CANCELLED. */
int transfer_is_cancelled(const transfer *state);

/** Settles a transfer that ran to the end of its answer. */
void transfer_settle_completed(transfer *state);

/** Settles a transfer its own callbacks or a poll ended, by the stop they set. */
void transfer_settle_stopped(transfer *state);

void transfer_settle_cut(transfer *state, download_cut cut);

/** Settles a transfer the deadline, the idle wait or the connect deadline ended, naming which. */
void transfer_settle_timed_out(transfer *state, download_cut cut);

/** Writes the count and the hash into the answer, once the transfer is settled. */
void transfer_finish(transfer *state);

/** The answer a caller built before any member was appended to it; a smaller one is refused. */
#define DOWNLOAD_ANSWER_FIRST_SHAPE (offsetof(download_answer, already_stored) + sizeof(int))

/** The stream a caller built before any member was appended to it; a smaller one is refused. */
#define DOWNLOAD_STREAM_FIRST_SHAPE (offsetof(download_stream, end) + sizeof(((download_stream *)0)->end))

/**
 * Reads a request of any shape from its first one on into the full one: the members its size covers, copied, and the
 * members appended since, zero. A request is never read past its size.
 */
void download_read_request(const download_request *request, download_request *full);

/** Empties an answer whose size covers its first shape, leaving it REFUSED until settled; 0 for a smaller one. */
int download_answer_start(download_answer *answer);

void download_refuse(download_answer *answer, const char *fix, const char *format, ...);

/** Answers that memory ran out, releasing what the answer had taken so it carries nothing. */
void download_out_of_memory(download_answer *answer);

void download_mark_host_unresolved(download_answer *answer);

/** Marks the answer with the faults of a refused certificate, where the caller's answer has the member. */
void download_mark_certificate(download_answer *answer, unsigned faults);

/**
 * Marks the answer with `fault`, a download_proxy_fault, of the proxy that `source` named, through `variable` or NULL,
 * and that is at `proxy`, empty when it has no address; where the caller's answer has the members.
 */
void download_mark_proxy(download_answer *answer, download_proxy_fault fault, download_proxy_source source,
                         const char *variable, const char *proxy);

/** Refuses since this process has too few files free, so `what` `undone`, and marks the answer with the limit. */
void download_refuse_for_open_files(download_answer *answer, const char *what, const char *undone);

#endif
