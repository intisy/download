#include "transfer.h"
#include "file_system.h"
#include "memory_internal.h"
#include "request.h"
#include "text.h"
#include "url.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void download_refuse(download_answer *answer, const char *fix, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(answer->detail, sizeof answer->detail, format, arguments);
    va_end(arguments);
    answer->outcome = DOWNLOAD_REFUSED;
    answer->fix = fix;
}

void download_mark_host_unresolved(download_answer *answer) {
    answer->host_unresolved = 1;
}

/** Whether the caller's answer has the member that ends at `end`. */
static int answer_covers(const download_answer *answer, size_t end) {
    return answer->size >= end;
}

void download_refuse_for_open_files(download_answer *answer, const char *what, const char *undone) {
    uint64_t limit = download_open_file_limit();
    download_refuse(answer, "close what is no longer read, or raise the limit (ulimit -n)",
                    "this process has too few files free, its limit is %llu, so %s %s", (unsigned long long)limit, what,
                    undone);
    if (answer_covers(answer, offsetof(download_answer, open_file_limit) + sizeof answer->open_file_limit)) {
        answer->open_file_limit = limit;
    }
}

void download_mark_certificate(download_answer *answer, unsigned faults) {
    if (answer_covers(answer, offsetof(download_answer, certificate_faults) + sizeof answer->certificate_faults)) {
        answer->certificate_faults = faults;
    }
}

void download_mark_proxy(download_answer *answer, download_proxy_fault fault, download_proxy_source source,
                         const char *variable, const char *proxy) {
    if (!answer_covers(answer, offsetof(download_answer, proxy) + sizeof answer->proxy)) {
        return;
    }
    answer->proxy_fault = fault;
    answer->proxy_source = source;
    snprintf(answer->proxy_variable, sizeof answer->proxy_variable, "%s", variable == NULL ? "" : variable);
    snprintf(answer->proxy, sizeof answer->proxy, "%s", proxy);
}

static void refuse_too_large_a_head(transfer *state) {
    download_answer *answer = state->answer;
    download_refuse(answer, "ask the server's operator to send fewer or shorter headers",
                    "%s answered with more than %u bytes of headers", state->shown_url, DOWNLOAD_HEAD_LIMIT);
    if (answer_covers(answer, offsetof(download_answer, head_too_large) + sizeof answer->head_too_large)) {
        answer->head_too_large = 1;
    }
}

static void release_values(download_answer *answer) {
    for (size_t index = 0; answer->header_values != NULL && index < answer->header_count; index++) {
        download_release(answer->header_values[index]);
        answer->header_values[index] = NULL;
    }
}

void download_answer_release(download_answer *answer) {
    release_values(answer);
    download_release(answer->header_values);
    download_release(answer->etag);
    download_release(answer->last_modified);
    download_release(answer->body);
    answer->header_values = NULL;
    answer->header_count = 0;
    answer->etag = NULL;
    answer->last_modified = NULL;
    answer->body = NULL;
}

void download_out_of_memory(download_answer *answer) {
    download_answer_release(answer);
    answer->detail[0] = 0;
    answer->fix = NULL;
    answer->outcome = DOWNLOAD_OUT_OF_MEMORY;
}

int download_answer_start(download_answer *answer) {
    if (answer->size < DOWNLOAD_ANSWER_FIRST_SHAPE) {
        if (answer->size >= offsetof(download_answer, outcome) + sizeof answer->outcome) {
            answer->outcome = DOWNLOAD_REFUSED;
        }
        return 0;
    }
    uint32_t size = answer->size;
    memset(answer, 0, size < sizeof *answer ? size : sizeof *answer);
    answer->size = size;
    answer->outcome = DOWNLOAD_REFUSED;
    return 1;
}

static size_t count_names(const char *const *names) {
    size_t count = 0;
    while (names != NULL && names[count] != NULL) {
        count++;
    }
    return count;
}

static int start_values(transfer *state) {
    download_answer *answer = state->answer;
    state->name_count = count_names(state->request.response_header_names);
    if (state->name_count == 0) {
        return 1;
    }
    answer->header_values = download_allocate(state->name_count * sizeof *answer->header_values);
    if (answer->header_values == NULL) {
        return 0;
    }
    memset(answer->header_values, 0, state->name_count * sizeof *answer->header_values);
    answer->header_count = state->name_count;
    return 1;
}

void download_read_request(const download_request *request, download_request *full) {
    size_t covered = request->size < sizeof *full ? request->size : sizeof *full;
    memset(full, 0, sizeof *full);
    memcpy(full, request, covered);
    full->size = (uint32_t)sizeof *full;
}

int transfer_start(transfer *state, const download_request *request, download_answer *answer,
                   const transfer_consumer *consumer) {
    memset(state, 0, sizeof *state);
    state->answer = answer;
    state->consumer = *consumer;
    download_sha256_start(&state->hash);
    if (!download_answer_start(answer)) {
        return 0;
    }
    if (request == NULL || request->size < DOWNLOAD_REQUEST_FIRST_SHAPE) {
        download_refuse(answer, "send a request whose size covers its first shape",
                        "the request is smaller than its first shape");
        return 0;
    }
    download_read_request(request, &state->request);
    download_show_url(state->request.url, state->shown_url);
    if (!download_request_is_usable(&state->request, state->shown_url, answer)) {
        return 0;
    }
    if (!start_values(state)) {
        download_out_of_memory(answer);
        return 0;
    }
    return 1;
}

void transfer_begin_response(transfer *state, long status) {
    download_answer *answer = state->answer;
    state->status = status;
    state->declared_known = 0;
    state->declared = 0;
    release_values(answer);
    download_release(answer->etag);
    download_release(answer->last_modified);
    answer->etag = NULL;
    answer->last_modified = NULL;
    download_headers_release(&state->headers);
    download_header_line_release(&state->held);
    state->head_size = 0;
}

static int names(const char *name, size_t length, const char *wanted) {
    return download_equal_ignoring_case(name, length, wanted);
}

/** Keeps the first value a response sends for a slot, as WinHTTP answers a name with its first. */
static int keep_first(char **slot, const char *value, size_t length) {
    if (*slot != NULL) {
        return 1;
    }
    *slot = download_copy_text(value, length);
    return *slot != NULL;
}

static void parse_declared(transfer *state, const char *value, size_t length) {
    int is_number = length > 0 && length < 20;
    uint64_t number = 0;
    for (size_t index = 0; is_number && index < length; index++) {
        is_number = value[index] >= '0' && value[index] <= '9';
        number = number * 10 + (uint64_t)(value[index] - '0');
    }
    if (is_number) {
        state->declared = number;
    }
    state->declared_known = is_number;
}

/** Keeps the header wherever the answer has a place for it; 0 when memory ran out. */
static int keep_by_name(transfer *state, const char *name, size_t name_length, const char *value,
                        size_t value_length) {
    download_answer *answer = state->answer;
    int kept = 1;
    if (names(name, name_length, "etag")) {
        kept = keep_first(&answer->etag, value, value_length);
    } else if (names(name, name_length, "last-modified")) {
        kept = keep_first(&answer->last_modified, value, value_length);
    } else if (names(name, name_length, "content-length")) {
        parse_declared(state, value, value_length);
    }
    for (size_t index = 0; kept && index < state->name_count; index++) {
        if (names(name, name_length, state->request.response_header_names[index])) {
            kept = keep_first(&answer->header_values[index], value, value_length);
        }
    }
    return kept;
}

/** Keeps the header the line holds, or sets the stop. */
static void keep_header_line(transfer *state, const char *line, size_t length) {
    const char *colon = memchr(line, ':', length);
    size_t name_length = colon == NULL ? 0 : (size_t)(colon - line);
    size_t value_length = colon == NULL ? 0 : length - name_length - 1;
    const char *value = download_trim_header_value(colon == NULL ? line : colon + 1, &value_length);
    if (!download_header_is_allowed(line, name_length, value, value_length)) {
        state->stop = STOP_HEADER_NOT_ALLOWED;
    } else if (!keep_by_name(state, line, name_length, value, value_length) ||
               (state->consumer.header != NULL &&
                !download_headers_append(&state->headers, line, name_length, value, value_length))) {
        state->stop = STOP_OUT_OF_MEMORY;
    }
}

int transfer_end_header_lines(transfer *state) {
    if (state->held.length > 0) {
        keep_header_line(state, state->held.text, state->held.length);
    }
    download_header_line_release(&state->held);
    return state->stop == STOP_NONE;
}

static void join_to_held_line(transfer *state, const char *rest, size_t length) {
    if (state->held.length == 0) {
        state->stop = STOP_HEADER_NOT_ALLOWED;
    } else if (!download_header_line_continue(&state->held, rest, length)) {
        state->stop = STOP_OUT_OF_MEMORY;
    }
}

static void hold_line(transfer *state, const char *line, size_t length) {
    if (state->held.length > 0) {
        keep_header_line(state, state->held.text, state->held.length);
    }
    if (state->stop == STOP_NONE && !download_header_line_start(&state->held, line, length)) {
        state->stop = STOP_OUT_OF_MEMORY;
    }
}

int transfer_take_header_line(transfer *state, const char *line, size_t length) {
    state->head_size += length + strlen("\r\n");
    if (state->head_size > DOWNLOAD_HEAD_LIMIT) {
        state->stop = STOP_HEAD_TOO_LARGE;
    } else if (length == 0) {
        state->stop = STOP_HEADER_NOT_ALLOWED;
    } else if (line[0] == ' ' || line[0] == '\t') {
        join_to_held_line(state, line, length);
    } else {
        hold_line(state, line, length);
    }
    return state->stop == STOP_NONE;
}

int transfer_follows_redirects(const transfer *state) {
    return download_request_is_get(&state->request) && !state->request.redirects_answered;
}

static int is_success(long status) {
    return status >= 200 && status <= 299;
}

static int passes_limit(const transfer *state, uint64_t total) {
    return state->request.limited && total > state->request.byte_limit;
}

/** Hands every header to the consumer and drops them, since the body may take an hour. */
static transfer_stop tell_headers(transfer *state) {
    transfer_stop heard = STOP_NONE;
    for (const kept_header *header = state->headers.first; header != NULL && heard == STOP_NONE;
         header = header->next) {
        heard = state->consumer.header(state->consumer.context, header->name, header->value);
    }
    download_headers_release(&state->headers);
    return heard;
}

static transfer_stop judge_head(transfer *state) {
    int wants_body = state->status != 304 && !download_request_is_head(&state->request) &&
                     (is_success(state->status) || state->consumer.takes_every_status);
    if (wants_body && state->declared_known && passes_limit(state, state->declared)) {
        return STOP_TOO_LARGE;
    }
    transfer_stop heard = tell_headers(state);
    if (heard == STOP_NONE && state->consumer.head != NULL) {
        heard = state->consumer.head(state->consumer.context, state->status,
                                     (const char *const *)state->answer->header_values, state->name_count,
                                     state->declared_known, state->declared);
    }
    if (heard != STOP_NONE) {
        return heard;
    }
    return wants_body ? STOP_NONE : STOP_NO_BODY;
}

int transfer_take_head(transfer *state) {
    state->head_taken = 1;
    state->answer->status = state->status;
    state->stop = judge_head(state);
    return state->stop == STOP_NONE;
}

int transfer_take(transfer *state, const uint8_t *bytes, size_t length) {
    if (state->stop != STOP_NONE) {
        return 0;
    }
    if (transfer_is_cancelled(state)) {
        state->stop = STOP_CANCELLED;
        return 0;
    }
    if (passes_limit(state, state->bytes + length) || state->bytes + length < state->bytes) {
        state->stop = STOP_TOO_LARGE;
        return 0;
    }
    download_sha256_add(&state->hash, bytes, length);
    state->bytes += length;
    state->stop = state->consumer.bytes == NULL || length == 0
                      ? STOP_NONE
                      : state->consumer.bytes(state->consumer.context, bytes, length);
    return state->stop == STOP_NONE;
}

int transfer_is_cancelled(const transfer *state) {
    return download_cancel_is_stopped(state->request.cancel);
}

void transfer_settle_completed(transfer *state) {
    download_answer *answer = state->answer;
    answer->status = state->status;
    answer->declared_known = state->declared_known;
    answer->declared = state->declared;
    if (state->status == 304) {
        answer->outcome = DOWNLOAD_NOT_MODIFIED;
    } else if (state->declared_known && state->bytes != state->declared && state->status != 204 &&
               !download_request_is_head(&state->request) &&
               (is_success(state->status) || state->consumer.takes_every_status)) {
        transfer_settle_cut(state, DOWNLOAD_CUT_SHORT);
    } else if (!is_success(state->status)) {
        answer->outcome = DOWNLOAD_STATUS;
    } else {
        answer->outcome = DOWNLOAD_RECEIVED;
    }
}

void transfer_settle_cut(transfer *state, download_cut cut) {
    download_answer *answer = state->answer;
    answer->outcome = DOWNLOAD_CUT_OFF;
    answer->cut = cut;
    answer->declared_known = state->declared_known;
    answer->declared = state->declared;
    if (cut == DOWNLOAD_CUT_SHORT) {
        snprintf(answer->detail, sizeof answer->detail, "%s ended after %llu of the %llu bytes it declared",
                 state->shown_url, (unsigned long long)state->bytes, (unsigned long long)state->declared);
        answer->fix = DOWNLOAD_NETWORK_FIX;
    }
}

void transfer_settle_timed_out(transfer *state, download_cut cut) {
    download_answer *answer = state->answer;
    const char *what = cut == DOWNLOAD_CUT_IDLE      ? "sent nothing for"
                       : cut == DOWNLOAD_CUT_CONNECT ? "could not be connected to within"
                                                     : "did not finish within";
    unsigned milliseconds = cut == DOWNLOAD_CUT_IDLE      ? state->request.idle_milliseconds
                            : cut == DOWNLOAD_CUT_CONNECT ? download_connect_milliseconds(&state->request)
                                                          : state->request.deadline_milliseconds;
    transfer_settle_cut(state, cut);
    snprintf(answer->detail, sizeof answer->detail, "%s %s %u ms", state->shown_url, what, milliseconds);
    answer->fix = DOWNLOAD_NETWORK_FIX;
}

static void settle_too_large(transfer *state) {
    download_answer *answer = state->answer;
    answer->outcome = DOWNLOAD_TOO_LARGE;
    answer->declared_known = state->declared_known;
    answer->declared = state->declared;
    snprintf(answer->detail, sizeof answer->detail, "%s served more than the %llu bytes the request allows",
             state->shown_url, (unsigned long long)state->request.byte_limit);
    answer->fix = DOWNLOAD_PUBLISHED_FIX;
}

void transfer_settle_stopped(transfer *state) {
    download_answer *answer = state->answer;
    answer->status = state->status;
    switch (state->stop) {
    case STOP_NO_BODY:
        transfer_settle_completed(state);
        break;
    case STOP_TOO_LARGE:
        settle_too_large(state);
        break;
    case STOP_HEAD_TOO_LARGE:
        refuse_too_large_a_head(state);
        break;
    case STOP_HEADER_NOT_ALLOWED:
        download_refuse(answer, "ask the server's operator to mend the headers it sends",
                        "%s answered with a header HTTP does not allow", state->shown_url);
        break;
    case STOP_BODY_WITHOUT_HEAD:
        download_refuse(answer, "ask the server's operator to answer with HTTP/1.1 or later",
                        "%s answered with a body and no final head", state->shown_url);
        break;
    case STOP_UNWRITABLE:
        answer->outcome = DOWNLOAD_UNWRITABLE;
        snprintf(answer->detail, sizeof answer->detail, "the body of %s could not be written", state->shown_url);
        answer->fix = "free space where the file is written, or name a writable destination";
        break;
    case STOP_OUT_OF_MEMORY:
        download_out_of_memory(answer);
        break;
    case STOP_CANCELLED:
        answer->outcome = DOWNLOAD_CANCELLED;
        snprintf(answer->detail, sizeof answer->detail, "the transfer of %s was cancelled", state->shown_url);
        answer->fix = NULL;
        break;
    case STOP_IDLE:
        transfer_settle_timed_out(state, DOWNLOAD_CUT_IDLE);
        break;
    default:
        answer->outcome = DOWNLOAD_STOPPED_BY_SINK;
        break;
    }
}

void transfer_finish(transfer *state) {
    download_answer *answer = state->answer;
    download_header_line_release(&state->held);
    download_headers_release(&state->headers);
    answer->bytes = state->bytes;
    download_sha256_hex(&state->hash, answer->sha256);
    download_overwrite(&state->hash, sizeof state->hash);
}
