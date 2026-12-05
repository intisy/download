#include "cancel_internal.h"
#include "memory_internal.h"
#include "transport.h"

#include <string.h>

static void run_claimed(transfer *state) {
    if (transfer_is_cancelled(state)) {
        state->stop = STOP_CANCELLED;
        transfer_settle_stopped(state);
        return;
    }
    download_transport_run(state);
}

void download_run(const download_request *request, download_answer *answer, const transfer_consumer *consumer) {
    transfer state;
    if (!transfer_start(&state, request, answer, consumer)) {
        return;
    }
    if (download_cancel_claim(state.request.cancel) == CANCEL_BUSY) {
        download_refuse(answer, "give each transfer a token of its own",
                        "the token the request for %s names is already in use by another transfer",
                        state.request.url);
    } else {
        run_claimed(&state);
        download_cancel_unclaim(state.request.cancel);
    }
    transfer_finish(&state);
}

typedef struct memory_body {
    download_answer *answer;
    uint64_t limit;
    size_t capacity;
    size_t length;
} memory_body;

static int grow(memory_body *body, size_t wanted) {
    if (wanted <= body->capacity) {
        return 1;
    }
    size_t capacity = body->capacity == 0 ? 4096 : body->capacity;
    while (capacity < wanted) {
        capacity = capacity > ((size_t)-1) / 2 ? wanted : capacity * 2;
    }
    if (capacity > body->limit) {
        capacity = (size_t)body->limit;
    }
    uint8_t *grown = download_reallocate(body->answer->body, capacity);
    if (grown == NULL) {
        return 0;
    }
    body->answer->body = grown;
    body->capacity = capacity;
    return 1;
}

static transfer_stop memory_head(void *context, long status, const char *const *values, size_t count,
                                 int declared_known, uint64_t declared) {
    memory_body *body = context;
    (void)values;
    (void)count;
    int reserves = status >= 200 && status <= 299 && declared_known && declared > 0 && declared <= body->limit;
    return !reserves || grow(body, (size_t)declared) ? STOP_NONE : STOP_OUT_OF_MEMORY;
}

static transfer_stop memory_bytes(void *context, const uint8_t *bytes, size_t length) {
    memory_body *body = context;
    if (!grow(body, body->length + length)) {
        return STOP_OUT_OF_MEMORY;
    }
    memcpy(body->answer->body + body->length, bytes, length);
    body->length += length;
    return STOP_NONE;
}

void download_fetch_into_memory(const download_request *request, download_answer *answer) {
    int limited = request != NULL && request->size >= sizeof *request && request->limited &&
                  request->byte_limit <= (uint64_t)((size_t)-1);
    memory_body body = {answer, limited ? request->byte_limit : 0, 0, 0};
    transfer_consumer consumer = {&body, 0, memory_head, memory_bytes};
    if (!limited) {
        transfer state;
        if (transfer_start(&state, request, answer, &consumer)) {
            download_refuse(answer, "set a byte limit the memory can hold for a whole fetch",
                            "the request for %s sets no byte limit a whole fetch can hold", request->url);
        }
        return;
    }
    download_run(request, answer, &consumer);
    if (answer->size >= sizeof *answer && answer->outcome != DOWNLOAD_RECEIVED) {
        download_release(answer->body);
        answer->body = NULL;
    }
}

static transfer_stop stream_head(void *context, long status, const char *const *values, size_t count,
                                 int declared_known, uint64_t declared) {
    const download_stream *stream = context;
    (void)declared_known;
    (void)declared;
    if (stream->head == NULL) {
        return STOP_NONE;
    }
    return stream->head(stream->context, status, values, count) == DOWNLOAD_CONTINUE ? STOP_NONE : STOP_BY_SINK;
}

static transfer_stop stream_bytes(void *context, const uint8_t *bytes, size_t length) {
    const download_stream *stream = context;
    if (stream->bytes == NULL) {
        return STOP_NONE;
    }
    return stream->bytes(stream->context, bytes, length) == DOWNLOAD_CONTINUE ? STOP_NONE : STOP_BY_SINK;
}

void download_fetch_streamed(const download_request *request, const download_stream *stream,
                             download_answer *answer) {
    transfer_consumer consumer = {(void *)stream, 1, stream_head, stream_bytes};
    if (stream == NULL || stream->size < sizeof *stream) {
        transfer state;
        if (transfer_start(&state, request, answer, &consumer)) {
            download_refuse(answer, "send a stream whose size covers its first shape",
                            "the stream for %s is smaller than its first shape", request->url);
        }
        return;
    }
    download_run(request, answer, &consumer);
    if (stream->end != NULL && answer->size >= sizeof *answer) {
        stream->end(stream->context, answer);
    }
}
