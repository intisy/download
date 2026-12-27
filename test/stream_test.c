#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/cancel.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "lateness.h"
#include "request_support.h"
#include "thread_support.h"

#define PART_PAUSE_MILLISECONDS 2000u
#define LONG_STALL_MILLISECONDS 6000u
#define MARGIN_MILLISECONDS 4000u
#define RECEIVED_LIMIT 4096
#define CALL_LIMIT 64
#define STEADY_IDLE_MILLISECONDS 4000u
#define STEADY_PAUSE_MILLISECONDS 500u
#define LATE_IDLE_MILLISECONDS 400u
#define LATE_PAUSE_MILLISECONDS 800u
#define STOP_ROUNDS 40u
#define MOST_ATTEMPTS 5u
#define MOST_LATENESS_MILLISECONDS 250u

static const char *const parts[] = {"data: one\n\n", "data: two\n\n", "data: three\n\n", NULL};
static const char *const stalled_parts[] = {"data: first\n\n", "data: never\n\n", NULL};
static const char *const steady_parts[] = {"1\n", "2\n", "3\n", "4\n", "5\n", "6\n", "7\n", "8\n", "9\n", "10\n", NULL};
static const char *const late_parts[] = {"early ", "late", NULL};
static const char *const trailed_parts[] = {"hello", NULL};

/** What a stream heard: the head, each chunk's arrival time and the text, and the settled answer. */
typedef struct heard {
    int heads;
    long status;
    char content_type[64];
    unsigned calls;
    unsigned long long arrivals[CALL_LIMIT];
    char text[RECEIVED_LIMIT];
    size_t length;
    int ends;
    download_outcome end_outcome;
    int stop_after_first;
    int bytes_before_head;
    download_cancel *nested_token;
    const char *nested_url;
    download_outcome nested_outcome;
} heard;

static download_verdict hear_head(void *context, long status, const char *const *values, size_t count) {
    heard *listener = context;
    listener->heads++;
    listener->status = status;
    if (count > 0 && values[0] != NULL) {
        snprintf(listener->content_type, sizeof listener->content_type, "%s", values[0]);
    }
    return DOWNLOAD_CONTINUE;
}

static void fetch_nested(heard *listener) {
    download_request request = request_for(listener->nested_url, 5000);
    request.cancel = listener->nested_token;
    download_answer answer = empty_answer();
    download_stream stream = {sizeof stream, NULL, NULL, NULL, NULL};
    download_fetch_streamed(&request, &stream, &answer);
    listener->nested_outcome = answer.outcome;
    download_answer_release(&answer);
}

static download_verdict hear_bytes(void *context, const uint8_t *bytes, size_t length) {
    heard *listener = context;
    listener->bytes_before_head = listener->bytes_before_head || listener->heads == 0;
    if (listener->calls < CALL_LIMIT) {
        listener->arrivals[listener->calls] = http_now_milliseconds();
    }
    listener->calls++;
    size_t room = sizeof listener->text - 1 - listener->length;
    size_t taken = length < room ? length : room;
    memcpy(listener->text + listener->length, bytes, taken);
    listener->length += taken;
    listener->text[listener->length] = 0;
    if (listener->nested_url != NULL && listener->calls == 1) {
        fetch_nested(listener);
    }
    return listener->stop_after_first ? DOWNLOAD_STOP : DOWNLOAD_CONTINUE;
}

static void hear_end(void *context, const download_answer *answer) {
    heard *listener = context;
    listener->ends++;
    listener->end_outcome = answer->outcome;
}

static download_answer stream_into(heard *listener, const download_request *request) {
    download_stream stream = {sizeof stream, listener, hear_head, hear_bytes, hear_end};
    download_answer answer = empty_answer();
    download_fetch_streamed(request, &stream, &answer);
    return answer;
}

static void path_url(char *url, size_t capacity, unsigned short port, const char *path) {
    url_of(url, capacity, "127.0.0.1", port, path);
}

/**
 * The parts are sent with a pause between them, so a stream that buffered any of the answer would hear two of them at
 * once; this one must hear each part as it lands.
 */
static void chunks_reach_the_sink_as_they_arrive(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/events");
    static const char *const names[] = {"Content-Type", NULL};
    download_request request = request_for(url, 0);
    request.idle_milliseconds = 5000;
    request.response_header_names = names;
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "a stream in parts answered outcome %d: %s\n", (int)answer.outcome, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.status == 200);
    CHECK(listener.heads == 1 && listener.status == 200 && !listener.bytes_before_head);
    check_text(listener.content_type, "text/event-stream", "asked header in the head");
    check_text(listener.text, "data: one\n\ndata: two\n\ndata: three\n\n", "streamed text");
    CHECK(listener.calls == 3);
    CHECK(listener.ends == 1 && listener.end_outcome == DOWNLOAD_RECEIVED);
    for (unsigned call = 1; call < listener.calls && call < CALL_LIMIT; call++) {
        unsigned long long apart = listener.arrivals[call] - listener.arrivals[call - 1];
        if (apart < PART_PAUSE_MILLISECONDS / 2) {
            fprintf(stderr, "chunk %u arrived only %llu ms after the one before it\n", call + 1, apart);
        }
        CHECK(apart >= PART_PAUSE_MILLISECONDS / 2);
    }
    download_answer_release(&answer);
}

static void a_sink_answering_stop_ends_the_transfer(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/stalled");
    download_request request = request_for(url, 0);
    request.idle_milliseconds = LONG_STALL_MILLISECONDS * 2;
    heard listener;
    memset(&listener, 0, sizeof listener);
    listener.stop_after_first = 1;
    unsigned long long started = http_now_milliseconds();
    download_answer answer = stream_into(&listener, &request);
    unsigned long long elapsed = http_now_milliseconds() - started;
    CHECK(answer.outcome == DOWNLOAD_STOPPED_BY_SINK);
    CHECK(listener.calls == 1 && listener.ends == 1 && listener.end_outcome == DOWNLOAD_STOPPED_BY_SINK);
    CHECK(elapsed < LONG_STALL_MILLISECONDS);
    download_answer_release(&answer);
}

typedef struct delayed_stop {
    download_cancel *token;
    unsigned delay;
} delayed_stop;

static void stop_later(void *argument) {
    delayed_stop *stop = argument;
    http_pause(stop->delay);
    download_cancel_stop(stop->token);
}

static void a_token_stops_the_transfer_from_another_thread(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/stalled");
    download_cancel *token = download_cancel_create();
    CHECK(token != NULL);
    if (token == NULL) {
        return;
    }
    download_request request = request_for(url, 0);
    request.idle_milliseconds = LONG_STALL_MILLISECONDS * 2;
    request.cancel = token;
    delayed_stop stop = {token, 500};
    test_thread_start start = {stop_later, &stop};
    test_thread thread;
    heard listener;
    memset(&listener, 0, sizeof listener);
    unsigned long long started = http_now_milliseconds();
    CHECK(test_thread_run(&thread, &start));
    download_answer answer = stream_into(&listener, &request);
    unsigned long long elapsed = http_now_milliseconds() - started;
    test_thread_join(thread);
    if (elapsed >= stop.delay + MARGIN_MILLISECONDS) {
        fprintf(stderr, "a stop after %u ms ended the transfer after %llu ms\n", stop.delay, elapsed);
    }
    CHECK(answer.outcome == DOWNLOAD_CANCELLED);
    CHECK(listener.ends == 1 && listener.end_outcome == DOWNLOAD_CANCELLED);
    CHECK(elapsed < stop.delay + MARGIN_MILLISECONDS);
    download_answer_release(&answer);
    answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_CANCELLED);
    download_answer_release(&answer);
    download_cancel_release(token);
}

/**
 * Stops many transfers from another thread at moments spread over connecting, sending, waiting for the head and
 * streaming. It cannot prove a handle is never used after it is gone, but under the sanitizers and on WinHTTP's own
 * checks such a use would show as a crash or a wrong outcome; each stop must end its transfer as CANCELLED, promptly.
 */
static void many_stops_at_every_moment_each_end_their_transfer(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/stalled");
    unsigned worst = 0;
    for (unsigned round = 0; round < STOP_ROUNDS; round++) {
        download_cancel *token = download_cancel_create();
        CHECK(token != NULL);
        if (token == NULL) {
            return;
        }
        download_request request = request_for(url, 0);
        request.idle_milliseconds = LONG_STALL_MILLISECONDS * 2;
        request.cancel = token;
        delayed_stop stop = {token, (round * 7u) % 60u};
        test_thread_start start = {stop_later, &stop};
        test_thread thread;
        heard listener;
        memset(&listener, 0, sizeof listener);
        unsigned long long started = http_now_milliseconds();
        CHECK(test_thread_run(&thread, &start));
        download_answer answer = stream_into(&listener, &request);
        unsigned elapsed = (unsigned)(http_now_milliseconds() - started);
        test_thread_join(thread);
        worst = elapsed > worst ? elapsed : worst;
        if (answer.outcome != DOWNLOAD_CANCELLED || listener.ends != 1) {
            fprintf(stderr, "round %u, stopped after %u ms: outcome %d, %d ends: %s\n", round, stop.delay,
                    (int)answer.outcome, listener.ends, answer.detail);
            check_failures++;
        }
        download_answer_release(&answer);
        download_cancel_release(token);
    }
    if (worst >= MARGIN_MILLISECONDS + 60u) {
        fprintf(stderr, "the slowest of %u stops took %u ms\n", STOP_ROUNDS, worst);
    }
    CHECK(worst < MARGIN_MILLISECONDS + 60u);
}

static void a_token_in_use_is_refused_to_a_second_transfer(unsigned short port) {
    char url[128];
    char second_url[128];
    path_url(url, sizeof url, port, "/events");
    path_url(second_url, sizeof second_url, port, "/events");
    download_cancel *token = download_cancel_create();
    CHECK(token != NULL);
    if (token == NULL) {
        return;
    }
    download_request request = request_for(url, 10000);
    request.cancel = token;
    heard listener;
    memset(&listener, 0, sizeof listener);
    listener.nested_token = token;
    listener.nested_url = second_url;
    download_answer answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    CHECK(listener.nested_outcome == DOWNLOAD_REFUSED);
    download_answer_release(&answer);
    download_cancel_release(token);
}

static void an_idle_stream_is_cut(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/stalled");
    download_request request = request_for(url, 0);
    request.idle_milliseconds = 600;
    heard listener;
    memset(&listener, 0, sizeof listener);
    unsigned long long started = http_now_milliseconds();
    download_answer answer = stream_into(&listener, &request);
    unsigned long long elapsed = http_now_milliseconds() - started;
    if (answer.outcome != DOWNLOAD_CUT_OFF || answer.cut != DOWNLOAD_CUT_IDLE) {
        fprintf(stderr, "idle stream answered outcome %d cut %d: %s\n", (int)answer.outcome, (int)answer.cut,
                answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_IDLE);
    CHECK(strstr(answer.detail, "sent nothing for 600 ms") != NULL);
    CHECK(listener.calls == 1);
    if (elapsed < 500 || elapsed >= 600 + MARGIN_MILLISECONDS) {
        fprintf(stderr, "an idle deadline of 600 ms ended the stream after %llu ms\n", elapsed);
    }
    CHECK(elapsed >= 500 && elapsed < 600 + MARGIN_MILLISECONDS);
    download_answer_release(&answer);
}

/**
 * The idle deadline counts from the last byte, not from the start: a stream that keeps sending outlives it. The
 * deadline is many pauses long, since the server is a thread of this PC too and falls silent when it is loaded.
 */
static void a_stream_that_keeps_sending_outlives_its_idle_deadline(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/steady");
    download_request request = request_for(url, 0);
    request.idle_milliseconds = STEADY_IDLE_MILLISECONDS;
    heard listener;
    memset(&listener, 0, sizeof listener);
    unsigned long long started = http_now_milliseconds();
    download_answer answer = stream_into(&listener, &request);
    unsigned long long elapsed = http_now_milliseconds() - started;
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "a steady stream answered outcome %d after %llu ms: %s\n", (int)answer.outcome, elapsed,
                answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    CHECK(elapsed > STEADY_IDLE_MILLISECONDS);
    check_text(listener.text, "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", "steady text");
    download_answer_release(&answer);
}

#if defined(_WIN32)
/** On a loaded PC the thread wakes some time after its wait ran out: what came until then came. */
static void a_part_that_came_before_the_thread_woke_is_taken(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/late");
    download_request request = request_for(url, 0);
    request.idle_milliseconds = LATE_IDLE_MILLISECONDS;
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_windows_wake_late(1);
    download_answer answer = stream_into(&listener, &request);
    download_windows_wake_late(0);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "a part that had come was answered outcome %d: %s\n", (int)answer.outcome, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    check_text(listener.text, "early late", "text of a late waking");
    download_answer_release(&answer);
}
#endif

/** Trailers after a chunked body are not the head: a Content-Length there declares nothing, and no asked value comes from them. */
static void trailers_are_not_read_as_the_head(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/trailed");
    static const char *const names[] = {"X-Asked", NULL};
    download_request request = request_for(url, 5000);
    request.response_header_names = names;
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "a trailed stream answered %d cut %d: %s\n", (int)answer.outcome, (int)answer.cut,
                answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && !answer.declared_known);
    CHECK(listener.heads == 1 && listener.content_type[0] == '\0');
    CHECK(answer.header_count == 1 && answer.header_values != NULL && answer.header_values[0] == NULL);
    check_text(listener.text, "hello", "trailed text");
    download_answer_release(&answer);
}

static void a_status_body_is_streamed_too(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/busy");
    download_request request = request_for(url, 5000);
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 503);
    CHECK(listener.heads == 1 && listener.status == 503);
    check_text(listener.text, "{\"error\":\"busy\"}", "status body");
    download_answer_release(&answer);
}

static void a_declared_length_past_the_limit_is_refused_before_reading(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/large");
    download_request request = limited_request_for(url, 5000, 1000);
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_TOO_LARGE);
    CHECK(answer.declared_known && answer.declared == 100000);
    CHECK(answer.bytes == 0 && listener.calls == 0 && listener.heads == 0);
    download_answer_release(&answer);
}

static void an_undeclared_body_past_the_limit_is_stopped_at_it(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/undeclared");
    download_request request = limited_request_for(url, 5000, 1000);
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_TOO_LARGE && !answer.declared_known);
    CHECK(answer.bytes <= 1000 && listener.length <= 1000);
    download_answer_release(&answer);
}

static char large[100000];

static const http_route routes[] = {
    {"/events", 200, "Content-Type: text/event-stream\r\n", NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL,
     PART_PAUSE_MILLISECONDS, 0, parts, NULL},
    {"/stalled", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, LONG_STALL_MILLISECONDS, 0, stalled_parts, NULL},
    {"/steady", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, STEADY_PAUSE_MILLISECONDS, 0, steady_parts, NULL},
    {"/late", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, LATE_PAUSE_MILLISECONDS, 0, late_parts, NULL},
    {"/busy", 503, NULL, "{\"error\":\"busy\"}", 16, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    {"/trailed", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, 0, 0, trailed_parts,
     "X-Asked: from-the-trailer\r\nContent-Length: 999\r\n"},
    {"/large", 200, NULL, large, sizeof large, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    {"/undeclared", 200, NULL, large, sizeof large, HTTP_ROUTE_UNTIL_CLOSE, NULL, NULL, 0, 0, NULL, NULL},
};

/**
 * Runs one test against a server of its own, so no test waits behind a stall an earlier one left the one-connection
 * server serving.
 */
static void run_once(void (*test)(unsigned short port)) {
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    test(http_fixture_port(server));
    free(http_fixture_stop(server));
    http_fixture_free(server);
}

/** The first fetch of a process loads the system's stack, which can take seconds and is no test's to time. */
static void load_the_stack(unsigned short port) {
    char url[128];
    path_url(url, sizeof url, port, "/busy");
    download_request request = request_for(url, 60000);
    heard listener;
    memset(&listener, 0, sizeof listener);
    download_answer answer = stream_into(&listener, &request);
    CHECK(answer.outcome == DOWNLOAD_STATUS);
    download_answer_release(&answer);
}

/**
 * Runs one test, and again when it failed while this PC let threads wake late: what the test timed was then the PC. A
 * failure on a PC that kept up counts at once, and so does the last attempt's.
 */
static void run_alone(void (*test)(unsigned short port)) {
    int failures = check_failures;
    for (unsigned attempt = 1; attempt <= MOST_ATTEMPTS; attempt++) {
        lateness_watch watch;
        check_failures = failures;
        lateness_start(&watch);
        run_once(test);
        unsigned late = lateness_stop(&watch);
        if (check_failures == failures) {
            return;
        }
        fprintf(stderr, "attempt %u failed while a thread woke %u ms late\n", attempt, late);
        if (late < MOST_LATENESS_MILLISECONDS) {
            return;
        }
    }
}

int main(void) {
    memset(large, 'x', sizeof large);
    download_allow_plain_http(1);
    run_once(load_the_stack);
    run_alone(chunks_reach_the_sink_as_they_arrive);
    run_alone(a_sink_answering_stop_ends_the_transfer);
    run_alone(a_token_stops_the_transfer_from_another_thread);
    run_alone(a_token_in_use_is_refused_to_a_second_transfer);
    run_alone(many_stops_at_every_moment_each_end_their_transfer);
    run_alone(an_idle_stream_is_cut);
    run_alone(a_stream_that_keeps_sending_outlives_its_idle_deadline);
#if defined(_WIN32)
    run_alone(a_part_that_came_before_the_thread_woke_is_taken);
#endif
    run_alone(a_status_body_is_streamed_too);
    run_alone(trailers_are_not_read_as_the_head);
    run_alone(a_declared_length_past_the_limit_is_refused_before_reading);
    run_alone(an_undeclared_body_past_the_limit_is_stopped_at_it);
    return check_summary("stream_test");
}
