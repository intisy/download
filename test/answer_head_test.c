#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"

/**
 * @file
 * The whole head of an answer as a stream hears it, and a redirect answered instead of followed. Each expected text is
 * headers the route adds, as `name=value` lines.
 */

#define HEARD_LIMIT 90000u
#define VALUE_THAT_FITS 60000
#define ONE_MEGABYTE 1048576
#define VALUE_PAST_THE_LIMIT 65536
#define THE_WHOLE_BODY HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL
#define ELSEWHERE "http://127.0.0.1:9/elsewhere"

typedef struct heard {
    char text[HEARD_LIMIT];
    size_t length;
    unsigned headers;
    unsigned stop_at;
    int heads;
    long status;
    int out_of_order;
    size_t body_length;
} heard;

static heard listener;
static char long_value[VALUE_PAST_THE_LIMIT + 64];
static char fitting_value[VALUE_THAT_FITS + 64];
static char many_headers[80000];
static char endless_value[ONE_MEGABYTE + 64];

static download_verdict hear_header(void *context, const char *name, const char *value) {
    heard *one = context;
    one->out_of_order = one->out_of_order || one->heads > 0;
    one->headers++;
    size_t room = sizeof one->text - one->length;
    int written = snprintf(one->text + one->length, room, "%s=%s\n", name, value);
    one->length += written > 0 && (size_t)written < room ? (size_t)written : 0;
    return one->headers == one->stop_at ? DOWNLOAD_STOP : DOWNLOAD_CONTINUE;
}

static download_verdict hear_head(void *context, long status, const char *const *values, size_t count) {
    heard *one = context;
    (void)values;
    (void)count;
    one->heads++;
    one->status = status;
    return DOWNLOAD_CONTINUE;
}

static download_verdict hear_bytes(void *context, const uint8_t *bytes, size_t length) {
    heard *one = context;
    (void)bytes;
    one->out_of_order = one->out_of_order || one->heads == 0;
    one->body_length += length;
    return DOWNLOAD_CONTINUE;
}

static download_answer stream_of_size(const download_request *request, size_t size) {
    download_stream stream = {(uint32_t)size, &listener, hear_head, hear_bytes, NULL, hear_header};
    download_answer answer = empty_answer();
    memset(&listener.length, 0, sizeof listener - offsetof(heard, length));
    listener.text[0] = 0;
    download_fetch_streamed(request, &stream, &answer);
    CHECK(!listener.out_of_order);
    return answer;
}

static download_answer stream_path(unsigned short port, const char *path, int redirects_answered) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, path);
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    request.redirects_answered = redirects_answered;
    return stream_of_size(&request, sizeof(download_stream));
}

static void expect_headers(unsigned short port, const char *path, const char *expected) {
    download_answer answer = stream_path(port, path, 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.heads == 1);
    if (strstr(listener.text, expected) == NULL) {
        fprintf(stderr, "%s: outcome %d %s, expected\n%s\nheard\n%s\n", path, (int)answer.outcome, answer.detail,
                expected, listener.text);
        check_failures++;
    }
    download_answer_release(&answer);
}

static int is_heard_before(const char *first, const char *second) {
    const char *found = strstr(listener.text, first);
    return found != NULL && strstr(found, second) != NULL;
}

/** WinHTTP sorts the headers it knows before the others, so only the repeats of one name have an order everywhere. */
static void every_header_is_heard_with_its_repeats_in_order(unsigned short port) {
    expect_headers(port, "/repeats", "X-Empty=\n");
    CHECK(is_heard_before("Set-Cookie=a=1\n", "ookie=b=2\n") && is_heard_before("X-One=1\n", "X-One=2\n"));
    CHECK(strstr(listener.text, "Content-Length=2\n") != NULL && listener.headers == 7);
    CHECK(listener.body_length == 2);
}

/** A value is handed on as its bytes are, whatever they encode. */
static void a_value_past_ascii_keeps_its_bytes(unsigned short port) {
    expect_headers(port, "/bytes", "X-Wide=caf\xC3\xA9 \xE2\x82\xAC\nX-Narrow=caf\xE9\n");
}

static void blanks_around_a_value_are_dropped(unsigned short port) {
    expect_headers(port, "/blanks", "X-Padded=a \t b\n");
}

static void expect_refused_unheard(const download_answer *answer, const char *what) {
    if (answer->outcome != DOWNLOAD_REFUSED || listener.headers != 0 || listener.heads != 0) {
        fprintf(stderr, "%s: outcome %d, %u headers heard: %s\n%s\n", what, (int)answer->outcome, listener.headers,
                answer->detail, listener.text);
        check_failures++;
    }
}

/** WinHTTP answers a head past its own limit with either of two errors, the second in about one of 200 requests. */
static int says_the_head_is_too_large(const char *detail) {
#if defined(_WIN32)
    if (strstr(detail, "WinHTTP error 12152") != NULL) {
        return 1;
    }
#endif
    return strstr(detail, "more than 65536 bytes of headers") != NULL;
}

/** The mark is for the caller that words the refusal itself, and tells what the detail tells. */
static int marks_the_head(const download_answer *answer) {
    int named = strstr(answer->detail, "more than 65536 bytes of headers") != NULL;
    return answer->head_too_large == (uint64_t)named && answer->open_file_limit == 0;
}

static void expect_head_refused(const download_answer *answer, const char *what) {
    CHECK(marks_the_head(answer));
    if (answer->outcome != DOWNLOAD_REFUSED || !says_the_head_is_too_large(answer->detail) || answer->fix == NULL) {
        fprintf(stderr, "%s: outcome %d: %s\n", what, (int)answer->outcome, answer->detail);
        check_failures++;
    }
}

/** Handed on as it is, such a header would say something else to whoever reads it next. */
static void a_header_that_breaks_the_rules_of_http_is_refused(unsigned short port) {
    static const char *const paths[] = {"/cr-in-name", "/nul-in-name", "/blank-in-name", "/no-name",
                                        "/letter-in-name", "/cr-in-value", "/nul-in-value", "/control-in-value",
                                        "/delete-in-value", "/status-line-in-head"};
    for (size_t index = 0; index < sizeof paths / sizeof paths[0]; index++) {
        download_answer answer = stream_path(port, paths[index], 0);
        expect_refused_unheard(&answer, paths[index]);
        download_answer_release(&answer);
    }
}

/** A redirect is read as strictly as any answer, and its body's trailers say nothing of the next one. */
static void a_followed_redirect_is_held_to_the_rules_too(unsigned short port) {
    download_answer answer = stream_path(port, "/start-with-a-bad-header", 0);
    expect_refused_unheard(&answer, "/start-with-a-bad-header");
    download_answer_release(&answer);
    expect_headers(port, "/start-with-a-trailer", "X-Landed=yes\n");
}

/** WinHTTP puts blanks in the place of the line end and keeps those that follow it, which means the same. */
#if defined(_WIN32)
#define JOINED "a   rest"
#define JOINED_WITH_A_COLON "a  \tX-Forged: b"
#else
#define JOINED "a rest"
#define JOINED_WITH_A_COLON "a X-Forged: b"
#endif

static void a_folded_line_is_joined(unsigned short port) {
    expect_headers(port, "/folded", "X-Folded=" JOINED "\n");
    expect_headers(port, "/folded-with-a-colon", "X-Folded=" JOINED_WITH_A_COLON "\n");
    CHECK(strstr(listener.text, "X-Forged=") == NULL);
}

#if !defined(_WIN32)
static void a_blank_before_the_colon_is_refused(unsigned short port) {
    download_answer answer = stream_path(port, "/blank-after-name", 0);
    expect_refused_unheard(&answer, "/blank-after-name");
    download_answer_release(&answer);
}

static void expect_from_the_stand_in(const char *url, const char *expected) {
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    download_answer answer = stream_of_size(&request, sizeof(download_stream));
    if (expected == NULL) {
        expect_refused_unheard(&answer, url);
        CHECK(strstr(answer.detail, "a header HTTP does not allow") != NULL && answer.fix != NULL);
    } else if (answer.outcome != DOWNLOAD_RECEIVED || strcmp(listener.text, expected) != 0) {
        fprintf(stderr, "%s: outcome %d %s, heard\n%s\n", url, (int)answer.outcome, answer.detail, listener.text);
        check_failures++;
    }
    download_answer_release(&answer);
}

/** The stand-in libcurl hands on each line as it came, as one before 8.18.0 does. */
static void a_libcurl_that_joins_no_folded_line_answers_alike(void) {
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    expect_from_the_stand_in("https://forge.invalid/folded", "X-Folded=a rest\n");
    expect_from_the_stand_in("https://forge.invalid/folded-with-a-colon", "X-Folded=a X-Forged: b\n");
    expect_from_the_stand_in("https://forge.invalid/folded-thrice", "X-Folded=a b c\nX-Next=d\n");
    expect_from_the_stand_in("https://forge.invalid/folded-from-nothing", "X-Folded=a\n");
    expect_from_the_stand_in("https://forge.invalid/folded-first", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-line-in-head", NULL);
    expect_from_the_stand_in("https://forge.invalid/nul-in-a-folded-line", NULL);
    expect_from_the_stand_in("https://forge.invalid/nul-in-a-header", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-on-the-next-line", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-of-two-digits", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-of-four-digits", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-with-a-letter", NULL);
    expect_from_the_stand_in("https://forge.invalid/status-after-two-blanks", "");
    expect_from_the_stand_in("https://forge.invalid/status-alone", "");
    download_request request = request_for("https://forge.invalid/folded-for-ever", NOT_TIMED_MILLISECONDS);
    download_answer answer = stream_of_size(&request, sizeof(download_stream));
    expect_head_refused(&answer, "/folded-for-ever");
    download_answer_release(&answer);
    download_curl_use_library(NULL);
}
/** The stand-in reports such a transfer as a success whatever the version, as libcurl 8.19.0 does. */
static void an_unended_head_is_refused_where_libcurl_reports_success(void) {
    static const char *const urls[] = {"https://forge.invalid/cut-in-head", "https://forge.invalid/cut-before-head",
                                       "https://forge.invalid/cut-in-the-last-line-end",
                                       "https://forge.invalid/cut-within-the-status"};
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    for (size_t index = 0; index < sizeof urls / sizeof urls[0]; index++) {
        download_request request = request_for(urls[index], NOT_TIMED_MILLISECONDS);
        download_answer answer = stream_of_size(&request, sizeof(download_stream));
        expect_refused_unheard(&answer, urls[index]);
        CHECK(strstr(answer.detail, "before the head of its answer ended") != NULL && answer.fix != NULL);
        download_answer_release(&answer);
    }
    download_request request = request_for("https://forge.invalid/body-without-head", NOT_TIMED_MILLISECONDS);
    download_answer answer = stream_of_size(&request, sizeof(download_stream));
    expect_refused_unheard(&answer, request.url);
    CHECK(strstr(answer.detail, "with a body and no final head") != NULL && answer.fix != NULL);
    CHECK(listener.body_length == 0);
    download_answer_release(&answer);
    download_curl_use_library(NULL);
}
#else
/** WinHTTP takes the blank away before anyone sees it, as RFC 9112 asks of a proxy. */
static void a_blank_before_the_colon_is_gone(unsigned short port) {
    expect_headers(port, "/blank-after-name", "X-A=b\n");
}

static void headers_windows_does_not_hand_out_refuse_the_answer(unsigned short port) {
    download_windows_refuse_header_forms(2);
    download_answer answer = stream_path(port, "/repeats", 0);
    expect_refused_unheard(&answer, "headers not handed out");
    CHECK(strstr(answer.detail, "headers") != NULL && answer.fix != NULL);
    download_answer_release(&answer);
    download_windows_refuse_header_forms(0);
}
#endif

_Static_assert(offsetof(download_request, redirects_answered) >=
                   offsetof(download_request, user_listed) + sizeof(void *),
               "a member in the padding an older request ended with is read from a caller that never set it");

/** The older request's size covers its padding, which holds anything. */
static void a_request_of_the_shape_before_follows_a_redirect(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    memset((char *)&request + offsetof(download_request, user_listed) + sizeof request.user_listed, 0xA5,
           sizeof request - offsetof(download_request, user_listed) - sizeof request.user_listed);
    request.size = (uint32_t)(offsetof(download_request, user_listed) + sizeof(void *));
    download_answer answer = stream_of_size(&request, sizeof(download_stream));
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.status == 200);
    download_answer_release(&answer);
}

static void a_trailer_is_no_header(unsigned short port) {
    download_answer answer = stream_path(port, "/trailed", 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.headers > 0);
    CHECK(strstr(listener.text, "X-Late") == NULL);
    download_answer_release(&answer);
}

static void a_head_past_the_limit_is_refused_unheard(unsigned short port) {
    static const char *const paths[] = {"/long", "/many", "/endless"};
    for (size_t index = 0; index < sizeof paths / sizeof paths[0]; index++) {
        download_answer answer = stream_path(port, paths[index], 0);
        expect_head_refused(&answer, paths[index]);
        CHECK(listener.headers == 0 && listener.heads == 0 && listener.body_length == 0);
        download_answer_release(&answer);
    }
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/long");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 100);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    expect_head_refused(&answer, "into memory");
    CHECK(answer.body == NULL);
    download_answer_release(&answer);
}

/** An answer cut there would else look like a whole one with fewer headers and an empty body. */
static void an_answer_that_ends_inside_its_head_is_refused(unsigned short port) {
    static const char *const paths[] = {"/cut-in-a-header", "/cut-after-a-header",
                                        "/cut-after-a-length", "/cut-in-the-last-line-end", "/cut-in-a-redirect",
                                        "/cut-after-an-interim-head",
#if !defined(_WIN32)
                                        "/cut-after-status-line",
#endif
                                        "/cut-in-status-line"};
    for (size_t index = 0; index < sizeof paths / sizeof paths[0]; index++) {
        download_answer answer = stream_path(port, paths[index], 0);
        expect_refused_unheard(&answer, paths[index]);
        CHECK(answer.fix != NULL && answer.detail[0] != 0);
        download_answer_release(&answer);
    }
}

#if defined(_WIN32)
/** WinHTTP hands out the same head for it as for one that ended, so nothing tells the two apart. */
static void a_head_cut_after_its_status_line_looks_whole_on_windows(unsigned short port) {
    download_answer answer = stream_path(port, "/cut-after-status-line", 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.headers == 0 && listener.body_length == 0);
    download_answer_release(&answer);
}
#endif

static void a_status_line_without_a_status_of_three_digits_is_refused(unsigned short port) {
    static const char *const paths[] = {"/no-status", "/status-of-two-digits", "/status-of-four-digits"};
    for (size_t index = 0; index < sizeof paths / sizeof paths[0]; index++) {
        download_answer answer = stream_path(port, paths[index], 0);
        expect_refused_unheard(&answer, paths[index]);
        download_answer_release(&answer);
    }
}

static void a_tab_after_the_status_is_taken_for_the_blank(unsigned short port) {
    download_answer answer = stream_path(port, "/status-before-a-tab", 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.status == 200 && listener.headers == 1);
    download_answer_release(&answer);
}

static void a_head_within_the_limit_is_heard_whole(unsigned short port) {
    download_answer answer = stream_path(port, "/fits", 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.length > VALUE_THAT_FITS);
    download_answer_release(&answer);
}

static void a_stop_at_a_header_ends_the_transfer(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/repeats");
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    download_stream stream = {sizeof stream, &listener, hear_head, hear_bytes, NULL, hear_header};
    download_answer answer = empty_answer();
    memset(&listener, 0, sizeof listener);
    listener.stop_at = 2;
    download_fetch_streamed(&request, &stream, &answer);
    CHECK(answer.outcome == DOWNLOAD_STOPPED_BY_SINK);
    CHECK(listener.headers == 2 && listener.heads == 0 && listener.body_length == 0);
    download_answer_release(&answer);
}

static void a_stream_of_the_first_shape_hears_no_header(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/repeats");
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    download_answer answer = stream_of_size(&request, offsetof(download_stream, header));
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.heads == 1 && listener.headers == 0);
    download_answer_release(&answer);
}

static void only_the_last_head_of_a_followed_redirect_is_heard(unsigned short port) {
    download_answer answer = stream_path(port, "/start", 0);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && listener.status == 200 && listener.heads == 1);
    CHECK(strstr(listener.text, "X-Landed=yes\n") != NULL && strstr(listener.text, "X-First") == NULL);
    download_answer_release(&answer);
}

static void a_redirect_is_the_answer_where_the_request_says_so(unsigned short port) {
    download_answer answer = stream_path(port, "/away", 1);
    if (answer.outcome != DOWNLOAD_STATUS || answer.status != 302) {
        fprintf(stderr, "a redirect to be answered: outcome %d, status %ld: %s\n", (int)answer.outcome, answer.status,
                answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 302 && listener.status == 302);
    CHECK(strstr(listener.text, "Location=" ELSEWHERE "\n") != NULL && listener.body_length == 5);
    download_answer_release(&answer);
}

/** The flag is about redirects alone: the request stays a GET without a body or a Content-Type. */
static void a_request_that_answers_redirects_is_sent_as_any_get(http_fixture *server) {
    download_answer answer = stream_path(http_fixture_port(server), "/repeats", 1);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    const char *last = log;
    for (const char *next = log; next != NULL; next = strstr(next + 1, "GET /repeats")) {
        last = next;
    }
    CHECK(last != NULL && strncmp(last, "GET /repeats", 12) == 0);
    CHECK(last != NULL && strstr(last, "Content-Type") == NULL && strstr(last, "Content-Length") == NULL);
    free(log);
}

#define AS_WRITTEN(text) 200, NULL, text, sizeof(text) - 1, HTTP_ROUTE_BODY_ALONE, NULL, NULL, 0, 0, NULL, NULL

static const char *const trailed_parts[] = {"hello", NULL};

static const http_route routes[] = {
    {"/repeats", 200, "Set-Cookie: a=1\r\nX-One: 1\r\nset-cookie: b=2\r\nX-Empty:\r\nX-One: 2\r\n", "ok", 2,
     THE_WHOLE_BODY},
    {"/bytes", 200, "X-Wide: caf\xC3\xA9 \xE2\x82\xAC\r\nX-Narrow: caf\xE9\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/blanks", 200, "X-Padded: \t a \t b \t\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/cr-in-name", 200, "X-A\rX-Forged: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/nul-in-name", 200, "X-A\x06X-Forged: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/blank-in-name", 200, "X-A X-B: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/blank-after-name", 200, "X-A : b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/no-name", 200, ": b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/letter-in-name", 200, "X-\xC3\xA9: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/cr-in-value", 200, "X-A: a\rX-Forged: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/nul-in-value", 200, "X-A: a\x06\x62\r\nX-B: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/control-in-value", 200, "X-A: a\x01\x62\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/delete-in-value", 200, "X-A: a\x7F\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/status-line-in-head", 200, "X-A: a\r\nHTTP/1.1 500 Forged: yes\r\nX-B: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/folded", 200, "X-Folded: a\r\n rest\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/folded-with-a-colon", 200, "X-Folded: a\r\n\tX-Forged: b\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/start-with-a-bad-header", 302, "X-A: a\x01\r\nLocation: /landing\r\n", "", 0, THE_WHOLE_BODY},
    {"/start-with-a-trailer", 302, "Location: /landing\r\n", NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, 0, 0,
     trailed_parts, "X A: 1\r\n"},
    {"/trailed", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, 0, 0, trailed_parts, "X-Late: 1\r\n"},
    {"/fits", 200, fitting_value, "ok", 2, THE_WHOLE_BODY},
    {"/long", 200, long_value, "ok", 2, THE_WHOLE_BODY},
    {"/many", 200, many_headers, "ok", 2, THE_WHOLE_BODY},
    {"/endless", 200, endless_value, "ok", 2, THE_WHOLE_BODY},
    {"/start", 302, "X-First: yes\r\nLocation: /landing\r\n", "", 0, THE_WHOLE_BODY},
    {"/landing", 200, "X-Landed: yes\r\n", "ok", 2, THE_WHOLE_BODY},
    {"/cut-in-status-line", AS_WRITTEN("HTTP/1.1 200")},
    {"/cut-after-status-line", AS_WRITTEN("HTTP/1.1 200 OK\r\n")},
    {"/cut-in-a-header", AS_WRITTEN("HTTP/1.1 200 OK\r\nX-A: a\r\nX-B: b")},
    {"/cut-after-a-header", AS_WRITTEN("HTTP/1.1 200 OK\r\nX-A: a\r\n")},
    {"/cut-after-a-length", AS_WRITTEN("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: a\r\n")},
    {"/cut-in-the-last-line-end", AS_WRITTEN("HTTP/1.1 200 OK\r\nX-A: a\r\n\r")},
    {"/cut-in-a-redirect", AS_WRITTEN("HTTP/1.1 302 Found\r\nLocation: /landing\r\n")},
    {"/cut-after-an-interim-head", AS_WRITTEN("HTTP/1.1 103 Early Hints\r\nX-A: a\r\n\r\n")},
    {"/no-status", AS_WRITTEN("HTTP/1.1 \r\nX-A: a\r\n\r\nok")},
    {"/status-of-two-digits", AS_WRITTEN("HTTP/1.1 20 OK\r\nX-A: a\r\n\r\nok")},
    {"/status-of-four-digits", AS_WRITTEN("HTTP/1.1 2000 OK\r\nX-A: a\r\n\r\nok")},
    {"/status-before-a-tab", AS_WRITTEN("HTTP/1.1 200\tOK\r\nX-A: a\r\n\r\nok")},
    {"/away", 302, "Location: " ELSEWHERE "\r\n", "moved", 5, THE_WHOLE_BODY},
};

static void write_long_headers(void) {
    snprintf(endless_value, sizeof endless_value, "X-Endless: %0*d\r\n", ONE_MEGABYTE, 0);
    snprintf(long_value, sizeof long_value, "X-Long: %0*d\r\n", VALUE_PAST_THE_LIMIT, 0);
    snprintf(fitting_value, sizeof fitting_value, "X-Long: %0*d\r\n", VALUE_THAT_FITS, 0);
    size_t length = 0;
    while (length < 70000) {
        length += (size_t)snprintf(many_headers + length, sizeof many_headers - length, "X-Many: %0100d\r\n", 0);
    }
}

static void run_every_test(http_fixture *server) {
    unsigned short port = http_fixture_port(server);
    every_header_is_heard_with_its_repeats_in_order(port);
    a_value_past_ascii_keeps_its_bytes(port);
#if defined(_WIN32)
    download_windows_refuse_header_forms(1);
    a_value_past_ascii_keeps_its_bytes(port);
    download_windows_refuse_header_forms(0);
#endif
    blanks_around_a_value_are_dropped(port);
    a_header_that_breaks_the_rules_of_http_is_refused(port);
#if !defined(_WIN32)
    a_blank_before_the_colon_is_refused(port);
    a_libcurl_that_joins_no_folded_line_answers_alike();
    an_unended_head_is_refused_where_libcurl_reports_success();
#else
    a_blank_before_the_colon_is_gone(port);
    headers_windows_does_not_hand_out_refuse_the_answer(port);
    a_head_cut_after_its_status_line_looks_whole_on_windows(port);
#endif
    a_folded_line_is_joined(port);
    a_followed_redirect_is_held_to_the_rules_too(port);
    a_request_of_the_shape_before_follows_a_redirect(port);
    a_trailer_is_no_header(port);
    a_head_past_the_limit_is_refused_unheard(port);
    a_head_within_the_limit_is_heard_whole(port);
    an_answer_that_ends_inside_its_head_is_refused(port);
    a_status_line_without_a_status_of_three_digits_is_refused(port);
    a_tab_after_the_status_is_taken_for_the_blank(port);
    a_stop_at_a_header_ends_the_transfer(port);
    a_stream_of_the_first_shape_hears_no_header(port);
    only_the_last_head_of_a_followed_redirect_is_heard(port);
    a_redirect_is_the_answer_where_the_request_says_so(port);
    a_request_that_answers_redirects_is_sent_as_any_get(server);
}

int main(void) {
    write_long_headers();
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    CHECK(server != NULL);
    if (server != NULL) {
        run_every_test(server);
        http_fixture_free(server);
    }
    return check_summary("answer_head_test");
}
