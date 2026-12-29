#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "environment_support.h"
#include "hooks.h"
#include "http_fixture.h"
#include "lateness.h"
#include "request_support.h"

#if defined(_WIN32)
#include <windows.h>
#endif

#define BODY_LENGTH 4096
#define CUT_BODY_LENGTH 500
#define ETAG "\"one\""
#define LAST_MODIFIED "Wed, 21 Oct 2015 07:28:00 GMT"
#define SECRET "token s3cr3t-value"
#define DEADLINE_MARGIN_MILLISECONDS 1500u
#define LOCALHOST_WAIT_MILLISECONDS 1000u
#define LOCALHOST_DEADLINE_MILLISECONDS 60000u
#define LOCALHOST_ROUNDS 3u
#define WRITE_BODY "{\"name\":\"renamed\"}"

static char body[BODY_LENGTH];

static void prepare_body(void) {
    for (size_t index = 0; index < BODY_LENGTH; index++) {
        body[index] = (char)('a' + index % 26);
    }
}

static download_answer fetch(const char *url, const char *authorization, unsigned deadline, uint64_t limit) {
    download_request request = limited_request_for(url, deadline, limit);
    request.authorization = authorization;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    return answer;
}

static void a_200_is_received_with_its_validators_and_hash(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_answer answer = fetch(url, NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.status == 200);
    CHECK(answer.bytes == BODY_LENGTH && answer.body != NULL && memcmp(answer.body, body, BODY_LENGTH) == 0);
    download_sha256 expected;
    char expected_hex[DOWNLOAD_SHA256_HEX_SIZE];
    download_sha256_start(&expected);
    download_sha256_add(&expected, (const uint8_t *)body, BODY_LENGTH);
    download_sha256_hex(&expected, expected_hex);
    check_text(answer.sha256, expected_hex, "hash of the body");
    check_text(answer.etag, ETAG, "etag");
    check_text(answer.last_modified, LAST_MODIFIED, "last modified");
    download_answer_release(&answer);
}

static void a_matching_validator_answers_not_modified(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    request.etag = ETAG;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_NOT_MODIFIED && answer.status == 304 && answer.body == NULL);
    download_answer_release(&answer);
}

static void another_status_is_answered_as_status(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/missing");
    download_answer answer = fetch(url, NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 404 && answer.body == NULL);
    download_answer_release(&answer);
}

static void a_body_cut_off_answers_its_declared_length(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/cut");
    download_answer answer = fetch(url, NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_SHORT);
    CHECK(answer.declared_known && answer.declared == 1000 && answer.body == NULL);
    download_answer_release(&answer);
}

static void a_deadline_answers_cut_off_not_refused(void *context) {
    unsigned short port = *(unsigned short *)context;
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/stall");
    download_answer answer = fetch(url, NULL, 300, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_DEADLINE);
    CHECK(answer.bytes == 0);
    CHECK(strstr(answer.detail, "did not finish within 300 ms") != NULL);
    CHECK(answer.fix != NULL);
    download_answer_release(&answer);
}

static void a_body_over_the_limit_is_too_large(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_answer answer = fetch(url, NULL, NOT_TIMED_MILLISECONDS, 100);
    CHECK(answer.outcome == DOWNLOAD_TOO_LARGE && answer.body == NULL);
    download_answer_release(&answer);
}

static void a_request_smaller_than_its_first_shape_is_refused(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    request.size = sizeof(uint32_t);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.bytes == 0);
}

static void a_whole_fetch_without_a_limit_is_refused(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_request request = request_for(url, NOT_TIMED_MILLISECONDS);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "byte limit") != NULL);
    download_answer_release(&answer);
}

static void a_request_with_no_deadline_is_refused(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_answer answer = fetch(url, NULL, 0, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "no usable deadline") != NULL);
    download_answer_release(&answer);
}

static void asked_headers_are_answered_by_name_in_order(unsigned short port) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/limits");
    static const char *const names[] = {"retry-after", "X-Absent", "X-RateLimit-Remaining", NULL};
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    request.response_header_names = names;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 429);
    CHECK(answer.header_count == 3 && answer.header_values != NULL);
    if (answer.header_values != NULL) {
        check_text(answer.header_values[0], "17", "Retry-After");
        CHECK(answer.header_values[1] == NULL);
        check_text(answer.header_values[2], "0", "X-RateLimit-Remaining");
    }
    download_answer_release(&answer);
}

static void run_against_the_server(void) {
    char cut_body[CUT_BODY_LENGTH];
    memset(cut_body, 'c', sizeof cut_body);
    const http_route routes[] = {
        {"/file", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, ETAG, LAST_MODIFIED, 0, 0, NULL, NULL},
        {"/cut", 200, NULL, cut_body, CUT_BODY_LENGTH, 1000, NULL, NULL, 0, 0, NULL, NULL},
        {"/stall", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 1500, 0, NULL, NULL},
        {"/limits", 429, "Retry-After: 17\r\nX-RateLimit-Remaining: 0\r\n", "", 0, HTTP_ROUTE_BODY_LENGTH, NULL,
         NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    unsigned short port = http_fixture_port(server);
    a_200_is_received_with_its_validators_and_hash(port);
    a_matching_validator_answers_not_modified(port);
    another_status_is_answered_as_status(port);
    a_body_cut_off_answers_its_declared_length(port);
    a_body_over_the_limit_is_too_large(port);
    a_request_smaller_than_its_first_shape_is_refused(port);
    a_whole_fetch_without_a_limit_is_refused(port);
    a_request_with_no_deadline_is_refused(port);
    asked_headers_are_answered_by_name_in_order(port);
    run_timed("a_deadline_answers_cut_off_not_refused", a_deadline_answers_cut_off_not_refused, &port);
    free(http_fixture_stop(server));
    http_fixture_free(server);
}

static void send_a_redirect_and_log(const char *location_host, int expects_authorization_after) {
    char extra[200];
    char url[128];
    http_route routes[2] = {
        {"/start", 302, extra, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
        {"/target", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, 2);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    unsigned short port = http_fixture_port(server);
    snprintf(extra, sizeof extra, "Location: http://%s:%u/target\r\n", location_host, (unsigned)port);
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_answer answer = fetch(url, SECRET, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == BODY_LENGTH);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL);
    if (log == NULL) {
        return;
    }
    const char *second = strstr(log, "GET /target ");
    CHECK(second != NULL);
    CHECK(occurrences(log, SECRET) == (expects_authorization_after ? 2u : 1u));
    CHECK(second != NULL && (strstr(second, SECRET) != NULL) == (expects_authorization_after != 0));
    char host_line[64];
    snprintf(host_line, sizeof host_line, "Host: %s:", location_host);
    CHECK(second != NULL && strstr(second, host_line) != NULL);
    free(log);
}

static void authorization_is_not_sent_after_a_cross_host_redirect(void) {
    send_a_redirect_and_log("localhost", 0);
}

static void authorization_follows_a_redirect_to_the_same_host(void) {
    send_a_redirect_and_log("127.0.0.1", 1);
}

/** A redirect to the same host on another port is another origin, so it gets no Authorization either. */
static void authorization_is_not_sent_after_a_redirect_to_another_port(void) {
    const http_route targets[] = {{"/target", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *other = http_fixture_start(targets, 1);
    char extra[200];
    char url[128];
    http_route routes[1] = {{"/start", 302, extra, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL && other != NULL);
    if (server == NULL || other == NULL) {
        return;
    }
    snprintf(extra, sizeof extra, "Location: http://127.0.0.1:%u/target\r\n", (unsigned)http_fixture_port(other));
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/start");
    download_answer answer = fetch(url, SECRET, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *first_log = http_fixture_stop(server);
    char *second_log = http_fixture_stop(other);
    http_fixture_free(server);
    http_fixture_free(other);
    CHECK(first_log != NULL && strstr(first_log, SECRET) != NULL);
    CHECK(second_log != NULL && strstr(second_log, "GET /target ") != NULL && strstr(second_log, SECRET) == NULL);
    free(first_log);
    free(second_log);
}

static void fetch_ends_by_its_deadline(unsigned short port, const char *path) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, path);
    unsigned long long started = http_now_milliseconds();
    download_answer answer = fetch(url, NULL, 600, BODY_LENGTH);
    unsigned long long elapsed = http_now_milliseconds() - started;
    if (elapsed > 600u + DEADLINE_MARGIN_MILLISECONDS) {
        fprintf(stderr, "%s took %llu ms under a 600 ms deadline\n", path, elapsed);
    }
    CHECK(elapsed <= 600u + DEADLINE_MARGIN_MILLISECONDS);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_DEADLINE);
    download_answer_release(&answer);
}

static void a_fetch_never_outlives_its_deadline(void *context) {
    (void)context;
    const http_route silent[] = {{"/silent", 200, NULL, body, 64, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 2500, 0, NULL, NULL}};
    const http_route dripping[] = {{"/drip", 200, NULL, body, 64, HTTP_ROUTE_DRIP, NULL, NULL, 100, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(silent, 1);
    CHECK(server != NULL);
    if (server != NULL) {
        fetch_ends_by_its_deadline(http_fixture_port(server), "/silent");
        free(http_fixture_stop(server));
        http_fixture_free(server);
    }
    server = http_fixture_start(dripping, 1);
    CHECK(server != NULL);
    if (server != NULL) {
        fetch_ends_by_its_deadline(http_fixture_port(server), "/drip");
        free(http_fixture_stop(server));
        http_fixture_free(server);
    }
}

static download_request write_request(const char *url, const char *method) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    request.authorization = SECRET;
    request.method = method;
    request.body = (const uint8_t *)WRITE_BODY;
    request.body_length = strlen(WRITE_BODY);
    request.content_type = "application/json";
    return request;
}

static download_answer send_request(const download_request *request) {
    download_answer answer = empty_answer();
    download_fetch_into_memory(request, &answer);
    return answer;
}

static void post_sends_its_body_and_type(void) {
    char url[128];
    const http_route routes[] = {{"/write", 201, NULL, "{}", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/write");
    const char *const methods[] = {"POST", "PATCH", "PUT"};
    for (size_t index = 0; index < 3; index++) {
        download_request request = write_request(url, methods[index]);
        download_answer answer = send_request(&request);
        CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 2);
        download_answer_release(&answer);
    }
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL);
    if (log == NULL) {
        return;
    }
    CHECK(strstr(log, "POST /write HTTP/1.1\r\n") != NULL);
    CHECK(strstr(log, "PATCH /write HTTP/1.1\r\n") != NULL);
    CHECK(strstr(log, "PUT /write HTTP/1.1\r\n") != NULL);
    CHECK(occurrences(log, "Content-Type: application/json\r\n") == 3);
    CHECK(occurrences(log, "\r\n\r\n" WRITE_BODY) == 3);
    free(log);
}

static void a_write_is_never_redirected(const char *location_host) {
    char extra[200];
    char url[128];
    http_route routes[2] = {
        {"/start", 307, extra, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
        {"/target", 200, NULL, "{}", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, 2);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    unsigned short port = http_fixture_port(server);
    snprintf(extra, sizeof extra, "Location: http://%s:%u/target\r\n", location_host, (unsigned)port);
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_request request = write_request(url, "PATCH");
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 307);
    CHECK(answer.bytes == 0);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL && occurrences(log, WRITE_BODY) == 1 && strstr(log, "/target") == NULL);
    free(log);
}

static void a_write_is_never_redirected_to_the_same_host_or_another(void) {
    a_write_is_never_redirected("127.0.0.1");
    a_write_is_never_redirected("localhost");
}

static void expect_refused_unsent(const download_request *request) {
    download_answer answer = send_request(request);
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    download_answer_release(&answer);
}

static void an_unusable_method_body_or_header_is_refused_before_anything_is_sent(void) {
    char url[128];
    const http_route routes[] = {{"/write", 201, NULL, "{}", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/write");
    const char *const methods[] = {"PO ST", "post", "", "PATCH\r\nX-Injected: 1"};
    for (size_t index = 0; index < 4; index++) {
        download_request request = write_request(url, methods[index]);
        expect_refused_unsent(&request);
    }
    download_request missing_body = write_request(url, "POST");
    missing_body.body = NULL;
    expect_refused_unsent(&missing_body);
    download_request read_with_body = write_request(url, NULL);
    expect_refused_unsent(&read_with_body);
    download_request split_type = write_request(url, "POST");
    split_type.content_type = "application/json\r\nX-Injected: 1";
    expect_refused_unsent(&split_type);
    download_request split_authorization = write_request(url, "POST");
    split_authorization.authorization = "token a\r\nX-Injected: 1";
    expect_refused_unsent(&split_authorization);
    static const char *const split_lines[] = {"Accept: text/plain\nX-Injected: 1", NULL};
    download_request split_line = write_request(url, "POST");
    split_line.header_lines = split_lines;
    expect_refused_unsent(&split_line);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL && log[0] == '\0');
    free(log);
}

/** Runs request against a fresh /file route and answers whether the server saw nothing at all. */
static int refused_unsent(download_request *request, const char *path_after_port) {
    const http_route routes[] = {{"/file", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return 0;
    }
    char url[256];
    snprintf(url, sizeof url, "http://127.0.0.1:%u%s", (unsigned)http_fixture_port(server), path_after_port);
    request->url = url;
    download_answer answer = send_request(request);
    char *log = http_fixture_stop(server);
    unsigned connections = http_fixture_connections(server);
    http_fixture_free(server);
    int refused = answer.outcome == DOWNLOAD_REFUSED && connections == 0;
    if (!refused) {
        fprintf(stderr, "%s was answered %d with %u connections: %s\n", url, (int)answer.outcome, connections,
                answer.detail);
    }
    download_answer_release(&answer);
    free(log);
    return refused;
}

/**
 * header_lines go to every host a redirect leads to, so a credential in them would leak there; Authorization,
 * Proxy-Authorization and Cookie are refused in them, whatever their case.
 */
static void a_credential_in_header_lines_is_refused_unsent(void) {
    static const char *const authorization[] = {"Accept: */*", "authorization: Bearer line-s3cr3t", NULL};
    static const char *const proxy_authorization[] = {"Proxy-Authorization: Basic eDp5", NULL};
    static const char *const cookie[] = {"COOKIE: session=s3cr3t", NULL};
    static const char *const no_colon[] = {"Accept text/plain", NULL};
    const char *const *cases[] = {authorization, proxy_authorization, cookie, no_colon};
    for (size_t index = 0; index < sizeof cases / sizeof cases[0]; index++) {
        download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
        request.header_lines = cases[index];
        CHECK(refused_unsent(&request, "/file"));
    }
}

/** Held to the rule an answer's headers are held to, so what one takes in another may hand on. */
static void a_header_line_http_does_not_allow_is_refused_unsent(void) {
    static const char *const lines[] = {"X-(N): a", "X-\xC3\xA9: a", "X A: a", "X-A : a", ": a", "X-A: a\x01",
                                        "X-A: a\x7F", "X-A: a\x1B[0m"};
    for (size_t index = 0; index < sizeof lines / sizeof lines[0]; index++) {
        const char *const one[] = {lines[index], NULL};
        download_request shared = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
        shared.header_lines = one;
        CHECK(refused_unsent(&shared, "/file"));
        download_request secret = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
        secret.secret_header_lines = one;
        CHECK(refused_unsent(&secret, "/file"));
    }
    download_request authorization = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
    authorization.authorization = "token a\x01";
    CHECK(refused_unsent(&authorization, "/file"));
    download_request validator = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
    validator.etag = "\"a\x01\"";
    CHECK(refused_unsent(&validator, "/file"));
    static const char *const names[] = {"X-(N)", NULL};
    download_request asked = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
    asked.response_header_names = names;
    CHECK(refused_unsent(&asked, "/file"));
}

/** Two lengths in one request are read differently by a proxy and the server behind it. */
static void a_header_that_frames_the_body_is_refused_by_its_name(void) {
    static const char *const lines[] = {"content-length: 7", "Transfer-Encoding: chunked"};
    static const char *const names[] = {"Content-Length", "Transfer-Encoding"};
    for (size_t index = 0; index < 4; index++) {
        const char *const one[] = {"Accept: */*", lines[index / 2], NULL};
        download_request request = limited_request_for("http://127.0.0.1:9/file", NOT_TIMED_MILLISECONDS, 16);
        request.header_lines = index % 2 == 0 ? one : NULL;
        request.secret_header_lines = index % 2 == 0 ? NULL : one;
        download_answer answer = send_request(&request);
        CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, names[index / 2]) != NULL);
        download_answer_release(&answer);
    }
}

static void a_deadline_past_the_largest_int_is_refused_unsent(void) {
    unsigned past = 0x80000000u;
    download_request deadline = limited_request_for(NULL, past, 16);
    CHECK(refused_unsent(&deadline, "/file"));
    download_request idle = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
    idle.idle_milliseconds = past;
    CHECK(refused_unsent(&idle, "/file"));
    download_request connect = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
    connect.connect_milliseconds = past;
    CHECK(refused_unsent(&connect, "/file"));
}

static void a_url_holding_a_blank_or_a_control_character_is_refused_unsent(void) {
    const char *tails[] = {"/file HTTP/1.1\r\nX-Injected: yes\r\nX-Pad: x", "/file\r\nX-Injected: yes",
                           "/file\nX-Injected: yes", "/file X-Injected", "/fi\tle", "/file\x7f"};
    for (size_t index = 0; index < sizeof tails / sizeof tails[0]; index++) {
        download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 16);
        CHECK(refused_unsent(&request, tails[index]));
    }
}

/** A HEAD answer has a head and no body, whatever length it declares: RECEIVED, never CUT_OFF. */
static void a_head_request_is_answered_without_a_body(void) {
    const http_route routes[] = {{"/file", 200, NULL, "hello", 5, HTTP_ROUTE_BODY_LENGTH, ETAG, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, 3000, 16);
    request.method = "HEAD";
    download_answer answer = send_request(&request);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "HEAD answered %d cut %d: %s\n", (int)answer.outcome, (int)answer.cut, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.status == 200 && answer.bytes == 0);
    check_text(answer.etag, ETAG, "etag of a HEAD answer");
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL && strstr(log, "HEAD /file HTTP/1.1\r\n") != NULL);
    free(log);
}

/** Runs a GET with secret lines through a redirect to location_host and answers the server's log, freed with free. */
static char *redirect_with_secret_lines(const char *location_host) {
    static const char *const secret[] = {"X-Api-Key: key-s3cr3t", "Cookie: session=s3cr3t", NULL};
    static const char *const shared[] = {"X-Shared: everywhere", NULL};
    char extra[200];
    char url[128];
    http_route routes[2] = {
        {"/start", 302, extra, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
        {"/target", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, 2);
    CHECK(server != NULL);
    if (server == NULL) {
        return NULL;
    }
    unsigned short port = http_fixture_port(server);
    snprintf(extra, sizeof extra, "Location: http://%s:%u/target\r\n", location_host, (unsigned)port);
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.secret_header_lines = secret;
    request.header_lines = shared;
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    return log;
}

/** Secret lines reach the url's own origin only; header lines reach every hop. */
static void secret_header_lines_stay_with_the_url_origin(void) {
    char *log = redirect_with_secret_lines("localhost");
    const char *second = log == NULL ? NULL : strstr(log, "GET /target ");
    CHECK(second != NULL && strstr(log, "X-Api-Key: key-s3cr3t\r\n") != NULL && strstr(second, "s3cr3t") == NULL);
    CHECK(second != NULL && strstr(second, "X-Shared: everywhere\r\n") != NULL);
    free(log);
    log = redirect_with_secret_lines("127.0.0.1");
    second = log == NULL ? NULL : strstr(log, "GET /target ");
    CHECK(second != NULL && strstr(second, "X-Api-Key: key-s3cr3t\r\n") != NULL &&
          strstr(second, "Cookie: session=s3cr3t\r\n") != NULL);
    free(log);
}

/**
 * A caller built before `secret_header_lines` was appended sends a request sized to the first shape; it is served,
 * and nothing past its size is read, whatever lies there.
 */
static void a_request_sized_to_its_first_shape_is_served_and_read_no_further(void) {
    const http_route routes[] = {{"/file", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.size = (uint32_t)(offsetof(download_request, cancel) + sizeof request.cancel);
    memset(&request.secret_header_lines, 0xA5, sizeof request.secret_header_lines);
    download_answer answer = send_request(&request);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "a first-shape request answered %d: %s\n", (int)answer.outcome, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 2);
    download_answer_release(&answer);
    download_request secrets_shape = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    secrets_shape.size = (uint32_t)(offsetof(download_request, secret_header_lines) + sizeof(const char *const *));
    memset(&secrets_shape.hop_check, 0xA5, sizeof secrets_shape.hop_check);
    memset(&secrets_shape.hop_context, 0xA5, sizeof secrets_shape.hop_context);
    answer = send_request(&secrets_shape);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 2);
    download_answer_release(&answer);
    download_request smaller = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    smaller.size = (uint32_t)offsetof(download_request, cancel);
    answer = send_request(&smaller);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "first shape") != NULL);
    download_answer_release(&answer);
    free(http_fixture_stop(server));
    http_fixture_free(server);
}

/** What a hop check heard: each url it was asked, and the answer it gives. */
typedef struct hop_record {
    int allow;
    unsigned asked;
    char last[160];
} hop_record;

static int check_hop(void *context, const char *url) {
    hop_record *record = context;
    record->asked++;
    snprintf(record->last, sizeof record->last, "%s", url);
    return record->allow;
}

/** Runs a GET through a redirect to another origin with `record` as its hop check, NULL for none. */
static char *redirect_with_hop_check(hop_record *record, download_outcome *outcome) {
    char extra[200];
    char url[128];
    http_route routes[2] = {
        {"/start", 302, extra, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
        {"/target", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, 2);
    CHECK(server != NULL);
    if (server == NULL) {
        return NULL;
    }
    unsigned short port = http_fixture_port(server);
    snprintf(extra, sizeof extra, "Location: http://localhost:%u/target\r\n", (unsigned)port);
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    if (record != NULL) {
        request.hop_check = check_hop;
        request.hop_context = record;
    }
    download_answer answer = send_request(&request);
    *outcome = answer.outcome;
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    return log;
}

/** A hop check is asked for every url a redirect leads to, and one it refuses is never contacted. */
static void a_hop_check_decides_every_redirect_before_it_is_followed(void) {
    char expected[128];
    download_outcome outcome = DOWNLOAD_OUT_OF_MEMORY;
    hop_record refusing = {0, 0, ""};
    char *log = redirect_with_hop_check(&refusing, &outcome);
    CHECK(outcome == DOWNLOAD_REFUSED && refusing.asked == 1);
    CHECK(log != NULL && strstr(log, "GET /start ") != NULL && strstr(log, "GET /target ") == NULL);
    snprintf(expected, sizeof expected, "http://localhost:");
    CHECK(strncmp(refusing.last, expected, strlen(expected)) == 0 && strstr(refusing.last, "/target") != NULL);
    free(log);
    hop_record allowing = {1, 0, ""};
    log = redirect_with_hop_check(&allowing, &outcome);
    CHECK(outcome == DOWNLOAD_RECEIVED && allowing.asked == 1);
    CHECK(log != NULL && strstr(log, "GET /target ") != NULL);
    free(log);
    log = redirect_with_hop_check(NULL, &outcome);
    CHECK(outcome == DOWNLOAD_RECEIVED && log != NULL && strstr(log, "GET /target ") != NULL);
    free(log);
}

static void header_lines_are_sent(void) {
    char url[128];
    const http_route routes[] = {{"/file", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    static const char *const lines[] = {"Accept: text/event-stream", "X-Caller: download-test", NULL};
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.header_lines = lines;
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL && strstr(log, "Accept: text/event-stream\r\n") != NULL &&
          strstr(log, "X-Caller: download-test\r\n") != NULL);
    free(log);
}

/** A value goes out as its bytes are, whatever they encode, wherever the request holds it. */
static void a_header_past_ascii_is_sent_as_its_bytes(void) {
    static const char *const shared[] = {"X-Wide: caf\xC3\xA9 \xE2\x82\xAC", "X-Far: \xD0\x96", "X-Same: 1",
                                         "X-Same: 2", "User-Agent: a client\xC3\xA9", NULL};
    static const char *const secret[] = {"X-Narrow: caf\xE9", NULL};
    static const http_route route = {"/file", 200, NULL, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.method = "POST";
    request.body = (const uint8_t *)"x";
    request.body_length = 1;
    request.content_type = "text/\xE9";
    request.authorization = "token \xE9";
    request.header_lines = shared;
    request.secret_header_lines = secret;
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    static const char *const sent[] = {"X-Wide: caf\xC3\xA9 \xE2\x82\xAC\r\n", "X-Far: \xD0\x96\r\n",
                                       "X-Same: 1\r\n", "X-Same: 2\r\n", "User-Agent: a client\xC3\xA9\r\n",
                                       "X-Narrow: caf\xE9\r\n", "Content-Type: text/\xE9\r\n", "Authorization: token \xE9\r\n"};
    for (size_t index = 0; index < sizeof sent / sizeof sent[0]; index++) {
        if (log == NULL || occurrences(log, sent[index]) != 1) {
            fprintf(stderr, "not sent once: %s in\n%s\n", sent[index], log == NULL ? "" : log);
            check_failures++;
        }
    }
    CHECK(log != NULL && occurrences(log, "User-Agent:") == 1);
    free(log);
    http_fixture_free(server);
}

static size_t times_sent_empty(const char *log, const char *name) {
    char start[64];
    size_t count = 0;
    snprintf(start, sizeof start, "\r\n%s:", name);
    for (const char *line = strstr(log, start); line != NULL; line = strstr(line + 1, start)) {
        const char *value = line + strlen(start);
        count += strncmp(value + strspn(value, " \t"), "\r\n", 2) == 0;
    }
    return count;
}

/** An empty value says something else than no header, and libcurl left to itself drops one. */
static void a_header_with_an_empty_value_is_sent_wherever_the_request_holds_it(void) {
    static const char *const shared[] = {"X-Empty:", "X-Blank: \t ", "Host:", "Accept:", "User-Agent:", "X-Full: a;b", NULL};
    static const char *const secret[] = {"X-Secret: ", "Cookie:", NULL};
    static const char *const names[] = {"X-Empty", "X-Blank", "Host", "Accept", "User-Agent", "X-Secret", "Cookie",
                                        "Content-Type", "Authorization", "If-None-Match", "If-Modified-Since"};
    static const http_route route = {"/file", 200, NULL, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.method = "POST";
    request.body = (const uint8_t *)"x";
    request.body_length = 1;
    request.content_type = "";
    request.authorization = "";
    request.etag = "";
    request.last_modified = "";
    request.header_lines = shared;
    request.secret_header_lines = secret;
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    for (size_t index = 0; log != NULL && index < sizeof names / sizeof names[0]; index++) {
        if (times_sent_empty(log, names[index]) != 1) {
            fprintf(stderr, "%s not sent once and empty in\n%s\n", names[index], log);
            check_failures++;
        }
    }
    CHECK(log != NULL && occurrences(log, "User-Agent:") == 1 && occurrences(log, "X-Full: a;b\r\n") == 1);
    free(log);
    http_fixture_free(server);
}

static void a_write_without_a_content_type_names_none(void) {
    static const http_route route = {"/file", 200, NULL, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.method = "POST";
    request.body = (const uint8_t *)"x";
    request.body_length = 1;
    download_answer answer = send_request(&request);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    CHECK(log != NULL && strstr(log, "POST /file") != NULL && strstr(log, "Content-Type") == NULL);
    free(log);
    http_fixture_free(server);
}

#if defined(_WIN32)
/** An older Windows writes a header in the machine's code page, here one of ASCII alone. */
static void a_header_an_older_windows_cannot_write_is_refused_by_its_name(void) {
    static const char *const lines[] = {"X-Plain: a", "X-Wide: s3cr3t \xC3\xA9", "X-After: b", NULL};
    download_request request = limited_request_for("http://127.0.0.1:9/file", NOT_TIMED_MILLISECONDS, 16);
    request.header_lines = lines;
    download_windows_refuse_header_forms(1);
    download_windows_write_in_code_page(20127);
    download_answer answer = send_request(&request);
    download_windows_write_in_code_page(0);
    download_windows_refuse_header_forms(0);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "the header X-Wide, so http") != NULL);
    CHECK(strstr(answer.detail, "s3cr3t") == NULL && answer.fix != NULL);
    download_answer_release(&answer);
}

/** The fastest of a few requests to localhost, in milliseconds: a loaded PC can slow one, never quicken it. */
static unsigned long long fastest_from_localhost(http_fixture *server, const char *expected) {
    char url[128];
    unsigned long long fastest = LOCALHOST_DEADLINE_MILLISECONDS;
    url_of(url, sizeof url, "localhost", http_fixture_port(server), "/file");
    for (unsigned round = 0; round < LOCALHOST_ROUNDS; round++) {
        unsigned long long started = http_now_milliseconds();
        download_answer answer = fetch(url, NULL, LOCALHOST_DEADLINE_MILLISECONDS, BODY_LENGTH);
        unsigned long long elapsed = http_now_milliseconds() - started;
        CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == strlen(expected));
        CHECK(answer.body != NULL && memcmp(answer.body, expected, strlen(expected)) == 0);
        download_answer_release(&answer);
        fastest = elapsed < fastest ? elapsed : fastest;
    }
    return fastest;
}

static void localhost_is_reached_on_either_loopback_without_a_wait(void) {
    const http_route four[] = {{"/file", 200, NULL, "four", 4, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    const http_route six[] = {{"/file", 200, NULL, "six", 3, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(four, 1);
    CHECK(server != NULL);
    if (server != NULL) {
        unsigned long long fastest = fastest_from_localhost(server, "four");
        if (fastest >= LOCALHOST_WAIT_MILLISECONDS) {
            fprintf(stderr, "a server on 127.0.0.1 alone was reached as localhost after %llu ms at best\n", fastest);
        }
        CHECK(fastest < LOCALHOST_WAIT_MILLISECONDS);
        download_windows_refuse_fast_fallback(1);
        fastest_from_localhost(server, "four");
        download_windows_refuse_fast_fallback(0);
        free(http_fixture_stop(server));
        http_fixture_free(server);
    }
    server = http_fixture_start_ipv6(six, 1);
    if (server != NULL) {
        CHECK(fastest_from_localhost(server, "six") < LOCALHOST_WAIT_MILLISECONDS);
        free(http_fixture_stop(server));
        http_fixture_free(server);
    }
}

static download_answer fetch_closed_at(unsigned short port, int point) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_windows_close_at(point);
    download_answer answer = fetch(url, NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    download_windows_close_at(0);
    return answer;
}

static void a_handle_the_deadline_closed_is_never_read_and_a_settled_answer_stands(void) {
    const http_route routes[] = {
        {"/file", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, ETAG, LAST_MODIFIED, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    download_answer answer = fetch_closed_at(http_fixture_port(server), DOWNLOAD_CLOSE_AFTER_RECEIVE);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_DEADLINE && answer.status == 0);
    CHECK(answer.bytes == 0);
    download_answer_release(&answer);
    answer = fetch_closed_at(http_fixture_port(server), DOWNLOAD_CLOSE_AFTER_EXCHANGE);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == BODY_LENGTH);
    check_text(answer.etag, ETAG, "etag of an answer settled before the close");
    download_answer_release(&answer);
    free(http_fixture_stop(server));
    http_fixture_free(server);
}
#else
static void a_stopped_transfer_is_settled_by_its_own_flag_whatever_libcurl_reports(void) {
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    download_answer answer = fetch("https://forge.invalid/refused", NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_STATUS);
    CHECK(answer.status == 401);
    download_answer_release(&answer);
    answer = fetch("https://forge.invalid/large", NULL, NOT_TIMED_MILLISECONDS, 1);
    CHECK(answer.outcome == DOWNLOAD_TOO_LARGE);
    download_answer_release(&answer);
    download_request write = write_request("https://forge.invalid/refused", "PATCH");
    answer = send_request(&write);
    CHECK(answer.outcome == DOWNLOAD_STATUS);
    CHECK(answer.status == 401);
    download_answer_release(&answer);
    download_curl_use_library(NULL);
}

/** An older libcurl asks the resolver for localhost, which may name any machine; plain http is sent to no other address. */
static void plain_http_is_sent_to_no_address_but_the_urls(void) {
    download_allow_plain_http(0);
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    download_answer elsewhere = fetch("http://localhost:8080/resolved-elsewhere", NULL,
                                      NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(elsewhere.outcome == DOWNLOAD_REFUSED);
    download_answer here = fetch("http://localhost:8080/resolved-here", NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(here.outcome == DOWNLOAD_RECEIVED);
    download_request listed = limited_request_for("http://192.168.1.5:8080/resolved-elsewhere",
                                                  NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    listed.user_listed = 1;
    download_answer other_address = send_request(&listed);
    CHECK(other_address.outcome == DOWNLOAD_REFUSED);
    download_answer_release(&other_address);
    download_answer secure = fetch("https://forge.invalid/resolved-elsewhere", NULL,
                                   NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(secure.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&elsewhere);
    download_answer_release(&here);
    download_answer_release(&secure);
    download_curl_use_library(NULL);
    download_allow_plain_http(1);
}

static download_answer fetch_through_fake_curl(const char *version) {
    setenv("DOWNLOAD_FAKE_CURL_VERSION", version, 1);
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    download_answer answer = fetch("https://forge.invalid/large", NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    download_curl_use_library(NULL);
    unsetenv("DOWNLOAD_FAKE_CURL_VERSION");
    return answer;
}

static void a_libcurl_older_than_7_54_is_refused(void) {
    download_answer answer = fetch_through_fake_curl("7.53.9");
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    CHECK(strstr(answer.detail, "7.53.9") != NULL);
    CHECK(answer.fix != NULL && strstr(answer.fix, "7.54") != NULL);
    download_answer_release(&answer);
    answer = fetch_through_fake_curl("7.54.0");
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
}
#endif

#if defined(__linux__)
static void a_linux_without_libcurl_is_refused_naming_the_package(void) {
    download_curl_use_library("libdownload-no-such-curl.so.4");
    download_answer answer = fetch("https://catalog.invalid/index.json", NULL, NOT_TIMED_MILLISECONDS, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    check_text(answer.fix, "install the libcurl package (libcurl4 on Debian and Ubuntu)", "libcurl fix");
    download_curl_use_library(NULL);
    download_answer_release(&answer);
}
#endif

#define CONNECT_MILLISECONDS 500u
#define LATEST_CONNECT_END_MILLISECONDS 1500u

/** How long a fetch of `url`, which never connects, took to end as CONNECT. */
static unsigned long long time_to_the_connect_deadline(const char *url, const char *proxy) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.proxy = proxy;
    request.connect_milliseconds = CONNECT_MILLISECONDS;
    download_answer answer = empty_answer();
    unsigned long long started = http_now_milliseconds();
    download_fetch_into_memory(&request, &answer);
    unsigned long long took = http_now_milliseconds() - started;
    if (answer.cut != DOWNLOAD_CUT_CONNECT || took > LATEST_CONNECT_END_MILLISECONDS) {
        fprintf(stderr, "%s ended after %llu ms with outcome %d, cut %d: %s\n", url, took, (int)answer.outcome,
                (int)answer.cut, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_CONNECT);
    CHECK(strstr(answer.detail, "could not be connected to within 500 ms") != NULL);
    CHECK(took + 50 >= CONNECT_MILLISECONDS);
    download_answer_release(&answer);
    return took;
}

/** The best of three is judged: a busy PC delays one now and then, a deadline that is not kept delays them all. */
static void expect_the_connect_deadline(const char *url, const char *proxy) {
    unsigned long long fastest = time_to_the_connect_deadline(url, proxy);
    for (int attempt = 1; attempt < 3 && fastest > LATEST_CONNECT_END_MILLISECONDS; attempt++) {
        unsigned long long took = time_to_the_connect_deadline(url, proxy);
        fastest = took < fastest ? took : fastest;
    }
    CHECK(fastest <= LATEST_CONNECT_END_MILLISECONDS);
}

/** The fixture waits for a whole request, so TLS is never answered: that counts as not connected. */
static void a_connection_ends_by_the_connect_deadline(void *context) {
    (void)context;
    char url[128];
    http_fixture *silent = http_fixture_start(NULL, 0);
    CHECK(silent != NULL);
    if (silent == NULL) {
        return;
    }
    unsigned port = (unsigned)http_fixture_port(silent);
    snprintf(url, sizeof url, "https://127.0.0.1:%u/file", port);
    expect_the_connect_deadline(url, NULL);
    free(http_fixture_stop(silent));
    http_fixture_free(silent);
#if defined(_WIN32)
    snprintf(url, sizeof url, "http://localhost:%u/file", port);
    expect_the_connect_deadline(url, NULL);
#endif
}

/** The whole way to the host is the connection, so a proxy that is reached and then says nothing is none yet. */
static void a_silent_proxy_ends_by_the_connect_deadline(void *context) {
    const http_proxy_mode *mode = context;
    static const char asked[] = "CONNECT target.invalid:443 ";
    char name[64];
    size_t length;
    http_fixture *proxy = http_fixture_start_proxy(*mode, NULL);
    CHECK(proxy != NULL);
    if (proxy == NULL) {
        return;
    }
    snprintf(name, sizeof name, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    expect_the_connect_deadline("https://target.invalid/file", name);
    char *log = http_fixture_stop(proxy);
    const unsigned char *bytes = http_fixture_tunnel_bytes(proxy, &length);
    CHECK((log != NULL && strstr(log, asked) != NULL) ||
          (length >= strlen(asked) && memcmp(bytes, asked, strlen(asked)) == 0));
    free(log);
    http_fixture_free(proxy);
}

static void the_connect_deadline_ends_no_transfer_that_connected(void) {
    static const http_route late[] = {{"/late", 200, NULL, "late", 4, HTTP_ROUTE_BODY_LENGTH, NULL, NULL,
                                       3 * CONNECT_MILLISECONDS, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(late, 1);
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/late");
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.connect_milliseconds = CONNECT_MILLISECONDS;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 4);
    download_answer_release(&answer);
    free(http_fixture_stop(server));
    http_fixture_free(server);
}

int main(void) {
    clear_proxy_environment();
    prepare_body();
    download_allow_plain_http(1);
    run_against_the_server();
    authorization_is_not_sent_after_a_cross_host_redirect();
    authorization_follows_a_redirect_to_the_same_host();
    authorization_is_not_sent_after_a_redirect_to_another_port();
    run_timed("a_fetch_never_outlives_its_deadline", a_fetch_never_outlives_its_deadline, NULL);
    run_timed("a_connection_ends_by_the_connect_deadline", a_connection_ends_by_the_connect_deadline, NULL);
    http_proxy_mode no_answer = HTTP_PROXY_KEEPS_SILENT;
    http_proxy_mode silent_tunnel = HTTP_PROXY_OPENS_A_SILENT_TUNNEL;
    run_timed("a proxy that never answers", a_silent_proxy_ends_by_the_connect_deadline, &no_answer);
    run_timed("a tunnel that stays silent", a_silent_proxy_ends_by_the_connect_deadline, &silent_tunnel);
    the_connect_deadline_ends_no_transfer_that_connected();
    post_sends_its_body_and_type();
    a_write_is_never_redirected_to_the_same_host_or_another();
    an_unusable_method_body_or_header_is_refused_before_anything_is_sent();
    header_lines_are_sent();
    a_header_past_ascii_is_sent_as_its_bytes();
    a_header_with_an_empty_value_is_sent_wherever_the_request_holds_it();
    a_write_without_a_content_type_names_none();
#if defined(_WIN32)
    download_windows_refuse_header_forms(1);
    header_lines_are_sent();
    a_header_past_ascii_is_sent_as_its_bytes();
    a_header_with_an_empty_value_is_sent_wherever_the_request_holds_it();
    download_windows_refuse_header_forms(0);
    a_header_an_older_windows_cannot_write_is_refused_by_its_name();
#endif
    a_credential_in_header_lines_is_refused_unsent();
    a_header_line_http_does_not_allow_is_refused_unsent();
    a_header_that_frames_the_body_is_refused_by_its_name();
    a_deadline_past_the_largest_int_is_refused_unsent();
    a_url_holding_a_blank_or_a_control_character_is_refused_unsent();
    a_head_request_is_answered_without_a_body();
    secret_header_lines_stay_with_the_url_origin();
    a_hop_check_decides_every_redirect_before_it_is_followed();
    a_request_sized_to_its_first_shape_is_served_and_read_no_further();
#if defined(_WIN32)
    a_handle_the_deadline_closed_is_never_read_and_a_settled_answer_stands();
    localhost_is_reached_on_either_loopback_without_a_wait();
#else
    a_stopped_transfer_is_settled_by_its_own_flag_whatever_libcurl_reports();
    plain_http_is_sent_to_no_address_but_the_urls();
    a_libcurl_older_than_7_54_is_refused();
#endif
#if defined(__linux__)
    a_linux_without_libcurl_is_refused_naming_the_package();
#endif
    return check_summary("transport_test");
}
