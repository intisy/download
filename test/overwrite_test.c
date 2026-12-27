#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "allocation_failure.h"
#include "check.h"
#include "download/fetch.h"
#include "download/file.h"
#include "download/memory.h"
#include "download/store.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#include "scratch.h"

#ifndef DOWNLOAD_TEST_SCRATCH
#error "DOWNLOAD_TEST_SCRATCH names the folder a test may write into"
#endif

/**
 * @file
 * No block the library frees still holds what it sent or received. Each case puts one secret into one place of a
 * request or of an answer, and every block is looked into as it is freed.
 */

#define SECRET "a-secret-kept-by-nobody"
#define LONG_BODY_LENGTH 200000u
#define LIMIT 1000000u
#define ATTEMPT_LIMIT 600u
#define TARGET_HOST "plain-target.invalid"
#define OTHER_HASH "0000000000000000000000000000000000000000000000000000000000000000"
#define THE_WHOLE_BODY HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL

typedef enum way {
    WAY_MEMORY,
    WAY_FILE,
    WAY_STORE,
    WAY_STREAM,
    WAY_STOPPED_STREAM,
    WAY_STOPPED_AT_HEADER
} way;

/** One fetch of `path`; of `request` only what it sends is read. */
typedef struct overwrite_case {
    const char *name;
    way chosen;
    const char *path;
    download_outcome outcome;
    download_request request;
} overwrite_case;

static char folder[1000];
static char long_body[LONG_BODY_LENGTH];
static char start_headers[300];
static const char *const parts[] = {"first " SECRET, "second " SECRET, NULL};
static const char *const asked_names[] = {"X-Asked", NULL};
static const char *const secret_lines[] = {"X-Key: " SECRET, NULL};

static const http_route routes[] = {
    {"/plain", 200, NULL, "plain", 5, THE_WHOLE_BODY},
    {"/body", 200, NULL, SECRET, sizeof SECRET - 1, THE_WHOLE_BODY},
    {"/missing", 404, NULL, SECRET, sizeof SECRET - 1, THE_WHOLE_BODY},
    {"/short", 200, NULL, SECRET, sizeof SECRET - 1, 900, NULL, NULL, 0, 0, NULL, NULL},
    {"/long", 200, NULL, long_body, LONG_BODY_LENGTH, HTTP_ROUTE_UNTIL_CLOSE, NULL, NULL, 0, 0, NULL, NULL},
    {"/parts", 200, NULL, NULL, 0, HTTP_ROUTE_CHUNKED, NULL, NULL, 0, 0, parts, NULL},
    {"/asked", 200, "X-Asked: " SECRET "\r\n", "", 0, THE_WHOLE_BODY},
    {"/unasked", 200, "X-Other: " SECRET "\r\n", "", 0, THE_WHOLE_BODY},
    {"/validated", 200, NULL, "", 0, HTTP_ROUTE_BODY_LENGTH, SECRET, SECRET, 0, 0, NULL, NULL},
    {"/start", 302, start_headers, "", 0, THE_WHOLE_BODY},
    {"/landing?key=" SECRET, 200, "X-Asked: " SECRET "\r\n", SECRET, sizeof SECRET - 1, THE_WHOLE_BODY},
    {"/forbidden", 302, "Location: ftp://127.0.0.1/?key=" SECRET "\r\n", "", 0, THE_WHOLE_BODY},
};

static const overwrite_case cases[] = {
    {"a body taken into memory", WAY_MEMORY, "/body", DOWNLOAD_RECEIVED, {0}},
    {"a body that ends short", WAY_MEMORY, "/short", DOWNLOAD_CUT_OFF, {0}},
    {"a body that grows", WAY_MEMORY, "/long", DOWNLOAD_RECEIVED, {0}},
    {"a body past the limit", WAY_MEMORY, "/long", DOWNLOAD_TOO_LARGE, {.byte_limit = 100000}},
    {"a body in chunks", WAY_STREAM, "/parts", DOWNLOAD_RECEIVED, {0}},
    {"a body stopped by its sink", WAY_STOPPED_STREAM, "/parts", DOWNLOAD_STOPPED_BY_SINK, {0}},
    {"a refusal's body", WAY_STREAM, "/missing", DOWNLOAD_STATUS, {0}},
    {"a body taken into a file", WAY_FILE, "/body", DOWNLOAD_RECEIVED, {0}},
    {"a body of another hash", WAY_STORE, "/body", DOWNLOAD_HASH_MISMATCH, {0}},
    {"a header asked for", WAY_MEMORY, "/asked", DOWNLOAD_RECEIVED, {.response_header_names = asked_names}},
    {"a header nobody asked for", WAY_MEMORY, "/unasked", DOWNLOAD_RECEIVED, {0}},
    {"a header heard", WAY_STREAM, "/unasked", DOWNLOAD_RECEIVED, {0}},
    {"a header that stops the stream", WAY_STOPPED_AT_HEADER, "/unasked", DOWNLOAD_STOPPED_BY_SINK, {0}},
    {"a header of a redirect", WAY_STREAM, "/start", DOWNLOAD_RECEIVED, {0}},
    {"a redirect that is answered", WAY_STREAM, "/start", DOWNLOAD_STATUS, {.redirects_answered = 1}},
    {"the validators", WAY_MEMORY, "/validated", DOWNLOAD_RECEIVED, {0}},
    {"a redirect", WAY_MEMORY, "/start", DOWNLOAD_RECEIVED, {0}},
    {"a redirect that is refused", WAY_MEMORY, "/forbidden", DOWNLOAD_REFUSED, {0}},
    {"a url", WAY_MEMORY, "/landing?key=" SECRET, DOWNLOAD_RECEIVED, {0}},
    {"the authorization", WAY_MEMORY, "/plain", DOWNLOAD_RECEIVED, {.authorization = "token " SECRET}},
    {"the validators sent", WAY_MEMORY, "/plain", DOWNLOAD_RECEIVED, {.etag = SECRET, .last_modified = SECRET}},
    {"the header lines", WAY_MEMORY, "/plain", DOWNLOAD_RECEIVED, {.header_lines = secret_lines}},
    {"the secret header lines", WAY_MEMORY, "/plain", DOWNLOAD_RECEIVED, {.secret_header_lines = secret_lines}},
    {"a write", WAY_MEMORY, "/plain", DOWNLOAD_RECEIVED,
     {.method = "POST", .content_type = SECRET, .body = (const uint8_t *)SECRET, .body_length = sizeof SECRET - 1}},
};

static download_verdict take_all(void *context, const uint8_t *bytes, size_t length) {
    (void)context;
    (void)bytes;
    (void)length;
    return DOWNLOAD_CONTINUE;
}

static download_verdict stop_at_once(void *context, const uint8_t *bytes, size_t length) {
    (void)context;
    (void)bytes;
    (void)length;
    return DOWNLOAD_STOP;
}

static download_verdict take_header(void *context, const char *name, const char *value) {
    (void)context;
    (void)name;
    (void)value;
    return DOWNLOAD_CONTINUE;
}

static download_verdict stop_at_header(void *context, const char *name, const char *value) {
    (void)context;
    (void)name;
    (void)value;
    return DOWNLOAD_STOP;
}

static void fetch_by(way chosen, const download_request *request, download_answer *answer) {
    char place[1200];
    snprintf(place, sizeof place, "%s/%d", folder, (int)chosen);
    if (chosen == WAY_MEMORY) {
        download_fetch_into_memory(request, answer);
    } else if (chosen == WAY_FILE) {
        download_fetch_into_file(request, place, NULL, answer);
    } else if (chosen == WAY_STORE) {
        char *path = NULL;
        download_store_fetch(place, request, OTHER_HASH, 1000, answer, &path);
        download_release(path);
    } else {
        download_stream stream = {sizeof stream, NULL, NULL, chosen == WAY_STREAM ? take_all : stop_at_once, NULL,
                                  chosen == WAY_STOPPED_AT_HEADER ? stop_at_header : take_header};
        download_fetch_streamed(request, &stream, answer);
    }
}

static void expect_nothing_left(const char *name, uint64_t attempt) {
    uint64_t left = download_released_with_text();
    download_watch_for(NULL);
    if (left != 0) {
        fprintf(stderr, "%s (allocation %llu failing, 0 for none): %llu blocks freed with the secret in them\n", name,
                (unsigned long long)attempt, (unsigned long long)left);
        check_failures++;
    }
}

static void run_case(const overwrite_case *one, unsigned short port) {
    char url[200];
    url_of(url, sizeof url, "127.0.0.1", port, one->path);
    download_request request = one->request;
    request.size = sizeof request;
    request.url = url;
    request.deadline_milliseconds = 10000;
    request.limited = 1;
    request.byte_limit = one->request.byte_limit == 0 ? LIMIT : one->request.byte_limit;
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    fetch_by(one->chosen, &request, &answer);
    if (answer.outcome != one->outcome) {
        fprintf(stderr, "%s answered outcome %d: %s\n", one->name, (int)answer.outcome, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
    expect_nothing_left(one->name, 0);
}

/** A caller may change what it was answered before it releases it; what is overwritten does not follow `bytes`. */
static void an_answer_changed_by_its_caller_leaves_nothing(unsigned short port) {
    char url[200];
    url_of(url, sizeof url, "127.0.0.1", port, "/body");
    download_request request = limited_request_for(url, 10000, LIMIT);
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.body != NULL);
    answer.bytes = 0;
    download_answer_release(&answer);
    expect_nothing_left("an answer its caller changed", 0);
}

/** Fetches with the attempt-th allocation failing, 0 for none; *made is how many it made. */
static download_outcome fetch_failing_at(const download_request *request, uint64_t attempt, uint64_t *made) {
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    download_fail_allocation_at(attempt);
    download_fetch_into_memory(request, &answer);
    *made = download_allocation_attempts();
    download_fail_allocation_at(0);
    download_outcome outcome = answer.outcome;
    download_answer_release(&answer);
    expect_nothing_left("running out of memory", attempt);
    return outcome;
}

static void running_out_of_memory_leaves_nothing(unsigned short port) {
    char url[200];
    url_of(url, sizeof url, "127.0.0.1", port, "/start");
    download_request request = limited_request_for(url, 10000, LIMIT);
    request.authorization = "token " SECRET;
    request.header_lines = secret_lines;
    request.secret_header_lines = secret_lines;
    request.response_header_names = asked_names;
    uint64_t clean_run;
    uint64_t made;
    CHECK(fetch_failing_at(&request, 0, &clean_run) == DOWNLOAD_RECEIVED);
    int is_over = 0;
    for (uint64_t attempt = 1; !is_over && attempt <= ATTEMPT_LIMIT; attempt++) {
        download_outcome outcome = fetch_failing_at(&request, attempt, &made);
        is_over = ends_failure_loop("a redirected fetch", attempt, clean_run, made, outcome);
    }
    CHECK(is_over);
}

static void the_proxy_credentials_leave_nothing(unsigned short port) {
    char authority[64];
    char url[160];
    char proxy_url[64];
    snprintf(authority, sizeof authority, "127.0.0.1:%u", (unsigned)port);
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_CARRIES, authority);
    url_of(url, sizeof url, TARGET_HOST, 8080, "/plain");
    snprintf(proxy_url, sizeof proxy_url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    download_request request = limited_request_for(url, 10000, LIMIT);
    request.proxy = proxy_url;
    request.proxy_user = SECRET;
    request.proxy_password = SECRET;
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    expect_nothing_left("the proxy's credentials", 0);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

int main(void) {
    download_allow_plain_http(1);
    snprintf(folder, sizeof folder, "%s/overwrite-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    scratch_start(folder);
    memset(long_body, 'x', sizeof long_body);
    memcpy(long_body + 10, SECRET, sizeof SECRET - 1);
    memcpy(long_body + sizeof long_body - 50, SECRET, sizeof SECRET - 1);
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    CHECK(server != NULL);
    if (server == NULL) {
        return check_summary("overwrite_test");
    }
    unsigned short port = http_fixture_port(server);
    snprintf(start_headers, sizeof start_headers, "Location: http://127.0.0.1:%u/landing?key=" SECRET "\r\n",
             (unsigned)port);
    for (size_t index = 0; index < sizeof cases / sizeof cases[0]; index++) {
        run_case(&cases[index], port);
    }
    an_answer_changed_by_its_caller_leaves_nothing(port);
    running_out_of_memory_leaves_nothing(port);
    the_proxy_credentials_leave_nothing(port);
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("overwrite_test");
}
