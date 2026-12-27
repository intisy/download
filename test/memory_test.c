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

#define BODY "{\"answer\":true}"
#define ETAG "\"validator\""
#define LAST_MODIFIED "Wed, 21 Oct 2015 07:28:00 GMT"
#define ATTEMPT_LIMIT 600u
#define FAR_TOO_MANY_BYTES 2000000000u
#define MOST_RESERVED (1024u * 1024u)

static const char *const header_lines[] = {"Accept: application/json", NULL};
static const char *const asked_names[] = {"X-Asked", NULL};

typedef enum fetch_way {
    WAY_MEMORY,
    WAY_FILE,
    WAY_STORE,
    WAY_STREAM,
    WAY_COUNT
} fetch_way;

static const char *const way_names[] = {"memory", "file", "store", "stream"};

static char folder[1000];
static char long_body[3 * MOST_RESERVED + 7];
static char body_sha256[DOWNLOAD_SHA256_HEX_SIZE];

static download_verdict take_nothing(void *context, const uint8_t *bytes, size_t length) {
    (void)context;
    (void)bytes;
    (void)length;
    return DOWNLOAD_CONTINUE;
}

static download_verdict take_no_header(void *context, const char *name, const char *value) {
    (void)context;
    (void)name;
    (void)value;
    return DOWNLOAD_CONTINUE;
}

static void fetch_one_way(fetch_way way, const download_request *request, uint64_t attempt, download_answer *answer,
                          char **path) {
    char place[1200];
    if (way == WAY_MEMORY) {
        download_fetch_into_memory(request, answer);
    } else if (way == WAY_FILE) {
        snprintf(place, sizeof place, "%s/file-%llu/nested/file.bin", folder, (unsigned long long)attempt);
        download_fetch_into_file(request, place, body_sha256, answer);
    } else if (way == WAY_STORE) {
        snprintf(place, sizeof place, "%s/store-%llu", folder, (unsigned long long)attempt);
        download_store_fetch(place, request, body_sha256, 1000, answer, path);
    } else {
        download_stream stream = {sizeof stream, NULL, NULL, take_nothing, NULL, take_no_header};
        download_fetch_streamed(request, &stream, answer);
    }
}

/** One fetch with the attempt-th allocation failing (0 for none); *attempts is how many it made. */
static download_answer fetch_failing_at(fetch_way way, const char *url, uint64_t attempt, uint64_t *attempts,
                                        char **path) {
    download_request request = limited_request_for(url, 5000, 256);
    request.authorization = "token not-a-real-token";
    request.header_lines = header_lines;
    request.response_header_names = asked_names;
    download_answer answer = empty_answer();
    download_fail_allocation_at(attempt);
    fetch_one_way(way, &request, attempt, &answer, path);
    *attempts = download_allocation_attempts();
    download_fail_allocation_at(0);
    return answer;
}

static void expect_nothing_carried(fetch_way way, const download_answer *answer, const char *path, uint64_t attempt) {
    int carries = answer->etag != NULL || answer->last_modified != NULL || answer->body != NULL ||
                  answer->header_values != NULL || answer->detail[0] != '\0' || path != NULL;
    if (answer->outcome != DOWNLOAD_OUT_OF_MEMORY || carries) {
        fprintf(stderr, "%s: allocation %llu failing answered outcome %d%s: %s\n", way_names[way],
                (unsigned long long)attempt, (int)answer->outcome, carries ? " carrying something" : "",
                answer->detail);
        check_failures++;
    }
}

/** One such fetch, released again; *made is how many allocations it made. */
static download_outcome try_failing_at(fetch_way way, const char *url, uint64_t attempt, uint64_t *made) {
    char *path = NULL;
    download_answer answer = fetch_failing_at(way, url, attempt, made, &path);
    download_outcome outcome = answer.outcome;
    if (attempt != 0 && *made >= attempt) {
        expect_nothing_carried(way, &answer, path, attempt);
    } else if (outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "%s: with nothing failing it answered %d: %s\n", way_names[way], (int)outcome,
                answer.detail);
    }
    download_release(path);
    download_answer_release(&answer);
    return outcome;
}

/** Every allocation one way of fetching makes, failed in turn, answers OUT_OF_MEMORY and carries nothing. */
static void every_allocation_answers_out_of_memory_when_it_fails(fetch_way way, const char *url) {
    uint64_t clean_run;
    uint64_t made;
    int is_over = 0;
    CHECK(try_failing_at(way, url, 0, &clean_run) == DOWNLOAD_RECEIVED);
    for (uint64_t attempt = 1; !is_over && attempt <= ATTEMPT_LIMIT; attempt++) {
        download_outcome outcome = try_failing_at(way, url, attempt, &made);
        is_over = ends_failure_loop(way_names[way], attempt, clean_run, made, outcome);
    }
    CHECK(is_over);
}

/** The server's word alone reserves no more than a step, however much it declares. */
static void a_declared_length_reserves_no_more_than_a_step(unsigned short port) {
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", port, "/boastful");
    download_request request = limited_request_for(url, 5000, FAR_TOO_MANY_BYTES);
    download_answer answer = empty_answer();
    download_fail_allocation_at(0);
    download_fetch_into_memory(&request, &answer);
    size_t largest = download_largest_allocation();
    if (largest > MOST_RESERVED) {
        fprintf(stderr, "a body of one byte that declared %u had %llu reserved\n", FAR_TOO_MANY_BYTES,
                (unsigned long long)largest);
    }
    CHECK(largest <= MOST_RESERVED);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_SHORT);
    CHECK(answer.declared == FAR_TOO_MANY_BYTES && answer.body == NULL);
    download_answer_release(&answer);
}

static void a_body_longer_than_the_step_arrives_whole(unsigned short port) {
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", port, "/long");
    download_request request = limited_request_for(url, 20000, sizeof long_body);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == sizeof long_body);
    CHECK(answer.body != NULL && memcmp(answer.body, long_body, sizeof long_body) == 0);
    download_answer_release(&answer);
}

static void prepare(void) {
    for (size_t index = 0; index < sizeof long_body; index++) {
        long_body[index] = (char)(index * 31 >> 7);
    }
    download_sha256 hash;
    download_sha256_start(&hash);
    download_sha256_add(&hash, (const uint8_t *)BODY, strlen(BODY));
    download_sha256_hex(&hash, body_sha256);
    snprintf(folder, sizeof folder, "%s/memory-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    scratch_start(folder);
}

int main(void) {
    download_allow_plain_http(1);
    prepare();
    char location[160];
    http_route routes[4];
    memset(routes, 0, sizeof routes);
    routes[0].path = "/start";
    routes[0].status = 302;
    routes[0].extra_headers = location;
    routes[0].body = "";
    routes[0].declared_length = HTTP_ROUTE_BODY_LENGTH;
    routes[1].path = "/validated";
    routes[1].status = 200;
    routes[1].extra_headers = "X-Asked: yes\r\n";
    routes[1].body = BODY;
    routes[1].body_length = strlen(BODY);
    routes[1].declared_length = HTTP_ROUTE_BODY_LENGTH;
    routes[1].etag = ETAG;
    routes[1].last_modified = LAST_MODIFIED;
    routes[2].path = "/boastful";
    routes[2].status = 200;
    routes[2].body = "x";
    routes[2].body_length = 1;
    routes[2].declared_length = FAR_TOO_MANY_BYTES;
    routes[3].path = "/long";
    routes[3].status = 200;
    routes[3].body = long_body;
    routes[3].body_length = sizeof long_body;
    routes[3].declared_length = HTTP_ROUTE_BODY_LENGTH;
    http_fixture *server = http_fixture_start(routes, 4);
    CHECK(server != NULL);
    if (server == NULL) {
        return check_summary("memory_test");
    }
    snprintf(location, sizeof location, "Location: http://127.0.0.1:%u/validated\r\n",
             (unsigned)http_fixture_port(server));
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/start");
    for (int way = 0; way < WAY_COUNT; way++) {
        every_allocation_answers_out_of_memory_when_it_fails((fetch_way)way, url);
    }
    a_declared_length_reserves_no_more_than_a_step(http_fixture_port(server));
    a_body_longer_than_the_step_arrives_whole(http_fixture_port(server));
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("memory_test");
}
