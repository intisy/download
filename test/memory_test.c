#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
static char body_sha256[DOWNLOAD_SHA256_HEX_SIZE];

static download_verdict take_nothing(void *context, const uint8_t *bytes, size_t length) {
    (void)context;
    (void)bytes;
    (void)length;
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
        download_stream stream = {sizeof stream, NULL, NULL, take_nothing, NULL};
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

/** Every allocation one way of fetching makes, failed in turn, answers OUT_OF_MEMORY and carries nothing. */
static void every_allocation_answers_out_of_memory_when_it_fails(fetch_way way, const char *url) {
    uint64_t attempt = 1;
    for (; attempt <= ATTEMPT_LIMIT; attempt++) {
        uint64_t attempts = 0;
        char *path = NULL;
        download_answer answer = fetch_failing_at(way, url, attempt, &attempts, &path);
        if (attempts < attempt) {
            if (answer.outcome != DOWNLOAD_RECEIVED) {
                fprintf(stderr, "%s: with nothing failing it answered %d: %s\n", way_names[way], (int)answer.outcome,
                        answer.detail);
            }
            CHECK(answer.outcome == DOWNLOAD_RECEIVED);
            download_release(path);
            download_answer_release(&answer);
            break;
        }
        expect_nothing_carried(way, &answer, path, attempt);
        download_release(path);
        download_answer_release(&answer);
    }
    CHECK(attempt > 1 && attempt <= ATTEMPT_LIMIT);
}

static void prepare(void) {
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
    http_route routes[2];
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
    http_fixture *server = http_fixture_start(routes, 2);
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
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("memory_test");
}
