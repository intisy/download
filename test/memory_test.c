#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"

#define BODY "{\"answer\":true}"
#define ETAG "\"validator\""
#define LAST_MODIFIED "Wed, 21 Oct 2015 07:28:00 GMT"
#define ATTEMPT_LIMIT 400u

static const char *const header_lines[] = {"Accept: application/json", NULL};
static const char *const asked_names[] = {"X-Asked", NULL};

/** One fetch with the attempt-th allocation failing (0 for none); *attempts is how many it made. */
static download_answer fetch_failing_at(const char *url, uint64_t attempt, uint64_t *attempts) {
    download_request request = limited_request_for(url, 5000, 256);
    request.authorization = "token not-a-real-token";
    request.header_lines = header_lines;
    request.response_header_names = asked_names;
    download_answer answer = empty_answer();
    download_fail_allocation_at(attempt);
    download_fetch_into_memory(&request, &answer);
    *attempts = download_allocation_attempts();
    download_fail_allocation_at(0);
    return answer;
}

static void expect_nothing_carried(const download_answer *answer, uint64_t attempt) {
    if (answer->outcome != DOWNLOAD_OUT_OF_MEMORY) {
        fprintf(stderr, "allocation %llu failing answered outcome %d: %s\n", (unsigned long long)attempt,
                (int)answer->outcome, answer->detail);
    }
    CHECK(answer->outcome == DOWNLOAD_OUT_OF_MEMORY);
    CHECK(answer->etag == NULL && answer->last_modified == NULL && answer->body == NULL &&
          answer->header_values == NULL && answer->detail[0] == '\0');
}

static void every_allocation_a_fetch_makes_answers_out_of_memory_when_it_fails(void) {
    http_route routes[1];
    memset(routes, 0, sizeof routes);
    routes[0].path = "/validated";
    routes[0].status = 200;
    routes[0].extra_headers = "X-Asked: yes\r\n";
    routes[0].body = BODY;
    routes[0].body_length = strlen(BODY);
    routes[0].declared_length = HTTP_ROUTE_BODY_LENGTH;
    routes[0].etag = ETAG;
    routes[0].last_modified = LAST_MODIFIED;
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[96];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/validated");
    uint64_t attempt = 1;
    for (; attempt <= ATTEMPT_LIMIT; attempt++) {
        uint64_t attempts = 0;
        download_answer answer = fetch_failing_at(url, attempt, &attempts);
        if (attempts < attempt) {
            CHECK(answer.outcome == DOWNLOAD_RECEIVED);
            check_text(answer.etag, ETAG, "etag once nothing fails");
            CHECK(answer.header_values != NULL && answer.header_values[0] != NULL);
            download_answer_release(&answer);
            break;
        }
        expect_nothing_carried(&answer, attempt);
        download_answer_release(&answer);
    }
    CHECK(attempt > 1 && attempt <= ATTEMPT_LIMIT);
    free(http_fixture_stop(server));
    http_fixture_free(server);
}

int main(void) {
    download_allow_plain_http(1);
    every_allocation_a_fetch_makes_answers_out_of_memory_when_it_fails();
    return check_summary("memory_test");
}
