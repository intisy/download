#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"

/**
 * @file
 * What a transfer answers when this process may open no more files: the limit, whichever of its needs met it first, and
 * nothing of a network or a name. The first test runs before libcurl was ever loaded.
 */

#define OPEN_FILE_LIMIT 64

static int taken[OPEN_FILE_LIMIT];
static size_t taken_count;

static void take_every_file(void) {
    int opened;
    while (taken_count < OPEN_FILE_LIMIT && (opened = open("/dev/null", O_RDONLY)) >= 0) {
        taken[taken_count++] = opened;
    }
    CHECK(taken_count < OPEN_FILE_LIMIT);
}

static void give_every_file_back(void) {
    while (taken_count > 0) {
        close(taken[--taken_count]);
    }
}

static download_answer fetch(const char *url) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 100);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    return answer;
}

static void expect_refused_for_the_limit(const char *url) {
    take_every_file();
    download_answer answer = fetch(url);
    give_every_file_back();
    if (answer.outcome != DOWNLOAD_REFUSED || answer.open_file_limit != OPEN_FILE_LIMIT || answer.host_unresolved ||
        strstr(answer.detail, "its limit is 64") == NULL || strstr(answer.fix, "ulimit") == NULL) {
        fprintf(stderr, "%s: outcome %d, limit %llu, unresolved %d: %s\n", url, (int)answer.outcome,
                (unsigned long long)answer.open_file_limit, answer.host_unresolved, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void expect_received(const char *url) {
    download_answer answer = fetch(url);
    if (answer.outcome != DOWNLOAD_RECEIVED || answer.open_file_limit != 0 || answer.head_too_large != 0) {
        fprintf(stderr, "%s: outcome %d: %s\n", url, (int)answer.outcome, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void an_unreachable_server_is_not_taken_for_the_limit(void) {
    download_answer answer = fetch("http://127.0.0.1:1/");
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.open_file_limit == 0);
    download_answer_release(&answer);
}

static void an_answer_of_the_first_shape_is_not_written_past_its_end(const char *url) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 100);
    download_answer answer = empty_answer();
    answer.size = (uint32_t)offsetof(download_answer, open_file_limit);
    answer.open_file_limit = 7;
    take_every_file();
    download_fetch_into_memory(&request, &answer);
    give_every_file_back();
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "its limit is 64") != NULL);
    CHECK(answer.open_file_limit == 7);
    download_answer_release(&answer);
}

int main(void) {
    static const http_route route = {"/small", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH,
                                     NULL, NULL, 0, 0, NULL, NULL};
    struct rlimit files;
    char url[128];
    CHECK(getrlimit(RLIMIT_NOFILE, &files) == 0);
    files.rlim_cur = OPEN_FILE_LIMIT;
    CHECK(setrlimit(RLIMIT_NOFILE, &files) == 0);
    http_fixture *server = http_fixture_start(&route, 1);
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/small");
    expect_refused_for_the_limit(url);
    expect_received(url);
    expect_refused_for_the_limit(url);
    expect_refused_for_the_limit("https://name.invalid/");
    an_unreachable_server_is_not_taken_for_the_limit();
    an_answer_of_the_first_shape_is_not_written_past_its_end(url);
    expect_received(url);
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("open_files_test");
}
