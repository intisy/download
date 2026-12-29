#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "check.h"
#include "download/fetch.h"
#include "download/file.h"
#include "download/store.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#include "scratch.h"
#include "thread_support.h"

/**
 * @file
 * What a transfer answers when this process may open no more files: the limit, whichever of its needs met it first, and
 * nothing of a network or a name. The first test runs before libcurl was ever loaded.
 */

#define OPEN_FILE_LIMIT 64
#define FETCHING_THREADS 8
#define LOADS_AT_ONCE 60
#define ABSENT_HASH "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

static int taken[OPEN_FILE_LIMIT];
static size_t taken_count;

static void take_every_file(void) {
    int opened;
    while (taken_count < OPEN_FILE_LIMIT && (opened = open("/dev/null", O_RDONLY)) >= 0) {
        taken[taken_count++] = opened;
    }
    CHECK(taken_count < OPEN_FILE_LIMIT);
}

static void give_files_back(size_t count) {
    while (count-- > 0 && taken_count > 0) {
        close(taken[--taken_count]);
    }
}

static void give_every_file_back(void) {
    give_files_back(taken_count);
}

static download_answer fetch(const char *url) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 100);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    return answer;
}

/** Asks with only `free_files` files free: fewer than a transfer needs, though this process may still open those. */
static void expect_refused_with_files_free(const char *url, size_t free_files) {
    take_every_file();
    give_files_back(free_files);
    download_answer answer = fetch(url);
    give_every_file_back();
    if (answer.outcome != DOWNLOAD_REFUSED || answer.open_file_limit != OPEN_FILE_LIMIT || answer.host_unresolved ||
        strstr(answer.detail, "too few files free, its limit is 64") == NULL || strstr(answer.fix, "ulimit") == NULL) {
        fprintf(stderr, "%s: outcome %d, limit %llu, unresolved %d: %s\n", url, (int)answer.outcome,
                (unsigned long long)answer.open_file_limit, answer.host_unresolved, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void expect_refused_for_the_limit(const char *url) {
    expect_refused_with_files_free(url, 0);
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

static void expect_marked(const download_answer *answer, download_outcome outcome, const char *undone) {
    if (answer->outcome != outcome || answer->open_file_limit != OPEN_FILE_LIMIT ||
        strstr(answer->detail, "its limit is 64") == NULL || strstr(answer->detail, undone) == NULL ||
        strstr(answer->fix, "ulimit") == NULL) {
        fprintf(stderr, "%s: outcome %d, limit %llu: %s\n", undone, (int)answer->outcome,
                (unsigned long long)answer->open_file_limit, answer->detail);
        check_failures++;
    }
}

static void a_file_that_cannot_be_made_names_the_limit(const char *url) {
    char folder[1024];
    char destination[1100];
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 100);
    download_answer answer = empty_answer();
    char *stored = NULL;
    snprintf(folder, sizeof folder, "%s/open-files-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    snprintf(destination, sizeof destination, "%s/fetched", folder);
    scratch_start(folder);
    take_every_file();
    download_fetch_into_file(&request, destination, NULL, &answer);
    give_every_file_back();
    expect_marked(&answer, DOWNLOAD_UNWRITABLE, "could not be written");
    download_answer_release(&answer);
    answer = empty_answer();
    take_every_file();
    download_store_fetch(folder, &request, ABSENT_HASH, 1000, &answer, &stored);
    give_every_file_back();
    expect_marked(&answer, DOWNLOAD_REFUSED, "could not be written");
    CHECK(stored == NULL);
    download_answer_release(&answer);
}

#if !defined(__APPLE__)
static atomic_int is_churning;
static atomic_int called_missing;

static void open_and_close_files(void *argument) {
    int opened[OPEN_FILE_LIMIT];
    (void)argument;
    while (atomic_load(&is_churning)) {
        int count = 0;
        while (count < OPEN_FILE_LIMIT && (opened[count] = open("/dev/null", O_RDONLY)) >= 0) {
            count++;
        }
        while (count > 0) {
            close(opened[--count]);
        }
    }
}

static void fetch_from_nobody(void *argument) {
    (void)argument;
    download_answer answer = fetch("http://127.0.0.1:1/");
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    if (strstr(answer.detail, "could not be loaded") != NULL) {
        atomic_fetch_add(&called_missing, 1);
    }
    download_answer_release(&answer);
}

static void load_while_files_come_and_go(void) {
    test_thread_start churn = {open_and_close_files, NULL};
    test_thread_start fetching = {fetch_from_nobody, NULL};
    test_thread churning;
    test_thread threads[FETCHING_THREADS];
    download_curl_use_library(NULL);
    atomic_store(&is_churning, 1);
    CHECK(test_thread_run(&churning, &churn));
    for (size_t index = 0; index < FETCHING_THREADS; index++) {
        CHECK(test_thread_run(&threads[index], &fetching));
    }
    for (size_t index = 0; index < FETCHING_THREADS; index++) {
        test_thread_join(threads[index]);
    }
    atomic_store(&is_churning, 0);
    test_thread_join(churning);
}

/**
 * @implNote Left out on macOS, whose libcurl ends the process when the last file is taken between the question and its
 * start.
 */
static void a_load_that_failed_is_tried_again(const char *url) {
    for (int load = 0; load < LOADS_AT_ONCE; load++) {
        load_while_files_come_and_go();
        expect_received(url);
    }
    if (atomic_load(&called_missing) > 0) {
        fprintf(stderr, "a libcurl that is there was called missing %d times\n", atomic_load(&called_missing));
        check_failures++;
    }
}
#endif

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
    expect_refused_with_files_free(url, 7);
    expect_refused_with_files_free(url, 1);
    expect_refused_for_the_limit(url);
    expect_received(url);
    expect_refused_for_the_limit(url);
    expect_refused_for_the_limit("https://" NAME_NEVER_ASKED("nobody.invalid") "/");
    an_unreachable_server_is_not_taken_for_the_limit();
    an_answer_of_the_first_shape_is_not_written_past_its_end(url);
    expect_received(url);
    a_file_that_cannot_be_made_names_the_limit(url);
#if !defined(__APPLE__)
    a_load_that_failed_is_tried_again(url);
#endif
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("open_files_test");
}
