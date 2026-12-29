#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "download/cancel.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"
#include "thread_support.h"

#define SILENT_URL "https://silent.invalid/"
#define LOOKUP_MILLISECONDS 6000u
#define ANSWERED_WITHIN_MILLISECONDS 4000u
#define ENDED_AFTER_MILLISECONDS 500u

/**
 * @file
 * A request whose name is still looked up ends when it is told to, not when the resolver gives up. Linux alone: the
 * loader there gives libcurl this program's getaddrinfo in place of the system's, so no DNS server is asked.
 */

static atomic_int lookups_running;

int getaddrinfo(const char *restrict name, const char *restrict service, const struct addrinfo *restrict hints,
                struct addrinfo **restrict found) {
    (void)name;
    (void)service;
    (void)hints;
    *found = NULL;
    atomic_fetch_add(&lookups_running, 1);
    http_pause(LOOKUP_MILLISECONDS);
    atomic_fetch_sub(&lookups_running, 1);
    return EAI_AGAIN;
}

static void stop_once_a_lookup_runs(void *argument) {
    while (atomic_load(&lookups_running) == 0) {
        http_pause(10);
    }
    http_pause(ENDED_AFTER_MILLISECONDS);
    download_cancel_stop(argument);
}

static void expect_ended_early(const download_request *request, download_outcome outcome, const char *what) {
    download_answer answer = empty_answer();
    unsigned long long started = http_now_milliseconds();
    download_fetch_into_memory(request, &answer);
    unsigned long long took = http_now_milliseconds() - started;
    printf("%s: outcome %d after %llu ms\n", what, (int)answer.outcome, took);
    CHECK(answer.outcome == outcome);
    CHECK(took < ANSWERED_WITHIN_MILLISECONDS);
    download_answer_release(&answer);
}

static void a_stopped_token_ends_the_lookup(void) {
    download_request request = limited_request_for(SILENT_URL, NOT_TIMED_MILLISECONDS, 100);
    download_cancel *token = download_cancel_create();
    test_thread_start stop = {stop_once_a_lookup_runs, token};
    test_thread stopping;
    request.cancel = token;
    CHECK(test_thread_run(&stopping, &stop));
    expect_ended_early(&request, DOWNLOAD_CANCELLED, "a stopped token");
    test_thread_join(stopping);
    download_cancel_release(token);
}

static void the_deadline_ends_the_lookup(void) {
    download_request request = limited_request_for(SILENT_URL, ENDED_AFTER_MILLISECONDS, 100);
    expect_ended_early(&request, DOWNLOAD_CUT_OFF, "the deadline");
}

/** @implNote A libcurl before 7.87 has no way to leave a lookup behind. */
static int libcurl_can_leave_a_lookup(void) {
    void *library = dlopen("libcurl.so.4", RTLD_NOW | RTLD_LOCAL);
    char *(*version)(void) = NULL;
    int major = 0;
    int minor = 0;
    if (library != NULL) {
        void *address = dlsym(library, "curl_version");
        memcpy(&version, &address, sizeof version);
    }
    int is_read = version != NULL && sscanf(version(), "libcurl/%d.%d", &major, &minor) == 2;
    return !is_read || major > 7 || minor >= 87;
}

static void wait_for_the_lookups_left_behind(void) {
    while (atomic_load(&lookups_running) > 0) {
        http_pause(50);
    }
    http_pause(ENDED_AFTER_MILLISECONDS);
}

int main(void) {
    if (!libcurl_can_leave_a_lookup()) {
        printf("silent_lookup_test: left out, this libcurl is older than 7.87\n");
        return 0;
    }
    a_stopped_token_ends_the_lookup();
    the_deadline_ends_the_lookup();
    wait_for_the_lookups_left_behind();
    return check_summary("silent_lookup_test");
}
