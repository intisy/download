#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <winsock2.h>
#include <windows.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"
#include "thread_support.h"

#define WARMING_REQUESTS 20
#define COUNTED_REQUESTS 300
#define COUNTED_RELOADS 1000
#define THREADS 16
#define HANDLES_ALLOWED 40

/**
 * @file
 * A process that makes many requests keeps its count of handles, whoever in it carries the library. Each case needs a
 * process that has made no request yet, so ctest names it on the command line. This program links no WinHTTP itself:
 * a module that is unloaded then takes with it whatever it alone held.
 */

typedef int (*fetch_status_function)(const char *url, int *outcome);

typedef struct carrier {
    HMODULE module;
    fetch_status_function fetch_status;
} carrier;

static char page_url[64];

static carrier load(const char *path) {
    carrier loaded = {LoadLibraryA(path), NULL};
    if (loaded.module != NULL) {
        loaded.fetch_status = (fetch_status_function)(void (*)(void))GetProcAddress(loaded.module, "fetch_status");
    }
    if (loaded.fetch_status == NULL) {
        fprintf(stderr, "%s cannot be used: error %lu\n", path, GetLastError());
        exit(1);
    }
    return loaded;
}

static void unload(const carrier *loaded) {
    CHECK(FreeLibrary(loaded->module));
}

static void request_pages(const carrier *loaded, int count) {
    for (int request = 0; request < count; request++) {
        int outcome = 0;
        int status = loaded->fetch_status(page_url, &outcome);
        if (status != 200 || outcome != DOWNLOAD_RECEIVED) {
            fprintf(stderr, "request %d answered status %d, outcome %d\n", request, status, outcome);
            check_failures++;
        }
    }
}

static long open_handles(void) {
    DWORD count = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &count));
    return (long)count;
}

static void expect_no_growth(long before, const char *what) {
    long after = open_handles();
    printf("%s: %ld handles before, %ld after\n", what, before, after);
    if (after - before > HANDLES_ALLOWED) {
        fprintf(stderr, "%s: the process grew by %ld handles\n", what, after - before);
        check_failures++;
    }
}

static void requests_leave_no_handle(void) {
    carrier only = load(MODULE_AS_SHIPPED);
    request_pages(&only, WARMING_REQUESTS);
    long before = open_handles();
    request_pages(&only, COUNTED_REQUESTS);
    expect_no_growth(before, "300 requests");
    unload(&only);
}

static void reload_and_request(int count) {
    for (int reload = 0; reload < count; reload++) {
        carrier only = load(MODULE_AS_SHIPPED);
        request_pages(&only, 1);
        unload(&only);
        CHECK(GetModuleHandleA(MODULE_AS_SHIPPED) == NULL);
    }
}

static void a_module_loaded_again_leaves_no_handle(void) {
    reload_and_request(WARMING_REQUESTS);
    long before = open_handles();
    reload_and_request(COUNTED_RELOADS);
    expect_no_growth(before, "1000 loads");
}

static void a_second_copy_outlives_the_first(void) {
    carrier first = load(MODULE_AS_SHIPPED);
    carrier second = load(MODULE_WITH_HOOKS);
    request_pages(&first, WARMING_REQUESTS);
    request_pages(&second, WARMING_REQUESTS);
    unload(&first);
    long before = open_handles();
    request_pages(&second, COUNTED_REQUESTS);
    expect_no_growth(before, "300 requests of the copy that stayed");
    unload(&second);
}

static void request_from_a_thread(void *argument) {
    request_pages(argument, WARMING_REQUESTS);
}

static void run_threads(carrier *shared) {
    test_thread threads[THREADS];
    test_thread_start start = {request_from_a_thread, shared};
    int started = 0;
    while (started < THREADS && test_thread_run(&threads[started], &start)) {
        started++;
    }
    CHECK(started == THREADS);
    while (started > 0) {
        test_thread_join(threads[--started]);
    }
}

static void threads_that_start_together_leave_no_handle(void) {
    carrier only = load(MODULE_AS_SHIPPED);
    run_threads(&only);
    long before = open_handles();
    run_threads(&only);
    expect_no_growth(before, "16 threads with 20 requests each");
    unload(&only);
}

static void a_refused_session_is_opened_later(void) {
    carrier only = load(MODULE_WITH_HOOKS);
    void (*refuse)(int) = (void (*)(int))(void (*)(void))GetProcAddress(only.module, "refuse_kept_session");
    refuse(WARMING_REQUESTS / 2);
    request_pages(&only, WARMING_REQUESTS);
    long before = open_handles();
    request_pages(&only, COUNTED_REQUESTS);
    expect_no_growth(before, "300 requests after ten without a kept session");
    unload(&only);
}

typedef struct named_case {
    const char *name;
    void (*run)(void);
} named_case;

static const named_case cases[] = {
    {"requests", requests_leave_no_handle},
    {"reloads", a_module_loaded_again_leaves_no_handle},
    {"copies", a_second_copy_outlives_the_first},
    {"threads", threads_that_start_together_leave_no_handle},
    {"refused", a_refused_session_is_opened_later},
};

static int run_case(const char *name) {
    for (size_t index = 0; index < sizeof cases / sizeof cases[0]; index++) {
        if (strcmp(cases[index].name, name) == 0) {
            cases[index].run();
            return 1;
        }
    }
    return 0;
}

int main(int count, char **arguments) {
    static const http_route routes[] = {
        {"/page", 200, "Set-Cookie: visitor=7\r\n", "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL},
    };
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    url_of(page_url, sizeof page_url, "127.0.0.1", http_fixture_port(server), "/page");
    if (count != 2 || !run_case(arguments[1])) {
        fprintf(stderr, "kept_session_test: name one of its cases\n");
        return 2;
    }
    char *log = http_fixture_stop(server);
    CHECK(log != NULL && occurrences(log, "GET /page") > 0);
    CHECK(log != NULL && occurrences(log, "Cookie:") == 0);
    free(log);
    http_fixture_free(server);
    return check_summary("kept_session_test");
}
