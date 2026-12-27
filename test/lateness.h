#ifndef DOWNLOAD_TEST_LATENESS_H
#define DOWNLOAD_TEST_LATENESS_H

#include "check.h"
#include "http_fixture.h"
#include "thread_support.h"

#if !defined(_WIN32)
#include <stdatomic.h>
#endif

/**
 * @file
 * How late this PC wakes a sleeping thread. A check of time says nothing about the library while the threads it times,
 * the fixture's among them, are not run.
 */

#define LATENESS_STEP_MILLISECONDS 20u
#define MOST_LATENESS_MILLISECONDS 250u
#define MOST_ATTEMPTS 5u

#if defined(_WIN32)
typedef volatile LONG lateness_flag;
#else
typedef atomic_int lateness_flag;
#endif

typedef struct lateness_watch {
    test_thread thread;
    test_thread_start start;
    int runs;
    lateness_flag ends;
    unsigned worst;
} lateness_watch;

static int lateness_ends(lateness_watch *watch) {
#if defined(_WIN32)
    return InterlockedCompareExchange(&watch->ends, 0, 0) != 0;
#else
    return atomic_load(&watch->ends) != 0;
#endif
}

static void watch_lateness(void *argument) {
    lateness_watch *watch = argument;
    while (!lateness_ends(watch)) {
        unsigned long long before = http_now_milliseconds();
        http_pause(LATENESS_STEP_MILLISECONDS);
        unsigned slept = (unsigned)(http_now_milliseconds() - before);
        unsigned late = slept > LATENESS_STEP_MILLISECONDS ? slept - LATENESS_STEP_MILLISECONDS : 0;
        watch->worst = late > watch->worst ? late : watch->worst;
    }
}

/** The watch stays where it is until lateness_stop. */
static void lateness_start(lateness_watch *watch) {
    memset(watch, 0, sizeof *watch);
    watch->start.body = watch_lateness;
    watch->start.argument = watch;
    watch->runs = test_thread_run(&watch->thread, &watch->start);
}

/** The latest any waking was since the start, in milliseconds; 0 when the watch could not run. */
static unsigned lateness_stop(lateness_watch *watch) {
    if (!watch->runs) {
        return 0;
    }
#if defined(_WIN32)
    InterlockedExchange(&watch->ends, 1);
#else
    atomic_store(&watch->ends, 1);
#endif
    test_thread_join(watch->thread);
    return watch->worst;
}

static int failed_at_once = 0;

/** A check in a timed test that no lateness explains: a failure of it counts at once and is never repeated. */
#define CHECK_AT_ONCE(condition)                             \
    do {                                                     \
        int failures_before = check_failures;                \
        CHECK(condition);                                    \
        failed_at_once += check_failures - failures_before;  \
    } while (0)

/**
 * Runs a test that checks a time, and again when it failed while this PC let threads wake late: what it timed was then
 * the PC. A failure on a PC that kept up counts at once, and so do a CHECK_AT_ONCE and the last attempt's. Only for a
 * test that checks a time: any other would lose a fault that shows only sometimes.
 */
static void run_timed(const char *name, void (*test)(void *context), void *context) {
    int failures = check_failures;
    for (unsigned attempt = 1;; attempt++) {
        lateness_watch watch;
        lateness_start(&watch);
        test(context);
        unsigned late = lateness_stop(&watch);
        if (check_failures == failures) {
            return;
        }
        fprintf(stderr, "%s: attempt %u failed while a thread woke %u ms late\n", name, attempt, late);
        if (failed_at_once > 0 || late < MOST_LATENESS_MILLISECONDS || attempt == MOST_ATTEMPTS) {
            return;
        }
        check_failures = failures;
        check_repeats++;
    }
}

#endif
