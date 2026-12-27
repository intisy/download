#ifndef DOWNLOAD_TEST_LATENESS_H
#define DOWNLOAD_TEST_LATENESS_H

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

#endif
