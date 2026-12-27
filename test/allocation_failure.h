#ifndef DOWNLOAD_TEST_ALLOCATION_FAILURE_H
#define DOWNLOAD_TEST_ALLOCATION_FAILURE_H

#include <stdint.h>
#include <stdio.h>

#include "check.h"
#include "download/fetch.h"
#include "hooks.h"

/**
 * Whether a loop that fails each allocation in turn is over after the run that was to fail the attempt-th: once a run
 * made fewer. `clean_run` is how many a run makes with none failing, 0 failing the check; a loop over before it left
 * some untried, and an answer other than OUT_OF_MEMORY to one that failed is a failed check too.
 */
static inline int ends_failure_loop(const char *label, uint64_t attempt, uint64_t clean_run, uint64_t made,
                                    download_outcome outcome) {
    int is_over = made < attempt;
    download_outcome expected = is_over ? DOWNLOAD_RECEIVED : DOWNLOAD_OUT_OF_MEMORY;
    if (clean_run == 0 || (is_over && attempt <= clean_run) || outcome != expected) {
        fprintf(stderr, "%s: allocation %llu of the %llu a clean run makes, %s, answered outcome %d\n", label,
                (unsigned long long)attempt, (unsigned long long)clean_run, is_over ? "none failing" : "failing",
                (int)outcome);
        check_failures++;
    }
    return is_over;
}

#endif
