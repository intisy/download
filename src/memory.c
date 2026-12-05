#include "memory_internal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hooks.h"

#ifdef DOWNLOAD_TEST_HOOKS

/** @implNote Counting is not thread safe: a test arms it on the thread that allocates. */
static uint64_t countdown;
static uint64_t attempts;

void download_fail_allocation_at(uint64_t attempt) {
    countdown = attempt;
    attempts = 0;
}

uint64_t download_allocation_attempts(void) {
    return attempts;
}

static int fails_now(void) {
    attempts++;
    if (countdown == 0) {
        return 0;
    }
    countdown--;
    return countdown == 0;
}

#else

static int fails_now(void) {
    return 0;
}

#endif

void *download_allocate(size_t bytes) {
    return fails_now() ? NULL : malloc(bytes == 0 ? 1 : bytes);
}

void *download_reallocate(void *block, size_t bytes) {
    return fails_now() ? NULL : realloc(block, bytes == 0 ? 1 : bytes);
}

void download_release(void *block) {
    free(block);
}

char *download_copy_text(const char *text, size_t length) {
    char *copy = download_allocate(length + 1);
    if (copy != NULL) {
        memcpy(copy, text, length);
        copy[length] = 0;
    }
    return copy;
}

void download_overwrite(void *bytes, size_t length) {
    volatile unsigned char *cursor = bytes;
    while (length-- > 0) {
        *cursor++ = 0;
    }
}
