#include "memory_internal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hooks.h"

#ifdef DOWNLOAD_TEST_HOOKS
#include <wchar.h>
#endif

/**
 * Stands before each block: its length, so all of it can be overwritten however much of it was filled.
 *
 * @implNote 16 bytes, so a block stays aligned as malloc aligned it.
 */
typedef union block_head {
    size_t length;
    unsigned char room[16];
} block_head;

#ifdef DOWNLOAD_TEST_HOOKS

/** @implNote Counting is not thread safe: a test arms it on the thread that allocates. */
static uint64_t countdown;
static uint64_t attempts;
static size_t largest;

void download_fail_allocation_at(uint64_t attempt) {
    countdown = attempt;
    attempts = 0;
    largest = 0;
}

uint64_t download_allocation_attempts(void) {
    return attempts;
}

size_t download_largest_allocation(void) {
    return largest;
}

static int fails_now(size_t bytes) {
    attempts++;
    largest = bytes > largest ? bytes : largest;
    if (countdown == 0) {
        return 0;
    }
    countdown--;
    return countdown == 0;
}

#define WATCHED_LIMIT 64

static const char *watched;
static wchar_t watched_wide[WATCHED_LIMIT];
static uint64_t released_with_text;

void download_watch_for(const char *text) {
    size_t length = text == NULL ? 0 : strlen(text);
    for (size_t index = 0; index < length && index < WATCHED_LIMIT; index++) {
        watched_wide[index] = (wchar_t)text[index];
    }
    watched = text;
    released_with_text = 0;
}

uint64_t download_released_with_text(void) {
    return released_with_text;
}

static int holds(const unsigned char *bytes, size_t length, const void *wanted, size_t width) {
    for (size_t at = 0; at + width <= length; at++) {
        if (memcmp(bytes + at, wanted, width) == 0) {
            return 1;
        }
    }
    return 0;
}

static void look_into(const void *bytes, size_t length) {
    if (watched != NULL) {
        size_t width = strlen(watched);
        released_with_text += holds(bytes, length, watched, width) ||
                              holds(bytes, length, watched_wide, width * sizeof *watched_wide);
    }
}

#else

static int fails_now(size_t bytes) {
    (void)bytes;
    return 0;
}

static void look_into(const void *bytes, size_t length) {
    (void)bytes;
    (void)length;
}

#endif

void *download_allocate(size_t bytes) {
    if (fails_now(bytes) || bytes > SIZE_MAX - sizeof(block_head)) {
        return NULL;
    }
    block_head *head = malloc(sizeof *head + bytes);
    if (head == NULL) {
        return NULL;
    }
    head->length = bytes;
    return head + 1;
}

void *download_reallocate(void *block, size_t bytes) {
    void *moved = download_allocate(bytes);
    if (moved != NULL && block != NULL) {
        size_t held = ((block_head *)block - 1)->length;
        memcpy(moved, block, held < bytes ? held : bytes);
        download_release(block);
    }
    return moved;
}

void download_release(void *block) {
    if (block == NULL) {
        return;
    }
    block_head *head = (block_head *)block - 1;
    download_overwrite(block, head->length);
    look_into(block, head->length);
    free(head);
}

char *download_copy_text(const char *text, size_t length) {
    char *copy = download_allocate(length + 1);
    if (copy != NULL) {
        memcpy(copy, text, length);
        copy[length] = 0;
    }
    return copy;
}

/**
 * Volatile, so no compiler can know that it is memset and leave out what fills a block about to be freed.
 * Profile-guided optimization may guess it and call memset itself: look at the machine code before such a build.
 */
static void *(*const volatile fill)(void *, int, size_t) = memset;

void download_overwrite(void *bytes, size_t length) {
    if (length > 0) {
        fill(bytes, 0, length);
    }
}
