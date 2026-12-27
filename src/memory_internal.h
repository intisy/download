#ifndef DOWNLOAD_MEMORY_INTERNAL_H
#define DOWNLOAD_MEMORY_INTERNAL_H

#include <stddef.h>

#include "download/memory.h"

/**
 * The library's one allocator, so the test build can fail any one allocation; blocks go back through download_release,
 * which overwrites each whole, so nothing that was sent or received is left in freed memory.
 */
void *download_allocate(size_t bytes);

/** A block of `bytes` with what fits of `block`, which is released; NULL, and `block` kept, when memory ran out. */
void *download_reallocate(void *block, size_t bytes);

/** A copy of length bytes of text with a NUL after them, NULL when memory ran out. */
char *download_copy_text(const char *text, size_t length);

/** Zeroes bytes the compiler may not elide, for what lies outside a block of download_allocate. */
void download_overwrite(void *bytes, size_t length);

#endif
