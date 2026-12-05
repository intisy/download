#ifndef DOWNLOAD_MEMORY_INTERNAL_H
#define DOWNLOAD_MEMORY_INTERNAL_H

#include <stddef.h>

#include "download/memory.h"

/** The library's one allocator, so the test build can fail any one allocation; blocks go back through download_release. */
void *download_allocate(size_t bytes);

void *download_reallocate(void *block, size_t bytes);

/** A copy of length bytes of text with a NUL after them, NULL when memory ran out. */
char *download_copy_text(const char *text, size_t length);

/** Zeroes bytes the compiler may not elide, for a secret about to be released. */
void download_overwrite(void *bytes, size_t length);

#endif
