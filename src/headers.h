#ifndef DOWNLOAD_HEADERS_H
#define DOWNLOAD_HEADERS_H

#include <stddef.h>

/** One header of an answer, its name and value in one block of its own. */
typedef struct kept_header {
    struct kept_header *next;
    const char *name;
    const char *value;
} kept_header;

/** An answer's headers in the order they came; all zero is an empty list. */
typedef struct header_list {
    kept_header *first;
    kept_header *last;
} header_list;

/** Appends a copy of the header; 0 when memory ran out. */
int download_headers_append(header_list *list, const char *name, size_t name_length, const char *value,
                            size_t value_length);

void download_headers_release(header_list *list);

/**
 * Whether HTTP allows the header: a name of the characters it takes there, at least one, and a value without a control
 * character other than a tab.
 */
int download_header_is_allowed(const char *name, size_t name_length, const char *value, size_t value_length);

#endif
