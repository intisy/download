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

/** One header line as far as it came; all zero is none. */
typedef struct header_line {
    char *text;
    size_t length;
    size_t capacity;
} header_line;

/** Takes a copy of the line in the place of the one held; 0 when memory ran out. */
int download_header_line_start(header_line *held, const char *line, size_t length);

/** Joins the rest of a folded line to the one held, one blank in the place of its line end; 0 when memory ran out. */
int download_header_line_continue(header_line *held, const char *rest, size_t length);

void download_header_line_release(header_line *held);

/** Appends a copy of the header; 0 when memory ran out. */
int download_headers_append(header_list *list, const char *name, size_t name_length, const char *value,
                            size_t value_length);

void download_headers_release(header_list *list);

/**
 * Whether HTTP allows the header: a name of the characters it takes there, at least one, and a value without a control
 * character other than a tab.
 */
int download_header_is_allowed(const char *name, size_t name_length, const char *value, size_t value_length);

int download_header_name_is_allowed(const char *name, size_t length);

int download_header_value_is_allowed(const char *value, size_t length);

/** The value without the blanks and tabs around it. */
const char *download_trim_header_value(const char *value, size_t *length);

#endif
