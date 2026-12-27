#ifndef DOWNLOAD_TEXT_H
#define DOWNLOAD_TEXT_H

#include <stddef.h>

/**
 * @file
 * Case folding of A to Z only. A byte outside ASCII is compared exactly: folding one bit of a UTF-8 byte, or a
 * locale's own folding, would make two different hosts or header names compare equal.
 */

char download_ascii_lower(char letter);

/** Whether the length bytes of text equal wanted, A to Z folded, and wanted has no more. */
int download_equal_ignoring_case(const char *text, size_t length, const char *wanted);

int download_starts_with_ignoring_case(const char *text, const char *prefix);

/**
 * Makes each line end inside the text a blank.
 *
 * @implNote libcurl hands on a header's lone carriage return, which would end the line for whoever writes it again.
 */
void download_join_lines(char *text);

#endif
