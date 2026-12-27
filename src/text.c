#include "text.h"

#include <string.h>

char download_ascii_lower(char letter) {
    return letter >= 'A' && letter <= 'Z' ? (char)(letter - 'A' + 'a') : letter;
}

int download_equal_ignoring_case(const char *text, size_t length, const char *wanted) {
    if (strlen(wanted) != length) {
        return 0;
    }
    for (size_t index = 0; index < length; index++) {
        if (download_ascii_lower(text[index]) != download_ascii_lower(wanted[index])) {
            return 0;
        }
    }
    return 1;
}

int download_starts_with_ignoring_case(const char *text, const char *prefix) {
    for (size_t index = 0; prefix[index] != 0; index++) {
        if (text[index] == 0 || download_ascii_lower(text[index]) != download_ascii_lower(prefix[index])) {
            return 0;
        }
    }
    return 1;
}

void download_join_lines(char *text) {
    for (char *at = strpbrk(text, "\r\n"); at != NULL; at = strpbrk(at, "\r\n")) {
        *at = ' ';
    }
}
