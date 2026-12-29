#ifndef DOWNLOAD_TEST_REQUEST_SUPPORT_H
#define DOWNLOAD_TEST_REQUEST_SUPPORT_H

#include <stdio.h>
#include <string.h>

#include "download/fetch.h"

/** The deadline of a request whose test is not about time: long enough for any PC, so it ends only one that hangs. */
#define NOT_TIMED_MILLISECONDS 60000u

#define LABEL_OF_59 "a2345678901234567890123456789012345678901234567890123456789."

/**
 * A name of 254 characters that ends in `end`, a literal of 14. No DNS message can hold one so long, so no server is
 * asked: the resolvers of Linux and Windows say at once that there is none, that of macOS says nothing, so a request for
 * it needs a limit and may end by it.
 */
#define NAME_NEVER_ASKED(end) LABEL_OF_59 LABEL_OF_59 LABEL_OF_59 LABEL_OF_59 end

static inline download_request request_for(const char *url, unsigned deadline_milliseconds) {
    download_request request;
    memset(&request, 0, sizeof request);
    request.size = sizeof request;
    request.url = url;
    request.deadline_milliseconds = deadline_milliseconds;
    return request;
}

static inline download_request limited_request_for(const char *url, unsigned deadline_milliseconds, uint64_t limit) {
    download_request request = request_for(url, deadline_milliseconds);
    request.limited = 1;
    request.byte_limit = limit;
    return request;
}

static inline download_answer empty_answer(void) {
    download_answer answer;
    memset(&answer, 0, sizeof answer);
    answer.size = sizeof answer;
    return answer;
}

static inline void url_of(char *url, size_t capacity, const char *host, unsigned short port, const char *path) {
    snprintf(url, capacity, "http://%s:%u%s", host, (unsigned)port, path);
}

static inline size_t occurrences(const char *text, const char *needle) {
    size_t count = 0;
    for (const char *found = strstr(text, needle); found != NULL; found = strstr(found + 1, needle)) {
        count++;
    }
    return count;
}

#endif
