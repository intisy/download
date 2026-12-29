#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"

#define LARGE_BODY_LENGTH (3u * 1024u * 1024u)

/**
 * @file
 * What a request carries that its caller did not name: a stream nothing but what a connection needs, a whole fetch the
 * library's name beside it, and how a body that is empty differs from none.
 */

static http_fixture *start_server(char *url, size_t capacity) {
    static const http_route route = {"/", 200, NULL, "ok", 2, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    url_of(url, capacity, "127.0.0.1", http_fixture_port(server), "/");
    return server;
}

static char *head_of(const download_request *asked, int is_streamed) {
    char url[64];
    http_fixture *server = start_server(url, sizeof url);
    download_request request = *asked;
    download_answer answer = empty_answer();
    download_stream stream;
    memset(&stream, 0, sizeof stream);
    stream.size = sizeof stream;
    request.url = url;
    if (is_streamed) {
        download_fetch_streamed(&request, &stream, &answer);
    } else {
        download_fetch_into_memory(&request, &answer);
    }
    download_answer_release(&answer);
    char *head = http_fixture_stop(server);
    http_fixture_free(server);
    return head;
}

static int is_line_of_a_connection(const char *line) {
    return strncmp(line, "GET / ", 6) == 0 || strncmp(line, "Host: ", 6) == 0 || strncmp(line, "Connection: ", 12) == 0;
}

static void a_stream_carries_nothing_its_caller_did_not_name(void) {
    download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 64);
    char *head = head_of(&request, 1);
    for (char *line = head; line != NULL && *line != 0 && *line != '\r';) {
        if (!is_line_of_a_connection(line)) {
            fprintf(stderr, "the stream carried %.60s\n", line);
            check_failures++;
        }
        line = strstr(line, "\r\n");
        line = line == NULL ? NULL : line + 2;
    }
    free(head);
}

static void a_whole_fetch_names_the_library_alone(void) {
    download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 64);
    char *head = head_of(&request, 0);
    CHECK(head != NULL && occurrences(head, "User-Agent: download\r\n") == 1 && strstr(head, "Accept:") == NULL);
    free(head);
}

static void a_large_body_waits_for_no_leave(void) {
    uint8_t *body = calloc(1, LARGE_BODY_LENGTH);
    download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 64);
    request.method = "POST";
    request.body = body;
    request.body_length = LARGE_BODY_LENGTH;
    for (int is_streamed = 0; is_streamed < 2; is_streamed++) {
        char *head = head_of(&request, is_streamed);
        CHECK(head != NULL && strstr(head, "Content-Length: 3145728\r\n") != NULL && strstr(head, "Expect:") == NULL);
        free(head);
    }
    free(body);
}

static void expect_length_told(const char *method, const uint8_t *body, size_t times) {
    download_request request = limited_request_for(NULL, NOT_TIMED_MILLISECONDS, 64);
    request.method = method;
    request.body = body;
    char *head = head_of(&request, 1);
    if (head == NULL || occurrences(head, "Content-Length: 0\r\n") != times ||
        occurrences(head, "Content-Length:") != times) {
        fprintf(stderr, "%s with %s body sent\n%s\n", method, body == NULL ? "no" : "an empty",
                head == NULL ? "nothing" : head);
        check_failures++;
    }
    free(head);
}

static void an_empty_body_is_told_and_a_missing_one_is_not(void) {
    static const uint8_t empty[1] = {0};
    static const char *const methods[] = {"PATCH", "DELETE", "POST", "PUT"};
    for (size_t index = 0; index < sizeof methods / sizeof methods[0]; index++) {
        expect_length_told(methods[index], empty, 1);
        expect_length_told(methods[index], NULL, index < 2 ? 0 : 1);
    }
}

int main(void) {
    a_stream_carries_nothing_its_caller_did_not_name();
    a_whole_fetch_names_the_library_alone();
    a_large_body_waits_for_no_leave();
    an_empty_body_is_told_and_a_missing_one_is_not();
    return check_summary("bare_request_test");
}
