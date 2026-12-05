#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"

static void expect_refused(const char *url) {
    download_request request = limited_request_for(url, 5000, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.bytes == 0);
    download_answer_release(&answer);
}

static void plain_http_is_refused_without_the_hook(void) {
    const http_route routes[] = {{"/file", 200, NULL, "hello", 5, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return;
    }
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    CHECK(download_plain_http_is_allowed() == 0);
    expect_refused(url);
    expect_refused("ftp://example.invalid/file");
    expect_refused("file:///etc/passwd");
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    CHECK(log != NULL && log[0] == '\0');
    free(log);
}

int main(void) {
    plain_http_is_refused_without_the_hook();
    return check_summary("shipped_test");
}
