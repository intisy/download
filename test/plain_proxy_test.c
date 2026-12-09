#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"

/**
 * @file
 * The plain http hook through a named proxy: with it on, a plain http request to a host no resolver knows goes through
 * a proxy fixture that carries every request to a loopback server, so only the proxy could have answered it, whichever
 * form the transport sends (a CONNECT through curl, an absolute-form request through WinHTTP); with it off, the same
 * request is refused unsent, as every plain http request through a proxy was before the hook reached proxies.
 */

#define TARGET_HOST "plain-target.invalid"
#define GREETING "hello through the proxy"

typedef struct plain_run {
    http_fixture *server;
    http_fixture *proxy;
    download_answer answer;
    char *proxy_log;
    char *server_log;
} plain_run;

static void fetch_through_carrying_proxy(plain_run *run) {
    static const http_route route = {"/greeting", 200, NULL, GREETING, sizeof GREETING - 1, HTTP_ROUTE_BODY_LENGTH,
                                     NULL, NULL, 0, 0, NULL, NULL};
    char authority[64];
    char url[160];
    char proxy[64];
    memset(run, 0, sizeof *run);
    run->server = http_fixture_start(&route, 1);
    snprintf(authority, sizeof authority, "127.0.0.1:%u", (unsigned)http_fixture_port(run->server));
    run->proxy = http_fixture_start_proxy(HTTP_PROXY_CARRIES, authority);
    url_of(url, sizeof url, TARGET_HOST, 8080, "/greeting");
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%u", (unsigned)http_fixture_port(run->proxy));
    download_request request = limited_request_for(url, 10000, 4096);
    request.proxy = proxy;
    run->answer = empty_answer();
    download_fetch_into_memory(&request, &run->answer);
    run->proxy_log = http_fixture_stop(run->proxy);
    run->server_log = http_fixture_stop(run->server);
}

static void end_run(plain_run *run) {
    download_answer_release(&run->answer);
    free(run->proxy_log);
    free(run->server_log);
    http_fixture_free(run->proxy);
    http_fixture_free(run->server);
}

static int proxy_was_asked_for_the_target(const char *log) {
    return log != NULL && (strstr(log, "CONNECT " TARGET_HOST ":8080 ") != NULL ||
                           strstr(log, " http://" TARGET_HOST ":8080/greeting ") != NULL);
}

static void with_the_hook_on_a_plain_http_request_reaches_its_target_through_the_proxy(void) {
    plain_run run;
    download_allow_plain_http(1);
    fetch_through_carrying_proxy(&run);
    if (run.answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "the proxied plain http request answered outcome %d status %ld: %s\n", (int)run.answer.outcome,
                run.answer.status, run.answer.detail);
    }
    CHECK(run.answer.outcome == DOWNLOAD_RECEIVED && run.answer.status == 200);
    CHECK(run.answer.bytes == sizeof GREETING - 1 && run.answer.body != NULL &&
          memcmp(run.answer.body, GREETING, sizeof GREETING - 1) == 0);
    CHECK(proxy_was_asked_for_the_target(run.proxy_log));
    CHECK(run.server_log != NULL && strstr(run.server_log, "GET /greeting ") != NULL);
    end_run(&run);
}

static void with_the_hook_off_the_same_request_is_refused_unsent(void) {
    plain_run run;
    download_allow_plain_http(0);
    fetch_through_carrying_proxy(&run);
    CHECK(run.answer.outcome == DOWNLOAD_REFUSED);
    CHECK(run.proxy_log != NULL && run.proxy_log[0] == '\0');
    CHECK(run.server_log != NULL && run.server_log[0] == '\0');
    end_run(&run);
}

static void with_the_hook_on_a_loopback_target_is_still_refused_through_a_proxy(void) {
    static const http_route route = {"/greeting", 200, NULL, GREETING, sizeof GREETING - 1, HTTP_ROUTE_BODY_LENGTH,
                                     NULL, NULL, 0, 0, NULL, NULL};
    char url[160];
    char proxy[64];
    download_allow_plain_http(1);
    http_fixture *server = http_fixture_start(&route, 1);
    http_fixture *carrier = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/greeting");
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%u", (unsigned)http_fixture_port(carrier));
    download_request request = limited_request_for(url, 10000, 4096);
    request.proxy = proxy;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    char *proxy_log = http_fixture_stop(carrier);
    char *server_log = http_fixture_stop(server);
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    CHECK(proxy_log != NULL && proxy_log[0] == '\0' && server_log != NULL && server_log[0] == '\0');
    download_answer_release(&answer);
    free(proxy_log);
    free(server_log);
    http_fixture_free(carrier);
    http_fixture_free(server);
}

int main(void) {
    with_the_hook_on_a_plain_http_request_reaches_its_target_through_the_proxy();
    with_the_hook_off_the_same_request_is_refused_unsent();
    with_the_hook_on_a_loopback_target_is_still_refused_through_a_proxy();
    return check_summary("plain_proxy_test");
}
