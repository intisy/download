#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "check.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"

/**
 * A request naming no proxy goes through the one the system names, a PAC script's or WPAD's included. When that proxy
 * refuses the tunnel WinHTTP hands back its refusal as if it were the target's answer; it must come back as a refusal
 * naming the proxy, never as the target's status, exactly as for a proxy the request names.
 */
static void a_system_proxy_refusing_the_tunnel_is_a_refusal_not_the_target_status(void) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    CHECK(proxy != NULL);
    if (proxy == NULL) {
        return;
    }
    wchar_t name[64];
    _snwprintf(name, sizeof name / sizeof name[0], L"127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    name[sizeof name / sizeof name[0] - 1] = 0;
    download_windows_use_system_proxy(name);
    download_request request = limited_request_for("https://tunnel-target.invalid/file", 5000, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    download_windows_use_system_proxy(NULL);
    if (answer.outcome != DOWNLOAD_REFUSED || strstr(answer.detail, "refused the tunnel") == NULL) {
        fprintf(stderr, "a system proxy's refusal answered outcome %d status %ld: %s\n", (int)answer.outcome,
                answer.status, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.status == 0);
    CHECK(strstr(answer.detail, "refused the tunnel") != NULL && strstr(answer.detail, "502") != NULL);
    CHECK(http_fixture_connections(proxy) > 0);
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

/** The system's proxy would carry a plain http request, its key included, off this machine in clear text. */
static void a_plain_http_request_never_goes_through_the_system_proxy(void) {
    static const http_route route = {"/file", 200, NULL, "hello", 5, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL,
                                     NULL};
    static const wchar_t *const proxies[] = {L"127.0.0.1:%u", L"http=127.0.0.1:%u"};
    for (size_t index = 0; index < sizeof proxies / sizeof proxies[0]; index++) {
        http_fixture *server = http_fixture_start(&route, 1);
        http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
        wchar_t name[64];
        char url[128];
        _snwprintf(name, sizeof name / sizeof name[0], proxies[index], (unsigned)http_fixture_port(proxy));
        name[sizeof name / sizeof name[0] - 1] = 0;
        url_of(url, sizeof url, "localhost", http_fixture_port(server), "/file");
        download_windows_use_system_proxy(name);
        download_request request = limited_request_for(url, 5000, 16);
        download_answer answer = empty_answer();
        download_fetch_into_memory(&request, &answer);
        download_windows_use_system_proxy(NULL);
        CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 5);
        CHECK(http_fixture_connections(proxy) == 0);
        download_answer_release(&answer);
        free(http_fixture_stop(proxy));
        free(http_fixture_stop(server));
        http_fixture_free(proxy);
        http_fixture_free(server);
    }
}

/** A server asking for NTLM is answered no sign-in of the Windows user, which a local listener could pass on. */
static void a_plain_http_server_is_never_handed_the_windows_sign_in(void) {
    static const http_route route = {"/file", 401, "WWW-Authenticate: NTLM\r\nWWW-Authenticate: Negotiate\r\n", "no", 2,
                                     HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    char url[128];
    url_of(url, sizeof url, "localhost", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, 5000, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 401);
    char *log = http_fixture_stop(server);
    if (log == NULL || strstr(log, "Authorization:") != NULL) {
        fprintf(stderr, "the server was handed a sign-in, or no log: %s\n", log == NULL ? "" : log);
        check_failures++;
    }
    free(log);
    download_answer_release(&answer);
    http_fixture_free(server);
}

int main(void) {
    a_plain_http_request_never_goes_through_the_system_proxy();
    a_plain_http_server_is_never_handed_the_windows_sign_in();
    a_system_proxy_refusing_the_tunnel_is_a_refusal_not_the_target_status();
    return check_summary("system_proxy_test");
}
