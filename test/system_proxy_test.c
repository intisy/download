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

int main(void) {
    a_system_proxy_refusing_the_tunnel_is_a_refusal_not_the_target_status();
    return check_summary("system_proxy_test");
}
