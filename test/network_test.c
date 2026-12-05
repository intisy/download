#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "request_support.h"

#define PINNED_URL "https://raw.githubusercontent.com/DaveGamble/cJSON/acc76239bee01d8e9c858ae2cab296704e52d916/LICENSE"
#define PINNED_SHA256 "a36dda207c36db5818729c54e7ad4e8b0c6fba847491ba64f372c1a2037b6d5c"
#define PINNED_BYTES 1084
#define SECRET "never-meant-for-the-proxy"

static download_answer fetch_pinned(const char *proxy) {
    download_request request = limited_request_for(PINNED_URL, 75000, 4096);
    static const char *const lines[] = {"X-Tunnel-Check: " SECRET, NULL};
    request.proxy = proxy;
    request.header_lines = proxy != NULL ? lines : NULL;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "not received: outcome %d status %ld %s\n", (int)answer.outcome, answer.status, answer.detail);
    }
    return answer;
}

static void a_pinned_https_file_is_fetched_over_the_os_stack(void) {
    download_answer answer = fetch_pinned(NULL);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == PINNED_BYTES);
    check_text(answer.sha256, PINNED_SHA256, "sha256");
    download_answer_release(&answer);
}

/**
 * Through a relaying proxy the same file arrives whole and verified against the real host's certificate, while all
 * the proxy saw of it was the CONNECT and TLS records: TLS runs end to end inside the tunnel.
 */
static void a_pinned_https_file_is_fetched_through_a_tunnel_the_proxy_cannot_read(void) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_RELAYS, NULL);
    CHECK(proxy != NULL);
    if (proxy == NULL) {
        return;
    }
    char proxy_url[64];
    snprintf(proxy_url, sizeof proxy_url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    download_answer answer = fetch_pinned(proxy_url);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == PINNED_BYTES);
    check_text(answer.sha256, PINNED_SHA256, "sha256 through the tunnel");
    download_answer_release(&answer);
    char *log = http_fixture_stop(proxy);
    size_t length = 0;
    const unsigned char *bytes = http_fixture_tunnel_bytes(proxy, &length);
    CHECK(log != NULL && strstr(log, "CONNECT raw.githubusercontent.com:443 HTTP/1.1\r\n") != NULL);
    CHECK(log != NULL && strstr(log, "never-meant") == NULL && strstr(log, "DaveGamble") == NULL);
    CHECK(length > 0 && bytes[0] == 0x16);
    CHECK(!http_bytes_contain(bytes, length, "never-meant") && !http_bytes_contain(bytes, length, "DaveGamble") &&
          !http_bytes_contain(bytes, length, "GET /"));
    free(log);
    http_fixture_free(proxy);
}

int main(void) {
#if !defined(_WIN32)
    unsetenv("NO_PROXY");
    unsetenv("no_proxy");
#endif
    a_pinned_https_file_is_fetched_over_the_os_stack();
    a_pinned_https_file_is_fetched_through_a_tunnel_the_proxy_cannot_read();
    return check_summary("network_test");
}
