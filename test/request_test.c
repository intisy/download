#include <stdio.h>
#include <string.h>

#include "check.h"
#include "request.h"
#include "request_support.h"

static void expect_origin(const char *url, const char *host, unsigned port) {
    char found[256];
    unsigned found_port = 0;
    CHECK(download_url_origin(url, found, sizeof found, &found_port));
    check_text(found, host, url);
    if (found_port != port) {
        fprintf(stderr, "%s: expected port %u, got %u\n", url, port, found_port);
        check_failures++;
    }
}

static void an_origin_is_the_host_and_port_a_url_names(void) {
    expect_origin("https://Example.org/path?query#fragment", "Example.org", 443);
    expect_origin("https://example.org:8443/path", "example.org", 8443);
    expect_origin("http://example.org/", "example.org", 80);
    expect_origin("https://user:secret@example.org:9000/x", "example.org", 9000);
    expect_origin("https://[::1]:8443/x", "[::1]", 8443);
    expect_origin("https://[2001:db8::1]/x", "[2001:db8::1]", 443);
    char host[8];
    unsigned port;
    CHECK(!download_url_origin("no scheme here", host, sizeof host, &port));
    CHECK(!download_url_origin("https://a-host-longer-than-eight/x", host, sizeof host, &port));
}

static void loopback_is_every_name_for_this_machine(void) {
    const char *loopback[] = {"localhost", "LOCALHOST", "localhost.", "api.localhost", "127.0.0.1", "127.8.9.10",
                              "[::1]",     "::1",       "[::ffff:127.0.0.1]", "0.0.0.0"};
    const char *elsewhere[] = {"localhost.example.org", "example.org", "128.0.0.1", "[2001:db8::1]", "10.0.0.1"};
    for (size_t index = 0; index < sizeof loopback / sizeof loopback[0]; index++) {
        if (!download_is_loopback_host(loopback[index])) {
            fprintf(stderr, "%s should be loopback\n", loopback[index]);
            check_failures++;
        }
    }
    for (size_t index = 0; index < sizeof elsewhere / sizeof elsewhere[0]; index++) {
        if (download_is_loopback_host(elsewhere[index])) {
            fprintf(stderr, "%s should not be loopback\n", elsewhere[index]);
            check_failures++;
        }
    }
}

static void a_proxied_request_follows_only_https_to_another_machine(void) {
    download_request direct = request_for("https://example.org/", 5000);
    download_request proxied = direct;
    proxied.proxy = "http://proxy.example.org:3128";
    CHECK(download_may_follow(&direct, "https://example.org/next"));
    CHECK(download_may_follow(&direct, "https://127.0.0.1/next"));
    CHECK(!download_may_follow(&direct, "ftp://example.org/next"));
    CHECK(download_may_follow(&proxied, "https://example.org/next"));
    CHECK(!download_may_follow(&proxied, "https://127.0.0.1/next"));
    CHECK(!download_may_follow(&proxied, "https://localhost:8443/next"));
    CHECK(!download_may_follow(&proxied, "https://[::1]/next"));
    CHECK(!download_may_follow(&proxied, "http://example.org/next"));
}

int main(void) {
    an_origin_is_the_host_and_port_a_url_names();
    loopback_is_every_name_for_this_machine();
    a_proxied_request_follows_only_https_to_another_machine();
    return check_summary("request_test");
}
