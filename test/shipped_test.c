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

#define BODY "hello"

/**
 * @file
 * The library as it ships, no test hook compiled in: plain http reaches `localhost`, `127.0.0.1` and `[::1]`, spelled
 * so and no other way, straight and never through a proxy, and every other plain http url is refused unsent.
 */

static const http_route file_route = {"/file", 200, NULL, BODY, sizeof BODY - 1, HTTP_ROUTE_BODY_LENGTH,
                                      NULL, NULL, 0, 0, NULL, NULL};

static http_route redirect_to(const char *path, const char *location_header) {
    http_route route = {path, 302, location_header, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    return route;
}

static download_answer fetch(const char *url) {
    download_request request = limited_request_for(url, 5000, 64);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    return answer;
}

static void expect_refused(const char *url) {
    download_answer answer = fetch(url);
    if (answer.outcome != DOWNLOAD_REFUSED || answer.bytes != 0) {
        fprintf(stderr, "%s should be refused, but answered outcome %d\n", url, (int)answer.outcome);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void expect_received(const char *url) {
    download_answer answer = fetch(url);
    if (answer.outcome != DOWNLOAD_RECEIVED || answer.bytes != sizeof BODY - 1) {
        fprintf(stderr, "%s should be received, but answered outcome %d: %s\n", url, (int)answer.outcome, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void expect_log(http_fixture *server, const char *what, const char *needle, size_t times) {
    char *log = http_fixture_stop(server);
    size_t found = log == NULL ? 0 : occurrences(log, needle);
    if (log == NULL || found != times) {
        fprintf(stderr, "%s: \"%s\" was received %u times, not %u:\n%s\n", what, needle, (unsigned)found,
                (unsigned)times, log == NULL ? "" : log);
        check_failures++;
    }
    free(log);
    http_fixture_free(server);
}

static void plain_http_reaches_the_three_loopback_hosts(void) {
    http_fixture *server = http_fixture_start(&file_route, 1);
    http_fixture *six = http_fixture_start_ipv6(&file_route, 1);
    char url[128];
    CHECK(download_plain_http_is_allowed() == 0);
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file");
    expect_received(url);
    url_of(url, sizeof url, "LocalHost", http_fixture_port(server), "/file");
    expect_received(url);
    expect_log(server, "the loopback server", "GET /file ", 2);
    if (six != NULL) {
        url_of(url, sizeof url, "[::1]", http_fixture_port(six), "/file");
        expect_received(url);
        url_of(url, sizeof url, "[0:0:0:0:0:0:0:1]", http_fixture_port(six), "/file");
        expect_received(url);
        expect_log(six, "the IPv6 loopback server", "GET /file ", 2);
    }
}

static void loopback_written_any_other_way_is_refused_unsent(void) {
    static const char *const hosts[] = {
        "127.1", "127.0.1", "0x7f000001", "0x7f.0.0.1", "2130706433", "0177.0.0.1", "127.0.0.01", "127.0.0.2",
        "0.0.0.0", "0", "127.0.0.1.", "localhost.", "api.localhost", "localhost.example.org", "127.0.0.1.example.org",
        "[::]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[::1%251]", "user@127.0.0.1",
        "user:secret@localhost", "example.org@127.0.0.1", "127.0.0.1@example.org", "%6cocalhost", "localhost%2eexample.org",
        "127.0.0.1\\@example.org", "\xEF\xBD\x8Cocalhost", "example.org"};
    http_fixture *server = http_fixture_start(&file_route, 1);
    char url[192];
    for (size_t index = 0; index < sizeof hosts / sizeof hosts[0]; index++) {
        url_of(url, sizeof url, hosts[index], http_fixture_port(server), "/file");
        expect_refused(url);
    }
    expect_refused("ftp://127.0.0.1/file");
    expect_refused("file:///etc/passwd");
    CHECK(http_fixture_connections(server) == 0);
    expect_log(server, "a server on every loopback spelling's port", "GET ", 0);
}

static void a_plain_http_redirect_stays_on_the_loopback_hosts(void) {
    http_fixture *target = http_fixture_start(&file_route, 1);
    char locations[4][160];
    const char *hosts[4] = {"localhost", "127.0.0.2", "0.0.0.0", "localhost."};
    const char *paths[4] = {"/to-localhost", "/to-another", "/to-any", "/to-dotted"};
    http_route routes[4];
    for (size_t index = 0; index < 4; index++) {
        snprintf(locations[index], sizeof locations[index], "Location: http://%s:%u/file\r\n", hosts[index],
                 (unsigned)http_fixture_port(target));
        routes[index] = redirect_to(paths[index], locations[index]);
    }
    http_fixture *server = http_fixture_start(routes, 4);
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), paths[0]);
    expect_received(url);
    for (size_t index = 1; index < 4; index++) {
        url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), paths[index]);
        expect_refused(url);
    }
    expect_log(server, "the redirecting server", "GET /to-", 4);
    expect_log(target, "the redirect's target", "GET /file ", 1);
}

/** Refused without the caller's word, whether or not a machine stands there: nothing here is ever sent. */
static void plain_http_to_the_private_network_is_refused_unless_listed(void) {
    expect_refused("http://192.168.1.5:9/file");
    expect_refused("http://10.0.0.1:9/file");
    expect_refused("http://[fd00::1]:9/file");
    download_request request = limited_request_for("http://nas.local/file", 5000, 64);
    download_answer answer = empty_answer();
    request.user_listed = 1;
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && !answer.host_unresolved && strstr(answer.fix, "write the address") != NULL);
    download_answer_release(&answer);
}

static void expect_no_secret(const char *url, const char *proxy, download_outcome outcome) {
    download_request request = limited_request_for(url, 5000, 2);
    download_answer answer = empty_answer();
    request.proxy = proxy;
    download_fetch_into_memory(&request, &answer);
    if (answer.outcome != outcome || answer.detail[0] == 0 || strstr(answer.detail, "SECRET") != NULL) {
        fprintf(stderr, "%s answered outcome %d telling: %s\n", url, (int)answer.outcome, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void no_detail_tells_a_urls_user_part_query_or_fragment(void) {
    http_route away = redirect_to("/away?key=SECRET", "Location: http://user:SECRET@127.0.0.1/?key=SECRET\r\n");
    http_route large = file_route;
    large.path = "/file?key=SECRET";
    http_route routes[] = {away, large};
    http_fixture *server = http_fixture_start(routes, 2);
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/away?key=SECRET");
    expect_no_secret(url, NULL, DOWNLOAD_REFUSED);
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/file?key=SECRET");
    expect_no_secret(url, NULL, DOWNLOAD_TOO_LARGE);
    free(http_fixture_stop(server));
    http_fixture_free(server);
    expect_no_secret("http://user:SECRET@127.0.0.1/", NULL, DOWNLOAD_REFUSED);
    expect_no_secret("https://user:SECRET@127.0.0.1/", "http://user:SECRET@127.0.0.1:1", DOWNLOAD_REFUSED);
    expect_no_secret("https://127.0.0.1:0/?key=SECRET", NULL, DOWNLOAD_REFUSED);
}

#if !defined(_WIN32)
static void name_the_proxy(const char *value) {
    static const char *const names[] = {"http_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY"};
    for (size_t index = 0; index < sizeof names / sizeof names[0]; index++) {
        if (value == NULL) {
            unsetenv(names[index]);
        } else {
            setenv(names[index], value, 1);
        }
    }
}

/** A proxy would carry the request, its key included, further than the url says, in clear text. */
static void expect_past_the_environments_proxy(const char *address) {
    http_fixture *server = http_fixture_start_on(address, &file_route, 1);
    CHECK(server != NULL);
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    char proxy_url[64];
    char url[128];
    snprintf(proxy_url, sizeof proxy_url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    url_of(url, sizeof url, address, http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, 5000, 64);
    download_answer answer = empty_answer();
    request.user_listed = 1;
    name_the_proxy(proxy_url);
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    download_answer_release(&answer);
    name_the_proxy(NULL);
    CHECK(http_fixture_connections(proxy) == 0);
    expect_log(proxy, "the environment's proxy", "http://", 0);
    expect_log(server, address, "GET /file ", 1);
}

static void plain_http_never_goes_through_the_environments_proxy(void) {
    char address[64];
    expect_past_the_environments_proxy("127.0.0.1");
    if (http_fixture_private_address(address, sizeof address)) {
        expect_past_the_environments_proxy(address);
    } else {
        fprintf(stderr, "this machine has no private address: only loopback is sent past the proxy here\n");
    }
}
#endif

int main(void) {
    plain_http_reaches_the_three_loopback_hosts();
    loopback_written_any_other_way_is_refused_unsent();
    a_plain_http_redirect_stays_on_the_loopback_hosts();
    plain_http_to_the_private_network_is_refused_unless_listed();
    no_detail_tells_a_urls_user_part_query_or_fragment();
#if !defined(_WIN32)
    plain_http_never_goes_through_the_environments_proxy();
#endif
    return check_summary("shipped_test");
}
