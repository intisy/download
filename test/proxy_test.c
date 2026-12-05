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

#define SECRET "token s3cr3t-value"
#define SECRET_PATH "/secret-path-only-the-target-may-see"
#define SECRET_LINE "X-Secret-Line: hidden-header-value"
#define CREDENTIALS "Basic dXNlcjpwYXNz"
#define TARGET_HOST "tunnel-target.invalid"
#define SECRET_KEY "secret-key-only-the-target-may-see"

/**
 * A request through a proxy fixture to a host no resolver knows, so only the proxy can carry it: an answer the proxy
 * did not give, or a host name the client tried to resolve itself, would mean it went around the proxy.
 */
typedef struct tunnel_run {
    http_fixture *proxy;
    download_answer answer;
    char *proxy_log;
} tunnel_run;

static void fetch_through(tunnel_run *run, const char *proxy_user, const char *proxy_password) {
    static const char *const lines[] = {SECRET_LINE, NULL};
    char url[160];
    char proxy[64];
    snprintf(url, sizeof url, "https://%s%s", TARGET_HOST, SECRET_PATH);
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%u", (unsigned)http_fixture_port(run->proxy));
    download_request request = limited_request_for(url, 10000, 4096);
    request.authorization = SECRET;
    static const char *const secret_lines[] = {"X-Api-Key: " SECRET_KEY, NULL};
    request.header_lines = lines;
    request.secret_header_lines = secret_lines;
    request.proxy = proxy;
    request.proxy_user = proxy_user;
    request.proxy_password = proxy_password;
    run->answer = empty_answer();
    download_fetch_into_memory(&request, &run->answer);
    run->proxy_log = http_fixture_stop(run->proxy);
}

static int start_run(tunnel_run *run, http_proxy_mode mode, const char *expected) {
    memset(run, 0, sizeof *run);
    run->proxy = http_fixture_start_proxy(mode, expected);
    CHECK(run->proxy != NULL);
    return run->proxy != NULL;
}

static void end_run(tunnel_run *run) {
    download_answer_release(&run->answer);
    free(run->proxy_log);
    http_fixture_free(run->proxy);
}

/** What the proxy saw holds none of the request: no token, no path, no header line, nothing but TLS records. */
static void expect_the_proxy_saw_only_tls(const tunnel_run *run) {
    size_t length = 0;
    const unsigned char *bytes = http_fixture_tunnel_bytes(run->proxy, &length);
    CHECK(run->proxy_log != NULL && strstr(run->proxy_log, "CONNECT " TARGET_HOST ":443 HTTP/1.1\r\n") != NULL);
    CHECK(!run->answer.host_unresolved);
    CHECK(run->proxy_log != NULL && strstr(run->proxy_log, SECRET) == NULL &&
          strstr(run->proxy_log, "secret-path") == NULL && strstr(run->proxy_log, "hidden-header") == NULL &&
          strstr(run->proxy_log, SECRET_KEY) == NULL);
    CHECK(!http_bytes_contain(bytes, length, SECRET_KEY));
    CHECK(length >= 5 && bytes[0] == 0x16 && bytes[1] == 0x03);
    CHECK(!http_bytes_contain(bytes, length, "s3cr3t") && !http_bytes_contain(bytes, length, "secret-path") &&
          !http_bytes_contain(bytes, length, "hidden-header") && !http_bytes_contain(bytes, length, "HTTP/1.1"));
    if (length >= 2 && bytes[0] != 0x16) {
        fprintf(stderr, "the tunnel began with %02x %02x\n", bytes[0], bytes[1]);
    }
}

static void a_tunnel_carries_tls_the_proxy_cannot_read(void) {
    tunnel_run run;
    if (!start_run(&run, HTTP_PROXY_RECORDS_TUNNEL, NULL)) {
        return;
    }
    fetch_through(&run, NULL, NULL);
    CHECK(run.answer.outcome != DOWNLOAD_RECEIVED && run.answer.outcome != DOWNLOAD_STATUS);
    expect_the_proxy_saw_only_tls(&run);
    end_run(&run);
}

static void a_proxy_refusing_the_tunnel_is_a_refusal_with_no_direct_connection(void) {
    tunnel_run run;
    if (!start_run(&run, HTTP_PROXY_REFUSES, NULL)) {
        return;
    }
    fetch_through(&run, NULL, NULL);
    if (run.answer.outcome != DOWNLOAD_REFUSED || strstr(run.answer.detail, "502") == NULL) {
        fprintf(stderr, "a refused tunnel answered outcome %d status %ld: %s\n", (int)run.answer.outcome,
                run.answer.status, run.answer.detail);
    }
    CHECK(run.answer.outcome == DOWNLOAD_REFUSED && run.answer.status == 0 && !run.answer.host_unresolved);
    CHECK(strstr(run.answer.detail, "refused the tunnel") != NULL && strstr(run.answer.detail, "502") != NULL);
    CHECK(run.proxy_log != NULL && strstr(run.proxy_log, SECRET) == NULL);
    end_run(&run);
}

static void credentials_reach_the_proxy_on_the_connect(void) {
    tunnel_run run;
    if (!start_run(&run, HTTP_PROXY_WANTS_CREDENTIALS, CREDENTIALS)) {
        return;
    }
    fetch_through(&run, "user", "pass");
    CHECK(run.proxy_log != NULL && strstr(run.proxy_log, "Proxy-Authorization: " CREDENTIALS "\r\n") != NULL);
    expect_the_proxy_saw_only_tls(&run);
    end_run(&run);
}

static void a_proxy_wanting_credentials_it_did_not_get_is_a_refusal(void) {
    tunnel_run run;
    if (!start_run(&run, HTTP_PROXY_WANTS_CREDENTIALS, CREDENTIALS)) {
        return;
    }
    fetch_through(&run, "user", "wrong");
    CHECK(run.answer.outcome == DOWNLOAD_REFUSED && strstr(run.answer.detail, "407") != NULL);
    end_run(&run);
}

/** One spelling of a loopback host, through a named proxy, against loopback targets on IPv4 and IPv6. */
static void expect_loopback_refused(const char *host, http_fixture *proxy, http_fixture *target, http_fixture *target6) {
    char url[160];
    char proxy_url[64];
    unsigned short port = target6 != NULL && host[0] == '[' ? http_fixture_port(target6) : http_fixture_port(target);
    snprintf(url, sizeof url, "https://%s:%u/file", host, (unsigned)port);
    snprintf(proxy_url, sizeof proxy_url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    download_request request = limited_request_for(url, 3000, 16);
    request.proxy = proxy_url;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    unsigned direct = http_fixture_connections(target) + (target6 == NULL ? 0 : http_fixture_connections(target6));
    if (answer.outcome != DOWNLOAD_REFUSED || http_fixture_connections(proxy) != 0 || direct != 0) {
        fprintf(stderr, "%s through a proxy: outcome %d, proxy saw %u, target saw %u directly: %s\n", host,
                (int)answer.outcome, http_fixture_connections(proxy), direct, answer.detail);
        check_failures++;
    }
    download_answer_release(&answer);
}

/**
 * WinHTTP would go straight to a loopback host whatever proxy is named, so such a request is refused unsent, however
 * the address is spelled; a numeric host in any but the standard dotted form is refused as no usable host at all.
 */
static void a_proxied_request_to_loopback_is_refused_unsent(void) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_RECORDS_TUNNEL, NULL);
    http_fixture *target = http_fixture_start(NULL, 0);
    http_fixture *target6 = http_fixture_start_ipv6(NULL, 0);
    CHECK(proxy != NULL && target != NULL);
    if (proxy == NULL || target == NULL) {
        return;
    }
    if (target6 == NULL) {
        fprintf(stderr, "no IPv6 loopback here: the IPv6 spellings are checked for their refusal only\n");
    }
    const char *hosts[] = {"127.0.0.1",   "localhost",          "LocalHost",          "localhost.",
                           "127.1.2.3",   "[::1]",              "[0:0:0:0:0:0:0:1]", "[0::1]",
                           "[::0:1]",     "[::]",               "[::ffff:7f00:1]",    "[::ffff:127.0.0.1]",
                           "2130706433",  "0x7f000001",         "0177.0.0.1",         "0",
                           "127.1",
                           "\xEF\xBD\x8C\xEF\xBD\x8F\xEF\xBD\x83\xEF\xBD\x81\xEF\xBD\x8C\xEF\xBD\x88\xEF\xBD\x8F\xEF\xBD\x93"
                           "\xEF\xBD\x94",
                           "\xEF\xBC\x91\xEF\xBC\x92\xEF\xBC\x97\xEF\xBC\x8E\xEF\xBC\x90\xEF\xBC\x8E\xEF\xBC\x90\xEF\xBC\x8E"
                           "\xEF\xBC\x91",
                           ("127\xE3\x80\x82" "0\xE3\x80\x82" "0\xE3\x80\x82" "1")};
    for (size_t index = 0; index < sizeof hosts / sizeof hosts[0]; index++) {
        expect_loopback_refused(hosts[index], proxy, target, target6);
    }
    free(http_fixture_stop(proxy));
    free(http_fixture_stop(target));
    http_fixture_free(proxy);
    http_fixture_free(target);
    if (target6 != NULL) {
        free(http_fixture_stop(target6));
        http_fixture_free(target6);
    }
}

/**
 * WinHTTP reads its proxy setting as a list, where `http=host` names a proxy for http alone, so a proxy host holding
 * anything but a name or an address would let an https request go direct; such a proxy is refused unsent.
 */
static void a_proxy_host_that_is_not_a_name_or_an_address_is_refused_unsent(void) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_RECORDS_TUNNEL, NULL);
    CHECK(proxy != NULL);
    if (proxy == NULL) {
        return;
    }
    const char *forms[] = {"http://http=127.0.0.1:%u", "http://https=127.0.0.1:%u", "http://127.0.0.1;x:%u",
                           "http://a b:%u",            "http://a_b:%u",             "http://[::1:%u",
                           "http://[zz::1]:%u",        "http://0x7f000001:%u"};
    for (size_t index = 0; index < sizeof forms / sizeof forms[0]; index++) {
        char proxy_url[96];
        snprintf(proxy_url, sizeof proxy_url, forms[index], (unsigned)http_fixture_port(proxy));
        download_request request = limited_request_for("https://" TARGET_HOST "/file", 3000, 16);
        request.proxy = proxy_url;
        download_answer answer = empty_answer();
        download_fetch_into_memory(&request, &answer);
        if (answer.outcome != DOWNLOAD_REFUSED || strstr(answer.detail, "is not usable") == NULL ||
            answer.host_unresolved) {
            fprintf(stderr, "proxy %s: outcome %d: %s\n", proxy_url, (int)answer.outcome, answer.detail);
            check_failures++;
        }
        download_answer_release(&answer);
    }
    CHECK(http_fixture_connections(proxy) == 0);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

static void expect_proxy_refused(const char *url, const char *proxy, const char *user, const char *password) {
    download_request request = limited_request_for(url, 5000, 16);
    request.proxy = proxy;
    request.proxy_user = user;
    request.proxy_password = password;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "proxy") != NULL);
    download_answer_release(&answer);
}

static void a_proxy_that_is_not_an_http_host_and_port_is_refused(void) {
    const char *url = "https://" TARGET_HOST "/file";
    expect_proxy_refused(url, "socks5://127.0.0.1:1080", NULL, NULL);
    expect_proxy_refused(url, "http://127.0.0.1", NULL, NULL);
    expect_proxy_refused(url, "http://127.0.0.1:0", NULL, NULL);
    expect_proxy_refused(url, "http://127.0.0.1:8080/path", NULL, NULL);
    expect_proxy_refused(url, "http://user:pass@127.0.0.1:8080", NULL, NULL);
    expect_proxy_refused(url, "http://127.0.0.1:8080", "user", NULL);
    expect_proxy_refused(url, "http://127.0.0.1:8080", "us:er", "pass");
    expect_proxy_refused(url, NULL, "user", "pass");
}

/**
 * libcurl reads NO_PROXY from the environment, and "*" there would send every request around its proxy; a named proxy
 * must hold whatever the environment says, so every test here runs under it.
 */
static void ask_the_environment_to_bypass_every_proxy(void) {
#if !defined(_WIN32)
    setenv("NO_PROXY", "*", 1);
    setenv("no_proxy", "*", 1);
#endif
}

int main(void) {
    ask_the_environment_to_bypass_every_proxy();
    a_tunnel_carries_tls_the_proxy_cannot_read();
    a_proxy_refusing_the_tunnel_is_a_refusal_with_no_direct_connection();
    credentials_reach_the_proxy_on_the_connect();
    a_proxy_wanting_credentials_it_did_not_get_is_a_refusal();
    a_proxy_that_is_not_an_http_host_and_port_is_refused();
    a_proxied_request_to_loopback_is_refused_unsent();
    a_proxy_host_that_is_not_a_name_or_an_address_is_refused_unsent();
    return check_summary("proxy_test");
}
