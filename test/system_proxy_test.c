#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "check.h"
#include "download/fetch.h"
#include "environment_support.h"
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
    download_windows_use_system_proxy(name, NULL);
    download_request request = limited_request_for("https://tunnel-target.invalid/file", 5000, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    download_windows_use_system_proxy(NULL, NULL);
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
        download_windows_use_system_proxy(name, NULL);
        download_request request = limited_request_for(url, 5000, 16);
        download_answer answer = empty_answer();
        download_fetch_into_memory(&request, &answer);
        download_windows_use_system_proxy(NULL, NULL);
        CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == 5);
        CHECK(http_fixture_connections(proxy) == 0);
        download_answer_release(&answer);
        free(http_fixture_stop(proxy));
        free(http_fixture_stop(server));
        http_fixture_free(proxy);
        http_fixture_free(server);
    }
}

static void name_system_proxy(const http_fixture *proxy, wchar_t *name, size_t capacity) {
    _snwprintf(name, capacity, L"127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    name[capacity - 1] = 0;
}

/** Fetches `url` through `proxy`, named by the request or standing in for the system's; the proxy's log, freed. */
static char *fetch_asked_to_sign_in(const char *url, int named, const char *user, download_outcome *outcome) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_WANTS_SIGN_IN, NULL);
    wchar_t system_name[64];
    char proxy_url[64];
    name_system_proxy(proxy, system_name, sizeof system_name / sizeof system_name[0]);
    snprintf(proxy_url, sizeof proxy_url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    download_request request = limited_request_for(url, 10000, 16);
    request.proxy = named ? proxy_url : NULL;
    request.proxy_user = user;
    request.proxy_password = user;
    download_windows_use_system_proxy(named ? NULL : system_name, NULL);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    download_windows_use_system_proxy(NULL, NULL);
    *outcome = answer.outcome;
    download_answer_release(&answer);
    char *log = http_fixture_stop(proxy);
    http_fixture_free(proxy);
    return log;
}

static void expect_sign_in(const char *what, char *log, int expected) {
    int signed_in = log != NULL && strstr(log, "uthorization:") != NULL;
    if (log == NULL || signed_in != expected) {
        fprintf(stderr, "%s should %sbe handed the Windows sign-in: %s\n", what, expected ? "" : "not ",
                log == NULL ? "(no log)" : log);
        check_failures++;
    }
    free(log);
}

#define TUNNELLED_URL "https://tunnel-target.invalid/file"

/** The system's own proxy may sign the Windows user in, as a corporate one asks; one a request names never does. */
static void only_the_systems_own_proxy_is_handed_the_windows_sign_in(void) {
    download_outcome outcome;
    expect_sign_in("a proxy the request names", fetch_asked_to_sign_in(TUNNELLED_URL, 1, NULL, &outcome), 0);
    CHECK(outcome == DOWNLOAD_REFUSED);
    expect_sign_in("the system's own proxy", fetch_asked_to_sign_in(TUNNELLED_URL, 0, NULL, &outcome), 1);
}

static void a_named_proxy_given_credentials_is_handed_those_alone(void) {
    download_outcome outcome;
    char *log = fetch_asked_to_sign_in(TUNNELLED_URL, 1, "user", &outcome);
    CHECK(outcome == DOWNLOAD_REFUSED);
    CHECK(log != NULL && strstr(log, "Proxy-Authorization: Basic ") != NULL && strstr(log, "NTLM") == NULL &&
          strstr(log, "Negotiate") == NULL);
    free(log);
}

/**
 * An origin on the bypass list of the system's proxy counts to WinHTTP as the intranet, which it signs in to unasked.
 * The plain http hook stands in for TLS, under a name no rule reads as this machine.
 */
static char *fetch_origin_past_the_system_proxy(download_outcome *outcome, char *detail) {
    static const http_route route = {"/file", 401, "WWW-Authenticate: NTLM\r\nWWW-Authenticate: Negotiate\r\n", "no", 2,
                                     HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *server = http_fixture_start(&route, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return NULL;
    }
    char url[128];
    url_of(url, sizeof url, "intranet.invalid", http_fixture_port(server), "/file");
    download_request request = limited_request_for(url, 5000, 16);
    download_answer answer = empty_answer();
    download_allow_plain_http(1);
    download_windows_use_system_proxy(L"127.0.0.1:9", L"intranet.invalid");
    download_windows_resolve_as(L"127.0.0.1");
    download_fetch_into_memory(&request, &answer);
    download_windows_resolve_as(NULL);
    download_windows_use_system_proxy(NULL, NULL);
    download_allow_plain_http(0);
    *outcome = answer.outcome;
    if (detail != NULL) {
        snprintf(detail, DOWNLOAD_DETAIL_SIZE, "%s", answer.detail);
    }
    download_answer_release(&answer);
    char *log = http_fixture_stop(server);
    http_fixture_free(server);
    return log;
}

static void an_origin_past_the_system_proxy_is_never_handed_the_windows_sign_in(void) {
    download_outcome outcome;
    expect_sign_in("an origin", fetch_origin_past_the_system_proxy(&outcome, NULL), 0);
    CHECK(outcome == DOWNLOAD_STATUS);
}

/** Where Windows does not take the policy that signs in to a proxy alone, nothing is signed in to at all. */
static void a_windows_without_the_proxy_only_policy_signs_in_to_nothing(void) {
    download_outcome outcome;
    download_windows_refuse_sign_in_options(1);
    expect_sign_in("an origin on an older Windows", fetch_origin_past_the_system_proxy(&outcome, NULL), 0);
    CHECK(outcome == DOWNLOAD_STATUS);
    download_windows_refuse_sign_in_options(1);
    expect_sign_in("the system's proxy on an older Windows", fetch_asked_to_sign_in(TUNNELLED_URL, 0, NULL, &outcome), 0);
    CHECK(outcome == DOWNLOAD_REFUSED);
    download_windows_refuse_sign_in_options(2);
    char detail[DOWNLOAD_DETAIL_SIZE] = "";
    char *log = fetch_origin_past_the_system_proxy(&outcome, detail);
    CHECK(outcome == DOWNLOAD_REFUSED && log != NULL && log[0] == '\0');
    CHECK(strstr(detail, "was not sent") != NULL && strstr(detail, "sign-in") != NULL && strstr(detail, "error 0") == NULL);
    free(log);
    download_windows_refuse_sign_in_options(0);
}

/**
 * To this machine's own private address, on a port nothing listens at, so nothing leaves it and no firewall is asked: only
 * the proxy could answer.
 */
static void a_listed_private_address_is_never_reached_through_the_system_proxy(void) {
    char address[64];
    char url[128];
    if (!http_fixture_private_address(address, sizeof address)) {
        fprintf(stderr, "this machine has no private address: the system proxy is not tried for one\n");
        return;
    }
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    wchar_t name[64];
    name_system_proxy(proxy, name, sizeof name / sizeof name[0]);
    url_of(url, sizeof url, address, 9, "/file");
    download_request request = limited_request_for(url, 4000, 16);
    request.user_listed = 1;
    download_answer answer = empty_answer();
    download_windows_use_system_proxy(name, NULL);
    download_fetch_into_memory(&request, &answer);
    download_windows_use_system_proxy(NULL, NULL);
    CHECK(answer.outcome != DOWNLOAD_RECEIVED && answer.outcome != DOWNLOAD_STATUS);
    CHECK(strstr(answer.detail, "is not a usable url") == NULL);
    CHECK(http_fixture_connections(proxy) == 0);
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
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

/** Fetches `url` with `proxy` standing in for the system's; how many connections it saw. */
static unsigned connections_to_the_system_proxy(const char *url, const wchar_t *bypass, char *detail) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    wchar_t name[64];
    name_system_proxy(proxy, name, sizeof name / sizeof name[0]);
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    download_answer answer = empty_answer();
    download_windows_use_system_proxy(name, bypass);
    download_fetch_into_memory(&request, &answer);
    download_windows_use_system_proxy(NULL, NULL);
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
    snprintf(detail, DOWNLOAD_DETAIL_SIZE, "%s", answer.detail);
    download_answer_release(&answer);
    unsigned connections = http_fixture_connections(proxy);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
    return connections;
}

static void the_variables_win_over_the_system_proxy(void) {
    char detail[DOWNLOAD_DETAIL_SIZE];
    http_fixture *other = http_fixture_start_proxy(HTTP_PROXY_WANTS_SIGN_IN, NULL);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(other));
    set_variable("HTTPS_PROXY", "");
    CHECK(connections_to_the_system_proxy(TUNNELLED_URL, NULL, detail) > 0);
    set_variable("NO_PROXY", "target.invalid");
    CHECK(connections_to_the_system_proxy("https://" NAME_NEVER_ASKED("target.invalid") "/", NULL, detail) == 0);
    set_variable("NO_PROXY", NULL);
    set_variable("HTTPS_PROXY", "no proxy");
    CHECK(connections_to_the_system_proxy(TUNNELLED_URL, NULL, detail) == 0);
    CHECK(strstr(detail, "HTTPS_PROXY") != NULL && strstr(detail, "was not sent") != NULL);
    set_variable("HTTPS_PROXY", url);
    CHECK(connections_to_the_system_proxy(TUNNELLED_URL, NULL, detail) == 0 && http_fixture_connections(other) > 0);
    CHECK(strstr(detail, "HTTPS_PROXY") != NULL && strstr(detail, "407") != NULL);
    set_variable("HTTPS_PROXY", NULL);
    expect_sign_in("a proxy a variable names", http_fixture_stop(other), 0);
    http_fixture_free(other);
}

static void this_machine_is_never_reached_through_the_system_proxy(void) {
    char detail[DOWNLOAD_DETAIL_SIZE];
    CHECK(connections_to_the_system_proxy("https://127.0.0.1:9/file", L"<-loopback>", detail) == 0);
    CHECK(connections_to_the_system_proxy("https://localhost:9/file", L"<-loopback>", detail) == 0);
}

int main(void) {
    clear_proxy_environment();
    a_plain_http_request_never_goes_through_the_system_proxy();
    a_plain_http_server_is_never_handed_the_windows_sign_in();
    a_listed_private_address_is_never_reached_through_the_system_proxy();
    only_the_systems_own_proxy_is_handed_the_windows_sign_in();
    a_named_proxy_given_credentials_is_handed_those_alone();
    an_origin_past_the_system_proxy_is_never_handed_the_windows_sign_in();
    a_windows_without_the_proxy_only_policy_signs_in_to_nothing();
    a_system_proxy_refusing_the_tunnel_is_a_refusal_not_the_target_status();
    the_variables_win_over_the_system_proxy();
    this_machine_is_never_reached_through_the_system_proxy();
    return check_summary("system_proxy_test");
}
