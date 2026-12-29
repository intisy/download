#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "allocation_failure.h"
#include "check.h"
#include "download/fetch.h"
#include "environment_support.h"
#include "hooks.h"
#include "http_fixture.h"
#include "proxy.h"
#include "request_support.h"

/**
 * @file
 * The proxy variables, one table for every system. PORT in a value stands for the port of a proxy fixture that refuses
 * every tunnel, so what it logged tells what it was asked and with which credentials. The targets are names no resolver
 * knows and addresses nobody has, so a request that went past the proxy reaches nothing; TARGET_ITSELF is for a request
 * that is to go past it, since no DNS server is asked for that name.
 */

#define TARGET "https://target.invalid/file"
#define TARGET_ITSELF "https://" NAME_NEVER_ASKED("target.invalid") "/file"
#define PROXY "http://127.0.0.1:PORT"
#define SECRET "s3cret-of-the-proxy"
#define SECRET_IN_BASE64 "dXNlcjpzM2NyZXQtb2YtdGhlLXByb3h5"
#define VARIABLE_LIMIT 3
#define ADDRESS_CONNECT_MILLISECONDS 500u
#define ATTEMPT_LIMIT 200u
#define NAME_CONNECT_MILLISECONDS 5000u

typedef enum expectation {
    THROUGH_THE_PROXY,
    PAST_THE_PROXY,
    REFUSED_UNSENT
} expectation;

typedef struct variable {
    const char *name;
    const char *value;
} variable;

/** `told` is what the proxy's log holds of a request sent through it, or what the detail of a refused one names. */
typedef struct proxy_case {
    const char *name;
    variable variables[VARIABLE_LIMIT];
    const char *url;
    expectation expected;
    const char *told;
} proxy_case;

static const proxy_case cases[] = {
    {"HTTPS_PROXY", {{"HTTPS_PROXY", PROXY}}, TARGET, THROUGH_THE_PROXY, "CONNECT target.invalid:443 "},
    {"https_proxy", {{"https_proxy", PROXY}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"ALL_PROXY", {{"ALL_PROXY", PROXY}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"all_proxy", {{"all_proxy", PROXY}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"HTTPS_PROXY before ALL_PROXY", {{"HTTPS_PROXY", PROXY}, {"ALL_PROXY", "no proxy"}}, TARGET, THROUGH_THE_PROXY,
     NULL},
    {"HTTP_PROXY is for plain http", {{"HTTP_PROXY", PROXY}, {"http_proxy", PROXY}}, TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"an empty variable is as one not set", {{"HTTPS_PROXY", ""}}, TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"an empty HTTPS_PROXY leaves ALL_PROXY", {{"HTTPS_PROXY", ""}, {"ALL_PROXY", PROXY}}, TARGET, THROUGH_THE_PROXY,
     NULL},
#if !defined(_WIN32)
    {"lower case before upper", {{"https_proxy", PROXY}, {"HTTPS_PROXY", "no proxy"}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"an empty lower case leaves the upper", {{"https_proxy", ""}, {"HTTPS_PROXY", PROXY}}, TARGET, THROUGH_THE_PROXY,
     NULL},
    {"no_proxy before NO_PROXY", {{"HTTPS_PROXY", PROXY}, {"no_proxy", "other.invalid"}, {"NO_PROXY", "*"}}, TARGET,
     THROUGH_THE_PROXY, NULL},
#endif

    {"no scheme", {{"HTTPS_PROXY", "127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"a scheme in capitals and a slash", {{"HTTPS_PROXY", "HTTP://127.0.0.1:PORT/"}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"credentials", {{"HTTPS_PROXY", "http://user:" SECRET "@127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY,
     "Proxy-Authorization: Basic " SECRET_IN_BASE64 "\r\n"},
    {"credentials and no scheme", {{"HTTPS_PROXY", "user:" SECRET "@127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY,
     "Proxy-Authorization: Basic " SECRET_IN_BASE64 "\r\n"},
    {"encoded credentials", {{"HTTPS_PROXY", "http://u%40x:p%3A%2f%25@127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY,
     "Proxy-Authorization: Basic dUB4OnA6LyU=\r\n"},
    {"a percent that encodes nothing", {{"HTTPS_PROXY", "http://user:5%zz%4@127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY,
     "Proxy-Authorization: Basic dXNlcjo1JXp6JTQ=\r\n"},
    {"a user alone", {{"HTTPS_PROXY", "http://user@127.0.0.1:PORT"}}, TARGET, THROUGH_THE_PROXY,
     "Proxy-Authorization: Basic dXNlcjo=\r\n"},

    {"no address", {{"HTTPS_PROXY", "no " SECRET}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a scheme no proxy has", {{"ALL_PROXY", "ftp://user:" SECRET "@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "ALL_PROXY"},
    {"no host", {{"HTTPS_PROXY", "http://user:" SECRET "@"}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a port that is none", {{"HTTPS_PROXY", "http://127.0.0.1:99999"}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"an empty port", {{"HTTPS_PROXY", "http://127.0.0.1:"}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a list, as WinHTTP reads one", {{"HTTPS_PROXY", "http=127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"an @ in the password", {{"HTTPS_PROXY", "http://user:@" SECRET "@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "HTTPS_PROXY"},
    {"a / in the password", {{"HTTPS_PROXY", "http://user:12/" SECRET "@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "HTTPS_PROXY"},
    {"a line break in the password", {{"HTTPS_PROXY", "http://user:" SECRET "%0d%0a@127.0.0.1:PORT"}}, TARGET,
     REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a colon in the user", {{"HTTPS_PROXY", "http://us%3Aer:" SECRET "@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "HTTPS_PROXY"},
    {"where a cloud hands out credentials", {{"HTTPS_PROXY", "http://169.254.169.254:80"}}, TARGET, REFUSED_UNSENT,
     "HTTPS_PROXY"},
#if defined(_WIN32)
    {"a proxy WinHTTP cannot speak to", {{"ALL_PROXY", "socks5h://user:" SECRET "@127.0.0.1:PORT"}}, TARGET,
     REFUSED_UNSENT, "ALL_PROXY"},
    {"a proxy WinHTTP cannot speak to, whose password is no UTF-8",
     {{"ALL_PROXY", "socks5://user:" SECRET "%E9@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "ALL_PROXY names a socks5 proxy"},
    {"a proxy behind TLS", {{"HTTPS_PROXY", "https://127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a password that is no UTF-8", {{"HTTPS_PROXY", "http://user:" SECRET "%E9@127.0.0.1:PORT"}}, TARGET,
     REFUSED_UNSENT, "HTTPS_PROXY"},
    {"a user that is no UTF-8", {{"HTTPS_PROXY", "http://us%E9r:" SECRET "@127.0.0.1:PORT"}}, TARGET, REFUSED_UNSENT,
     "HTTPS_PROXY"},
#endif

    {"NO_PROXY *", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "*"}}, TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"* in a list is a name", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "a.invalid,*"}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"an empty NO_PROXY", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", ""}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"NO_PROXY before a value that is none", {{"HTTPS_PROXY", "no proxy"}, {"NO_PROXY", "target.invalid"}}, TARGET_ITSELF,
     PAST_THE_PROXY, NULL},
    {"the host itself", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "a.invalid, " NAME_NEVER_ASKED("Target.INVALID")}},
     TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"a domain above the host", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "target.invalid"}}, TARGET_ITSELF,
     PAST_THE_PROXY, NULL},
    {"a leading dot", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", ".target.invalid"}}, TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"trailing dots", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "target.invalid."}}, TARGET_ITSELF, PAST_THE_PROXY, NULL},
    {"the end of another name", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "get.invalid"}}, TARGET, THROUGH_THE_PROXY, NULL},
    {"a name below the host", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "www.target.invalid"}}, TARGET, THROUGH_THE_PROXY,
     NULL},
    {"any port of the host", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "target.invalid"}},
     "https://" NAME_NEVER_ASKED("target.invalid") ":8443/", PAST_THE_PROXY, NULL},
    {"an entry with a port", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "target.invalid:443"}}, TARGET, THROUGH_THE_PROXY,
     NULL},
    {"an address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "240.0.0.1"}}, "https://240.0.0.1/", PAST_THE_PROXY, NULL},
    {"another address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "240.0.0.2"}}, "https://240.0.0.1/", THROUGH_THE_PROXY,
     "CONNECT 240.0.0.1:443 "},
    {"the end of an address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "0.0.1"}}, "https://240.0.0.1/", THROUGH_THE_PROXY,
     NULL},
    {"a network", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "240.7.0.0/12"}}, "https://240.1.2.3/", PAST_THE_PROXY, NULL},
    {"another network", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "240.16.0.0/12"}}, "https://240.1.2.3/",
     THROUGH_THE_PROXY, NULL},
    {"every address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "0.0.0.0/0"}}, "https://240.1.2.3/", PAST_THE_PROXY, NULL},
    {"a network of too many bits", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "240.1.2.3/33,240.1.2.3/x"}},
     "https://240.1.2.3/", THROUGH_THE_PROXY, NULL},
    {"an IPv6 address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "2001:DB8:0::1"}}, "https://[2001:db8::1]/",
     PAST_THE_PROXY, NULL},
    {"an IPv6 network", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "2001:db8:ff::/41"}}, "https://[2001:db8:80::1]/",
     PAST_THE_PROXY, NULL},
    {"another IPv6 network", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "2001:db8:ff::/41"}}, "https://[2001:db8:7f::1]/",
     THROUGH_THE_PROXY, NULL},

    {"loopback by address", {{"HTTPS_PROXY", PROXY}, {"NO_PROXY", "other.invalid"}}, "https://127.0.0.1:9/",
     PAST_THE_PROXY, NULL},
    {"loopback by name", {{"ALL_PROXY", PROXY}}, "https://localhost:9/", PAST_THE_PROXY, NULL},
    {"loopback in IPv6", {{"ALL_PROXY", PROXY}}, "https://[::1]:9/", PAST_THE_PROXY, NULL},
    {"loopback and a value that is none", {{"HTTPS_PROXY", "no proxy"}}, "https://127.0.0.1:9/", PAST_THE_PROXY, NULL},
};

/** Sets `name` to `value` with the port of `proxy` for PORT. */
static void name_the_proxy(const char *name, const char *value, const http_fixture *proxy) {
    char filled[200];
    const char *port = strstr(value, "PORT");
    if (port == NULL) {
        set_variable(name, value);
        return;
    }
    snprintf(filled, sizeof filled, "%.*s%u%s", (int)(port - value), value, (unsigned)http_fixture_port(proxy),
             port + strlen("PORT"));
    set_variable(name, filled);
}

static int tells_a_secret(const download_answer *answer) {
    return strstr(answer->detail, SECRET) != NULL || strstr(answer->detail, SECRET_IN_BASE64) != NULL;
}

/** Whether `answer` and what the proxy saw are what the case expects. */
static int is_as_expected(const proxy_case *one, const download_answer *answer, unsigned connections, const char *log) {
    int told_by_log = one->told == NULL || (log != NULL && strstr(log, one->told) != NULL);
    switch (one->expected) {
    case THROUGH_THE_PROXY:
        return connections > 0 && told_by_log && answer->outcome == DOWNLOAD_REFUSED && !answer->host_unresolved;
    case PAST_THE_PROXY:
        return connections == 0 && strstr(answer->detail, "PROXY") == NULL;
    default:
        return connections == 0 && answer->outcome == DOWNLOAD_REFUSED && !answer->host_unresolved &&
               strstr(answer->detail, one->told) != NULL && strstr(answer->detail, "was not sent") != NULL &&
               answer->fix != NULL && strstr(answer->fix, "http://host:port") != NULL;
    }
}

static void run_case(const proxy_case *one) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    CHECK(proxy != NULL);
    if (proxy == NULL) {
        return;
    }
    clear_proxy_environment();
    for (size_t index = 0; index < VARIABLE_LIMIT && one->variables[index].name != NULL; index++) {
        name_the_proxy(one->variables[index].name, one->variables[index].value, proxy);
    }
    download_request request = limited_request_for(one->url, NOT_TIMED_MILLISECONDS, 16);
    request.connect_milliseconds = one->expected == PAST_THE_PROXY ? ADDRESS_CONNECT_MILLISECONDS : 0;
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    download_fetch_into_memory(&request, &answer);
    uint64_t left = download_released_with_text();
    download_watch_for(NULL);
    clear_proxy_environment();
    unsigned connections = http_fixture_connections(proxy);
    char *log = http_fixture_stop(proxy);
    if (!is_as_expected(one, &answer, connections, log) || tells_a_secret(&answer) || left != 0) {
        fprintf(stderr, "%s: outcome %d, %u connections, %llu blocks freed with the password: %s\n%s\n", one->name,
                (int)answer.outcome, connections, (unsigned long long)left, answer.detail, log == NULL ? "" : log);
        check_failures++;
    }
    download_answer_release(&answer);
    free(log);
    http_fixture_free(proxy);
}

#if !defined(_WIN32)
/**
 * The greeting a SOCKS5 proxy hears: the version, a count and the ways to sign in the client offers. The fixture never
 * answers it, so the fetch ends by its connect deadline.
 */
static void expect_socks_greeting(const char *value, const char *greeting, size_t greeting_length) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_KEEPS_SILENT, NULL);
    name_the_proxy("ALL_PROXY", value, proxy);
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    request.connect_milliseconds = ADDRESS_CONNECT_MILLISECONDS;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    clear_proxy_environment();
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && !answer.host_unresolved && !tells_a_secret(&answer));
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    size_t length;
    const unsigned char *heard = http_fixture_tunnel_bytes(proxy, &length);
    if (length != greeting_length || memcmp(heard, greeting, length) != 0) {
        fprintf(stderr, "a SOCKS5 proxy heard %u bytes, offering %u ways to sign in:", (unsigned)length,
                length > 1 ? (unsigned)heard[1] : 0);
        for (size_t index = 2; index < length; index++) {
            fprintf(stderr, " %u", (unsigned)heard[index]);
        }
        fprintf(stderr, "\n");
        check_failures++;
    }
    http_fixture_free(proxy);
}

/** 0 is no sign-in and 2 the user and password; 1 would be the user's own Kerberos sign-in. */
static void a_socks_proxy_is_offered_no_sign_in_but_the_one_given(void) {
    expect_socks_greeting("socks5h://user:" SECRET "@127.0.0.1:PORT", "\5\2\0\2", 4);
    expect_socks_greeting("socks5h://127.0.0.1:PORT", "\5\1\0", 3);
}

static download_answer fetch_with_libcurl_7_54(const char *proxy) {
    set_variable("DOWNLOAD_FAKE_CURL_VERSION", "7.54.0");
    set_variable("ALL_PROXY", proxy);
    download_curl_use_library(DOWNLOAD_FAKE_CURL);
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    download_curl_use_library(NULL);
    set_variable("DOWNLOAD_FAKE_CURL_VERSION", NULL);
    clear_proxy_environment();
    return answer;
}

/** libcurl 7.54 offers a SOCKS5 proxy the user's own sign-in and has no option to keep it from that. */
static void a_libcurl_that_offers_the_users_sign_in_reaches_no_socks5_proxy(void) {
    static const char *const refused[] = {"socks5://user:" SECRET "@proxy.invalid", "socks5h://proxy.invalid"};
    static const char *const taken[] = {"http://proxy.invalid:80", "https://proxy.invalid", "socks4://proxy.invalid",
                                        "socks4a://proxy.invalid"};
    for (size_t index = 0; index < sizeof refused / sizeof refused[0]; index++) {
        download_answer answer = fetch_with_libcurl_7_54(refused[index]);
        CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "ALL_PROXY") != NULL);
        CHECK(strstr(answer.detail, "was not sent") != NULL && !tells_a_secret(&answer));
        CHECK(answer.fix != NULL && strstr(answer.fix, "upgrade libcurl to 7.55") != NULL);
        download_answer_release(&answer);
    }
    for (size_t index = 0; index < sizeof taken / sizeof taken[0]; index++) {
        download_answer answer = fetch_with_libcurl_7_54(taken[index]);
        CHECK(answer.outcome == DOWNLOAD_RECEIVED);
        download_answer_release(&answer);
    }
}
#endif

/** Fetches TARGET through a proxy that wants credentials, HTTPS_PROXY naming it as `value` does. */
static void expect_credentials_refused(const char *value, const char *told, const char *fix) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_WANTS_CREDENTIALS, "Basic other");
    name_the_proxy("HTTPS_PROXY", value, proxy);
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    clear_proxy_environment();
    if (answer.outcome != DOWNLOAD_REFUSED || strstr(answer.detail, "HTTPS_PROXY") == NULL ||
        strstr(answer.detail, "407") == NULL || strstr(answer.detail, told) == NULL || tells_a_secret(&answer) ||
        answer.fix == NULL || strstr(answer.fix, fix) == NULL) {
        fprintf(stderr, "a proxy that wants credentials: outcome %d: %s\n%s\n", (int)answer.outcome, answer.detail,
                answer.fix == NULL ? "" : answer.fix);
        check_failures++;
    }
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

static void a_proxy_that_refuses_the_credentials_says_so_and_what_to_do(void) {
    expect_credentials_refused("http://user:" SECRET "@127.0.0.1:PORT", "did not take the user and password", "%40");
    expect_credentials_refused(PROXY, "asks for a user and a password", "http://user:password@host:port");
}

static void expect_port(const char *value, unsigned port) {
    transfer state;
    hop_proxy proxy;
    download_answer answer = empty_answer();
    memset(&state, 0, sizeof state);
    state.answer = &answer;
    set_variable("HTTPS_PROXY", value);
    CHECK(download_choose_proxy(&state, TARGET, &proxy) == (port != 0));
    CHECK(port == 0 || (proxy.way == PROXY_NAMED && proxy.port == port));
    download_release_proxy(&proxy);
    clear_proxy_environment();
}

/** Asked without a connection, since 1080 and 443 may be taken on this machine. */
static void a_proxy_that_names_no_port_has_the_one_libcurl_takes(void) {
    expect_port("http://proxy.invalid", 1080);
    expect_port("proxy.invalid/", 1080);
    expect_port("http://[2001:db8::1]", 1080);
    expect_port("http://[2001:db8::1]:3128", 3128);
    expect_port("http://proxy.invalid:80", 80);
#if !defined(_WIN32)
    expect_port("https://proxy.invalid", 443);
    expect_port("socks5://proxy.invalid", 1080);
#endif
}

#if defined(_WIN32)
static void expect_the_requests_credentials_refused(const char *user, const char *password) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(proxy));
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    request.proxy = url;
    request.proxy_user = user;
    request.proxy_password = password;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    if (answer.outcome != DOWNLOAD_REFUSED || strstr(answer.detail, "not UTF-8") == NULL ||
        strstr(answer.detail, "was not sent") == NULL || tells_a_secret(&answer) || answer.fix == NULL ||
        strstr(answer.fix, "proxy_password") == NULL) {
        fprintf(stderr, "a request's credentials that are no UTF-8: outcome %d: %s\n", (int)answer.outcome,
                answer.detail);
        check_failures++;
    }
    CHECK(http_fixture_connections(proxy) == 0);
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

static void a_requests_credentials_that_are_no_utf_8_are_refused_unsent(void) {
    expect_the_requests_credentials_refused("user", SECRET "\xE9");
    expect_the_requests_credentials_refused("us\xE9r", SECRET);
}
#endif

static void a_proxy_the_request_names_wins_over_every_variable(void) {
    http_fixture *named = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    http_fixture *other = http_fixture_start_proxy(HTTP_PROXY_REFUSES, NULL);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u", (unsigned)http_fixture_port(named));
    name_the_proxy("HTTPS_PROXY", "http://user:" SECRET "@127.0.0.1:PORT", other);
    set_variable("NO_PROXY", "*");
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    request.proxy = url;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    clear_proxy_environment();
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "502") != NULL);
    CHECK(http_fixture_connections(named) > 0 && http_fixture_connections(other) == 0);
    download_answer_release(&answer);
    char *log = http_fixture_stop(named);
    CHECK(log != NULL && strstr(log, "Proxy-Authorization") == NULL);
    free(log);
    free(http_fixture_stop(other));
    http_fixture_free(named);
    http_fixture_free(other);
}

/** A server here whose /away leads to a host only the proxy reaches, which carries every request back to it. */
typedef struct carried_run {
    http_fixture *server;
    http_fixture *proxy;
    char authority[64];
    http_route routes[3];
} carried_run;

#define CARRIED_URL "http://" NAME_NEVER_ASKED("remote.invalid") ":8080/greeting"
#define WHOLE_BODY HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL

static void start_carried_run(carried_run *run) {
    const http_route away = {"/away", 302, "Location: " CARRIED_URL "\r\n", "", 0, WHOLE_BODY};
    const http_route here = {"/here", 302, "Location: /greeting\r\n", "", 0, WHOLE_BODY};
    const http_route greeting = {"/greeting", 200, NULL, "hello", 5, WHOLE_BODY};
    run->routes[0] = away;
    run->routes[1] = here;
    run->routes[2] = greeting;
    run->server = http_fixture_start(run->routes, 3);
    snprintf(run->authority, sizeof run->authority, "127.0.0.1:%u", (unsigned)http_fixture_port(run->server));
    run->proxy = http_fixture_start_proxy(HTTP_PROXY_CARRIES, run->authority);
    name_the_proxy("ALL_PROXY", "http://user:" SECRET "@127.0.0.1:PORT", run->proxy);
}

static void end_carried_run(carried_run *run) {
    clear_proxy_environment();
    free(http_fixture_stop(run->proxy));
    free(http_fixture_stop(run->server));
    http_fixture_free(run->proxy);
    http_fixture_free(run->server);
}

static download_outcome fetch_here(const carried_run *run, const char *path) {
    char url[200];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(run->server), path);
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 16);
    request.connect_milliseconds = NAME_CONNECT_MILLISECONDS;
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    download_outcome outcome = answer.outcome;
    CHECK(!tells_a_secret(&answer));
    download_answer_release(&answer);
    return outcome;
}

/** The plain http hook stands in for TLS: with it a request that is not to this machine may go through ALL_PROXY. */
static void every_hop_is_asked_for_its_own_proxy(void) {
    carried_run run;
    start_carried_run(&run);
    download_allow_plain_http(1);
    CHECK(fetch_here(&run, "/here") == DOWNLOAD_RECEIVED && http_fixture_connections(run.proxy) == 0);
    CHECK(fetch_here(&run, "/away") == DOWNLOAD_RECEIVED && http_fixture_connections(run.proxy) == 1);
    set_variable("NO_PROXY", "remote.invalid");
    CHECK(fetch_here(&run, "/away") != DOWNLOAD_RECEIVED && http_fixture_connections(run.proxy) == 1);
    download_allow_plain_http(0);
    end_carried_run(&run);
}

/** Fetches CARRIED_URL with the attempt-th allocation failing, 0 for none; *made is how many it made. */
static download_outcome fetch_carried_failing_at(uint64_t attempt, uint64_t *made) {
    download_request request = limited_request_for(CARRIED_URL, NOT_TIMED_MILLISECONDS, 16);
    download_answer answer = empty_answer();
    download_watch_for(SECRET);
    download_fail_allocation_at(attempt);
    download_fetch_into_memory(&request, &answer);
    *made = download_allocation_attempts();
    download_fail_allocation_at(0);
    download_outcome outcome = answer.outcome;
    download_answer_release(&answer);
    CHECK(download_released_with_text() == 0);
    download_watch_for(NULL);
    return outcome;
}

/** Never sent past the proxy because memory ran out while it was read, and nothing of the password left behind. */
static void running_out_of_memory_is_said_and_leaves_no_password(void) {
    carried_run run;
    uint64_t clean_run;
    uint64_t made;
    int is_over = 0;
    start_carried_run(&run);
    set_variable("NO_PROXY", "other.invalid");
    download_allow_plain_http(1);
    CHECK(fetch_carried_failing_at(0, &clean_run) == DOWNLOAD_RECEIVED);
    for (uint64_t attempt = 1; !is_over && attempt <= ATTEMPT_LIMIT; attempt++) {
        download_outcome outcome = fetch_carried_failing_at(attempt, &made);
        is_over = ends_failure_loop("a fetch through a variable's proxy", attempt, clean_run, made, outcome);
    }
    CHECK(is_over);
    download_allow_plain_http(0);
    end_carried_run(&run);
}

int main(void) {
    for (size_t index = 0; index < sizeof cases / sizeof cases[0]; index++) {
        run_case(&cases[index]);
    }
#if !defined(_WIN32)
    a_socks_proxy_is_offered_no_sign_in_but_the_one_given();
    a_libcurl_that_offers_the_users_sign_in_reaches_no_socks5_proxy();
#endif
    a_proxy_that_refuses_the_credentials_says_so_and_what_to_do();
    a_proxy_that_names_no_port_has_the_one_libcurl_takes();
    a_proxy_the_request_names_wins_over_every_variable();
#if defined(_WIN32)
    a_requests_credentials_that_are_no_utf_8_are_refused_unsent();
#endif
    every_hop_is_asked_for_its_own_proxy();
    running_out_of_memory_is_said_and_leaves_no_password();
    return check_summary("environment_proxy_test");
}
