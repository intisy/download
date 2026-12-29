#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "environment_support.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"

/**
 * @file
 * What an answer says of a proxy that failed: which one, never with its login, who named it and why. PORT in a value
 * stands for the port of the fixture, which is closed again before a case that is not to reach it.
 */

#define TARGET "https://target.invalid/file"
#define SECRET "s3cret-of-the-proxy"
#define LOGIN "user:" SECRET "@"
#define VARIABLE "HTTPS_PROXY"
#define SHORT_CONNECT_MILLISECONDS 700u

typedef struct fault_case {
    const char *name;
    download_proxy_source source;
    const char *value;
    http_proxy_mode mode;
    int is_closed;
    uint64_t fault;
    const char *told;
} fault_case;

static const fault_case cases[] = {
    {"the request's wants a sign-in", DOWNLOAD_PROXY_FROM_REQUEST, "http://127.0.0.1:PORT", HTTP_PROXY_WANTS_CREDENTIALS, 0,
     DOWNLOAD_PROXY_WANTS_SIGN_IN, "http://127.0.0.1:PORT"},
    {"the request's refuses the tunnel", DOWNLOAD_PROXY_FROM_REQUEST, "http://127.0.0.1:PORT", HTTP_PROXY_REFUSES, 0,
     DOWNLOAD_PROXY_REFUSED_TUNNEL, "http://127.0.0.1:PORT"},
    {"the request's is not there", DOWNLOAD_PROXY_FROM_REQUEST, "http://127.0.0.1:PORT", HTTP_PROXY_REFUSES, 1,
     DOWNLOAD_PROXY_NOT_REACHED, "http://127.0.0.1:PORT"},
    {"the request's has a name nobody knows", DOWNLOAD_PROXY_FROM_REQUEST, "http://proxy.invalid:8080",
     HTTP_PROXY_REFUSES, 1, DOWNLOAD_PROXY_NOT_REACHED, "http://proxy.invalid:8080"},
    {"the request's is no address", DOWNLOAD_PROXY_FROM_REQUEST, "http://" LOGIN "127.0.0.1:PORT", HTTP_PROXY_REFUSES,
     0, DOWNLOAD_PROXY_UNUSABLE, ""},
    {"the variable's wants a sign-in", DOWNLOAD_PROXY_FROM_VARIABLE, "http://127.0.0.1:PORT",
     HTTP_PROXY_WANTS_CREDENTIALS, 0, DOWNLOAD_PROXY_WANTS_SIGN_IN, "http://127.0.0.1:PORT"},
    {"the variable's does not take the login", DOWNLOAD_PROXY_FROM_VARIABLE, "http://" LOGIN "127.0.0.1:PORT",
     HTTP_PROXY_WANTS_CREDENTIALS, 0, DOWNLOAD_PROXY_WANTS_SIGN_IN, "http://127.0.0.1:PORT"},
    {"the variable's refuses the tunnel", DOWNLOAD_PROXY_FROM_VARIABLE, LOGIN "127.0.0.1:PORT", HTTP_PROXY_REFUSES, 0,
     DOWNLOAD_PROXY_REFUSED_TUNNEL, "http://127.0.0.1:PORT"},
    {"the variable's is not there", DOWNLOAD_PROXY_FROM_VARIABLE, "http://" LOGIN "127.0.0.1:PORT", HTTP_PROXY_REFUSES,
     1, DOWNLOAD_PROXY_NOT_REACHED, "http://127.0.0.1:PORT"},
    {"the variable's has a name nobody knows", DOWNLOAD_PROXY_FROM_VARIABLE, "http://" LOGIN "proxy.invalid:8080",
     HTTP_PROXY_REFUSES, 1, DOWNLOAD_PROXY_NOT_REACHED, "http://proxy.invalid:8080"},
    {"the variable's is no address", DOWNLOAD_PROXY_FROM_VARIABLE, "no " SECRET, HTTP_PROXY_REFUSES, 0,
     DOWNLOAD_PROXY_UNUSABLE, ""},
#if defined(_WIN32)
    {"the variable's is of a kind Windows cannot speak to", DOWNLOAD_PROXY_FROM_VARIABLE, "socks5h://" LOGIN "127.0.0.1:PORT",
     HTTP_PROXY_REFUSES, 0, DOWNLOAD_PROXY_UNUSABLE, "socks5h://127.0.0.1:PORT"},
    {"the system's wants a sign-in", DOWNLOAD_PROXY_FROM_SYSTEM, "127.0.0.1:PORT", HTTP_PROXY_WANTS_CREDENTIALS, 0,
     DOWNLOAD_PROXY_WANTS_SIGN_IN, "http://127.0.0.1"},
    {"the system's refuses the tunnel", DOWNLOAD_PROXY_FROM_SYSTEM, "127.0.0.1:PORT", HTTP_PROXY_REFUSES, 0,
     DOWNLOAD_PROXY_REFUSED_TUNNEL, "http://127.0.0.1"},
    {"the system's is not there", DOWNLOAD_PROXY_FROM_SYSTEM, "127.0.0.1:PORT", HTTP_PROXY_REFUSES, 1,
     DOWNLOAD_PROXY_NOT_REACHED, "http://127.0.0.1"},
    {"the system's has a name nobody knows", DOWNLOAD_PROXY_FROM_SYSTEM, "proxy.invalid:8080", HTTP_PROXY_REFUSES, 1,
     DOWNLOAD_PROXY_NOT_REACHED, "http://proxy.invalid"},
#else
    {"the variable's speaks SOCKS and takes no login", DOWNLOAD_PROXY_FROM_VARIABLE, "socks5h://" LOGIN "127.0.0.1:PORT",
     HTTP_PROXY_TAKES_NO_SOCKS_SIGN_IN, 0, DOWNLOAD_PROXY_WANTS_SIGN_IN, "socks5h://127.0.0.1:PORT"},
    {"the variable's speaks SOCKS and is not there", DOWNLOAD_PROXY_FROM_VARIABLE, "socks5h://127.0.0.1:PORT",
     HTTP_PROXY_REFUSES, 1, DOWNLOAD_PROXY_NOT_REACHED, "socks5h://127.0.0.1:PORT"},
#endif
};

/** Writes `text` with the number `port` for PORT. */
static void with_port(char *filled, size_t capacity, const char *text, unsigned port) {
    const char *at = strstr(text, "PORT");
    if (at == NULL) {
        snprintf(filled, capacity, "%s", text);
    } else {
        snprintf(filled, capacity, "%.*s%u%s", (int)(at - text), text, port, at + strlen("PORT"));
    }
}

static void name_system_proxy(const char *value) {
#if defined(_WIN32)
    static wchar_t wide[64];
    size_t length = 0;
    for (; value != NULL && value[length] != 0; length++) {
        wide[length] = (wchar_t)value[length];
    }
    wide[length] = 0;
    download_windows_use_system_proxy(value == NULL ? NULL : wide, NULL);
#else
    (void)value;
#endif
}

static download_answer fetch_through(download_proxy_source source, const char *proxy, unsigned connect_milliseconds) {
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    request.connect_milliseconds = connect_milliseconds;
    download_answer answer = empty_answer();
    clear_proxy_environment();
    if (source == DOWNLOAD_PROXY_FROM_REQUEST) {
        request.proxy = proxy;
    } else if (source == DOWNLOAD_PROXY_FROM_VARIABLE) {
        set_variable(VARIABLE, proxy);
    } else {
        name_system_proxy(proxy);
    }
    download_fetch_into_memory(&request, &answer);
    clear_proxy_environment();
    name_system_proxy(NULL);
    return answer;
}

static int is_marked(const download_answer *answer, uint64_t fault, download_proxy_source source, const char *proxy) {
    return answer->proxy_fault == fault && answer->proxy_source == (uint64_t)source &&
           strcmp(answer->proxy_variable, source == DOWNLOAD_PROXY_FROM_VARIABLE ? VARIABLE : "") == 0 &&
           strcmp(answer->proxy, proxy) == 0;
}

static void tell(const char *name, const download_answer *answer) {
    fprintf(stderr, "%s: outcome %d, fault %llu from %llu, variable '%s', proxy '%s', unresolved %d: %s\n", name,
            (int)answer->outcome, (unsigned long long)answer->proxy_fault, (unsigned long long)answer->proxy_source,
            answer->proxy_variable, answer->proxy, answer->host_unresolved, answer->detail);
    check_failures++;
}

static void run_case(const fault_case *one) {
    http_fixture *proxy = http_fixture_start_proxy(one->mode, "Basic bm9ib2R5OnRha2VzIHRoaXM=");
    char value[128];
    char told[64];
    with_port(value, sizeof value, one->value, (unsigned)http_fixture_port(proxy));
    with_port(told, sizeof told, one->told, (unsigned)http_fixture_port(proxy));
    if (one->is_closed) {
        free(http_fixture_stop(proxy));
    }
    download_answer answer = fetch_through(one->source, value, 0);
    if (answer.outcome != DOWNLOAD_REFUSED || answer.host_unresolved || answer.fix == NULL ||
        !is_marked(&answer, one->fault, one->source, told) || strstr(answer.detail, SECRET) != NULL) {
        tell(one->name, &answer);
    }
    download_answer_release(&answer);
    if (!one->is_closed) {
        free(http_fixture_stop(proxy));
    }
    http_fixture_free(proxy);
}

/** A proxy that takes the connection was reached, so what it waits for may be the server. */
static void a_silent_proxy_is_not_told_as_one_not_reached(void) {
    http_fixture *proxy = http_fixture_start_proxy(HTTP_PROXY_KEEPS_SILENT, NULL);
    char value[64];
    with_port(value, sizeof value, "http://127.0.0.1:PORT", (unsigned)http_fixture_port(proxy));
    download_answer answer = fetch_through(DOWNLOAD_PROXY_FROM_VARIABLE, value, SHORT_CONNECT_MILLISECONDS);
    if (answer.outcome != DOWNLOAD_CUT_OFF || answer.cut != DOWNLOAD_CUT_CONNECT || answer.proxy_fault != 0) {
        tell("a silent proxy", &answer);
    }
    download_answer_release(&answer);
    free(http_fixture_stop(proxy));
    http_fixture_free(proxy);
}

#if defined(_WIN32)
/** Windows tries a closed port again for about two seconds, so a shorter limit ends while it still connects. */
static unsigned start_unanswered_port(int *listener, int *waiting) {
    (void)listener;
    (void)waiting;
    http_fixture *closed = http_fixture_start(NULL, 0);
    unsigned port = http_fixture_port(closed);
    free(http_fixture_stop(closed));
    http_fixture_free(closed);
    return port;
}

static void end_unanswered_port(int listener, int waiting) {
    (void)listener;
    (void)waiting;
}
#else
/** A listener whose one place is taken by a connection nobody accepts, so the system answers no further one. */
static unsigned start_unanswered_port(int *listener, int *waiting) {
    struct sockaddr_in address;
    socklen_t length = sizeof address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    *listener = socket(AF_INET, SOCK_STREAM, 0);
    *waiting = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(*listener, (struct sockaddr *)&address, sizeof address) == 0 && listen(*listener, 0) == 0);
    CHECK(getsockname(*listener, (struct sockaddr *)&address, &length) == 0);
    CHECK(connect(*waiting, (struct sockaddr *)&address, sizeof address) == 0);
    return ntohs(address.sin_port);
}

static void end_unanswered_port(int listener, int waiting) {
    close(waiting);
    close(listener);
}
#endif

static void a_proxy_that_does_not_answer_in_time_is_told_as_not_reached(void) {
    int listener = -1;
    int waiting = -1;
    char value[64];
    with_port(value, sizeof value, "http://127.0.0.1:PORT", start_unanswered_port(&listener, &waiting));
    download_answer answer = fetch_through(DOWNLOAD_PROXY_FROM_VARIABLE, value, SHORT_CONNECT_MILLISECONDS);
    end_unanswered_port(listener, waiting);
    if (answer.outcome != DOWNLOAD_CUT_OFF || answer.cut != DOWNLOAD_CUT_CONNECT || strstr(answer.detail, value) == NULL ||
        !is_marked(&answer, DOWNLOAD_PROXY_NOT_REACHED, DOWNLOAD_PROXY_FROM_VARIABLE, value)) {
        tell("a proxy that does not answer", &answer);
    }
    download_answer_release(&answer);
}

static void a_server_that_fails_without_a_proxy_marks_none(void) {
    download_answer answer = fetch_through(DOWNLOAD_PROXY_FROM_VARIABLE, NULL, 0);
    if (answer.outcome != DOWNLOAD_REFUSED || answer.proxy_fault != 0 || answer.proxy_source != 0 ||
        answer.proxy[0] != 0) {
        tell("no proxy", &answer);
    }
    download_answer_release(&answer);
}

static void an_answer_of_an_older_shape_is_left_alone(void) {
    download_request request = limited_request_for(TARGET, NOT_TIMED_MILLISECONDS, 16);
    request.proxy = "no proxy";
    download_answer answer = empty_answer();
    answer.size = (uint32_t)offsetof(download_answer, proxy_fault);
    answer.proxy_fault = 77;
    answer.proxy[0] = 'x';
    download_fetch_into_memory(&request, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.proxy_fault == 77 && answer.proxy[0] == 'x');
    download_answer_release(&answer);
}

int main(void) {
    for (size_t index = 0; index < sizeof cases / sizeof cases[0]; index++) {
        run_case(&cases[index]);
    }
    a_silent_proxy_is_not_told_as_one_not_reached();
    a_proxy_that_does_not_answer_in_time_is_told_as_not_reached();
    a_server_that_fails_without_a_proxy_marks_none();
    an_answer_of_an_older_shape_is_left_alone();
    return check_summary("proxy_fault_test");
}
