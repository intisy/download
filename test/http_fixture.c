#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#endif

#include "http_fixture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET fixture_socket;
#define INVALID_FIXTURE_SOCKET INVALID_SOCKET
#define close_socket closesocket
typedef volatile LONG fixture_flag;
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int fixture_socket;
#define INVALID_FIXTURE_SOCKET (-1)
#define close_socket close
typedef atomic_int fixture_flag;
#endif

#define REQUEST_LIMIT 8192
#define LOG_LIMIT 65536
#define TUNNEL_LIMIT 65536
#define PAUSE_STEP_MILLISECONDS 20u

static void raise_flag(fixture_flag *flag) {
#if defined(_WIN32)
    InterlockedExchange(flag, 1);
#else
    atomic_store(flag, 1);
#endif
}

static int is_raised(fixture_flag *flag) {
#if defined(_WIN32)
    return InterlockedCompareExchange(flag, 0, 0) != 0;
#else
    return atomic_load(flag) != 0;
#endif
}

static void add_one(fixture_flag *counter) {
#if defined(_WIN32)
    InterlockedIncrement(counter);
#else
    atomic_fetch_add(counter, 1);
#endif
}

static unsigned read_count(fixture_flag *counter) {
#if defined(_WIN32)
    return (unsigned)InterlockedCompareExchange(counter, 0, 0);
#else
    return (unsigned)atomic_load(counter);
#endif
}

struct http_fixture {
    const http_route *routes;
    size_t route_count;
    unsigned served[HTTP_ROUTE_LIMITED_COUNT];
    int is_proxy;
    int ipv6;
    struct in_addr address;
    http_proxy_mode mode;
    const char *expected;
    fixture_socket listener;
    unsigned short port;
    fixture_flag stopping;
    fixture_flag connections;
    char log[LOG_LIMIT];
    size_t log_length;
    unsigned char tunnel[TUNNEL_LIMIT];
    size_t tunnel_length;
#if defined(_WIN32)
    HANDLE thread;
#else
    pthread_t thread;
#endif
};

unsigned long long http_now_milliseconds(void) {
#if defined(_WIN32)
    return GetTickCount64();
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (unsigned long long)now.tv_sec * 1000u + (unsigned long long)now.tv_nsec / 1000000u;
#endif
}

void http_pause(unsigned milliseconds) {
#if defined(_WIN32)
    Sleep(milliseconds);
#else
    struct timespec duration = {(time_t)(milliseconds / 1000), (long)(milliseconds % 1000) * 1000000L};
    nanosleep(&duration, NULL);
#endif
}

/** Pauses in short steps, ending early once the fixture is stopping, so a long stall never holds up a stop. */
static void pause_unless_stopping(http_fixture *fixture, unsigned milliseconds) {
    unsigned long long until = http_now_milliseconds() + milliseconds;
    while (!is_raised(&fixture->stopping) && http_now_milliseconds() < until) {
        http_pause(PAUSE_STEP_MILLISECONDS);
    }
}

static int send_all(fixture_socket connection, const char *bytes, size_t length) {
    size_t sent = 0;
    while (sent < length) {
        int chunk = length - sent > 65536 ? 65536 : (int)(length - sent);
        int wrote = (int)send(connection, bytes + sent, chunk, 0);
        if (wrote <= 0) {
            return 0;
        }
        sent += (size_t)wrote;
    }
    return 1;
}

static void record(http_fixture *fixture, const char *head, size_t length) {
    if (fixture->log_length + length + 1 < LOG_LIMIT) {
        memcpy(fixture->log + fixture->log_length, head, length);
        fixture->log_length += length;
        fixture->log[fixture->log_length] = 0;
    }
}

static void record_tunnel(http_fixture *fixture, const char *bytes, size_t length) {
    size_t room = TUNNEL_LIMIT - fixture->tunnel_length;
    size_t taken = length < room ? length : room;
    memcpy(fixture->tunnel + fixture->tunnel_length, bytes, taken);
    fixture->tunnel_length += taken;
}

static int starts_with_ignoring_case(const char *text, const char *prefix) {
    for (; *prefix != 0; text++, prefix++) {
        char left = *text >= 'A' && *text <= 'Z' ? (char)(*text + 32) : *text;
        char right = *prefix >= 'A' && *prefix <= 'Z' ? (char)(*prefix + 32) : *prefix;
        if (left != right) {
            return 0;
        }
    }
    return 1;
}

static size_t declared_request_body(const char *head) {
    for (const char *line = strstr(head, "\r\n"); line != NULL && line[2] != '\r'; line = strstr(line + 2, "\r\n")) {
        const char *start = line + 2;
        if (starts_with_ignoring_case(start, "Content-Length:")) {
            return (size_t)strtoul(start + strlen("Content-Length:"), NULL, 10);
        }
    }
    return 0;
}

static int is_whole_request(const char *head, size_t length) {
    const char *end = strstr(head, "\r\n\r\n");
    return end != NULL && length >= (size_t)(end + 4 - head) + declared_request_body(head);
}

/** Reads the head and the body its Content-Length declares, so closing never resets a client still sending. */
static size_t read_request(fixture_socket connection, char *head, size_t capacity) {
    size_t length = 0;
    head[0] = 0;
    while (length + 1 < capacity && !is_whole_request(head, length)) {
        int received = (int)recv(connection, head + length, (int)(capacity - 1 - length), 0);
        if (received <= 0) {
            break;
        }
        length += (size_t)received;
        head[length] = 0;
    }
    head[length] = 0;
    return length;
}

/** Whether the head carries name with exactly expected as its value. */
static int header_equals(const char *head, const char *name, const char *expected) {
    if (expected == NULL) {
        return 0;
    }
    size_t name_length = strlen(name);
    size_t expected_length = strlen(expected);
    for (const char *line = strstr(head, "\r\n"); line != NULL; line = strstr(line + 2, "\r\n")) {
        const char *start = line + 2;
        if (starts_with_ignoring_case(start, name) && start[name_length] == ':') {
            const char *value = start + name_length + 1;
            while (*value == ' ') {
                value++;
            }
            return strncmp(value, expected, expected_length) == 0 && value[expected_length] == '\r';
        }
    }
    return 0;
}

static int is_exhausted(const http_fixture *fixture, size_t index) {
    return index < HTTP_ROUTE_LIMITED_COUNT && fixture->routes[index].answer_limit > 0 &&
           fixture->served[index] >= fixture->routes[index].answer_limit;
}

static const http_route *route_for(http_fixture *fixture, const char *head) {
    const char *path = strchr(head, ' ');
    if (path == NULL) {
        return NULL;
    }
    path++;
    for (size_t index = 0; index < fixture->route_count; index++) {
        size_t length = strlen(fixture->routes[index].path);
        if (strncmp(path, fixture->routes[index].path, length) == 0 && path[length] == ' ' &&
            !is_exhausted(fixture, index)) {
            if (index < HTTP_ROUTE_LIMITED_COUNT) {
                fixture->served[index]++;
            }
            return &fixture->routes[index];
        }
    }
    return NULL;
}

static void answer_text(fixture_socket connection, const char *answer) {
    send_all(connection, answer, strlen(answer));
}

/** Sends bytes one at a time, pausing between them, and stops once the client has gone. */
static void drip(http_fixture *fixture, fixture_socket connection, const char *bytes, size_t length, unsigned pause) {
    for (size_t index = 0; index < length && !is_raised(&fixture->stopping); index++) {
        if ((int)send(connection, bytes + index, 1, 0) != 1) {
            return;
        }
        pause_unless_stopping(fixture, pause);
    }
}

/** Whether the client has closed its end, seen without taking any byte it sent. */
static int client_has_gone(fixture_socket connection) {
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(connection, &readable);
    struct timeval wait = {0, 0};
    if (select((int)connection + 1, &readable, NULL, NULL, &wait) <= 0) {
        return 0;
    }
    char peeked;
    return recv(connection, &peeked, 1, MSG_PEEK) <= 0;
}

/** Pauses like pause_unless_stopping, and ends early once the client has gone; 0 when it has. */
static int pause_while_connected(http_fixture *fixture, fixture_socket connection, unsigned milliseconds) {
    unsigned long long until = http_now_milliseconds() + milliseconds;
    while (!is_raised(&fixture->stopping) && http_now_milliseconds() < until) {
        if (client_has_gone(connection)) {
            return 0;
        }
        http_pause(PAUSE_STEP_MILLISECONDS);
    }
    return 1;
}

static void send_parts(http_fixture *fixture, fixture_socket connection, const http_route *route) {
    char frame[32];
    for (size_t index = 0; route->parts != NULL && route->parts[index] != NULL; index++) {
        if (index > 0 && !pause_while_connected(fixture, connection, route->stall_milliseconds)) {
            return;
        }
        size_t length = strlen(route->parts[index]);
        snprintf(frame, sizeof frame, "%zx\r\n", length);
        if (!send_all(connection, frame, strlen(frame)) || !send_all(connection, route->parts[index], length) ||
            !send_all(connection, "\r\n", 2)) {
            return;
        }
    }
    answer_text(connection, "0\r\n");
    answer_text(connection, route->trailers == NULL ? "" : route->trailers);
    answer_text(connection, "\r\n");
}

static int head_of(const http_route *route, char *text, size_t capacity) {
    int length = snprintf(text, capacity, "HTTP/1.1 %d Fixture\r\nConnection: close\r\n%s", route->status,
                          route->extra_headers == NULL ? "" : route->extra_headers);
    if (route->etag != NULL) {
        length += snprintf(text + length, capacity - (size_t)length, "ETag: %s\r\n", route->etag);
    }
    if (route->last_modified != NULL) {
        length += snprintf(text + length, capacity - (size_t)length, "Last-Modified: %s\r\n", route->last_modified);
    }
    if (route->declared_length == HTTP_ROUTE_CHUNKED) {
        length += snprintf(text + length, capacity - (size_t)length, "Transfer-Encoding: chunked\r\n");
    } else if (route->declared_length != HTTP_ROUTE_UNTIL_CLOSE) {
        int whole = route->declared_length == HTTP_ROUTE_BODY_LENGTH || route->declared_length == HTTP_ROUTE_DRIP;
        long long declared = whole ? (long long)route->body_length : route->declared_length;
        length += snprintf(text + length, capacity - (size_t)length, "Content-Length: %lld\r\n", declared);
    }
    return length + snprintf(text + length, capacity - (size_t)length, "\r\n");
}

static void answer_with(http_fixture *fixture, fixture_socket connection, const http_route *route, const char *text,
                        size_t length, int head_alone) {
    if (head_alone) {
        send_all(connection, text, length);
        return;
    }
    if (route->declared_length == HTTP_ROUTE_DRIP) {
        drip(fixture, connection, text, length, route->stall_milliseconds);
        drip(fixture, connection, route->body == NULL ? "" : route->body, route->body_length,
             route->stall_milliseconds);
        return;
    }
    if (!send_all(connection, text, length)) {
        return;
    }
    if (route->declared_length == HTTP_ROUTE_CHUNKED) {
        send_parts(fixture, connection, route);
        return;
    }
    send_all(connection, route->body == NULL ? "" : route->body, route->body_length);
}

static void answer_route(http_fixture *fixture, fixture_socket connection, const http_route *route, const char *head) {
    if (header_equals(head, "If-None-Match", route->etag) ||
        header_equals(head, "If-Modified-Since", route->last_modified)) {
        answer_text(connection, "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n");
        return;
    }
    int streams = route->declared_length == HTTP_ROUTE_DRIP || route->declared_length == HTTP_ROUTE_CHUNKED;
    if (route->stall_milliseconds > 0 && !streams &&
        !pause_while_connected(fixture, connection, route->stall_milliseconds)) {
        return;
    }
    if (route->declared_length == HTTP_ROUTE_BODY_ALONE) {
        send_all(connection, route->body, route->body_length);
        return;
    }
    size_t capacity = 1000 + (route->extra_headers == NULL ? 0 : strlen(route->extra_headers));
    char *text = malloc(capacity);
    if (text != NULL) {
        size_t length = (size_t)head_of(route, text, capacity);
        for (char *zero = strchr(text, HTTP_ROUTE_NUL); zero != NULL; zero = strchr(zero + 1, HTTP_ROUTE_NUL)) {
            *zero = 0;
        }
        answer_with(fixture, connection, route, text, length, strncmp(head, "HEAD ", 5) == 0);
    }
    free(text);
}

/** Records whatever the client sends into a tunnel until it stops sending or closes. */
static void record_until_quiet(http_fixture *fixture, fixture_socket connection) {
    char buffer[4096];
    for (;;) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(connection, &readable);
        struct timeval wait = {1, 0};
        if (select((int)connection + 1, &readable, NULL, NULL, &wait) <= 0) {
            return;
        }
        int received = (int)recv(connection, buffer, sizeof buffer, 0);
        if (received <= 0) {
            return;
        }
        record_tunnel(fixture, buffer, (size_t)received);
    }
}

/** Records whatever the client sends and answers nothing, until the client has gone or the fixture stops. */
static void record_until_gone(http_fixture *fixture, fixture_socket connection) {
    char buffer[4096];
    while (!is_raised(&fixture->stopping)) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(connection, &readable);
        struct timeval wait = {0, 100000};
        if (select((int)connection + 1, &readable, NULL, NULL, &wait) <= 0) {
            continue;
        }
        int received = (int)recv(connection, buffer, sizeof buffer, 0);
        if (received <= 0) {
            return;
        }
        record_tunnel(fixture, buffer, (size_t)received);
    }
}

static fixture_socket connect_to(const char *authority) {
    char host[256];
    const char *colon = strrchr(authority, ':');
    size_t length = colon == NULL ? 0 : (size_t)(colon - authority);
    if (length == 0 || length >= sizeof host) {
        return INVALID_FIXTURE_SOCKET;
    }
    memcpy(host, authority, length);
    host[length] = 0;
    struct addrinfo hints;
    struct addrinfo *found = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &found) != 0) {
        return INVALID_FIXTURE_SOCKET;
    }
    fixture_socket target = INVALID_FIXTURE_SOCKET;
    for (struct addrinfo *at = found; at != NULL && target == INVALID_FIXTURE_SOCKET; at = at->ai_next) {
        target = socket(at->ai_family, at->ai_socktype, at->ai_protocol);
        if (target != INVALID_FIXTURE_SOCKET && connect(target, at->ai_addr, (int)at->ai_addrlen) != 0) {
            close_socket(target);
            target = INVALID_FIXTURE_SOCKET;
        }
    }
    freeaddrinfo(found);
    return target;
}

/** Copies one read from one side to the other; 0 once either side has closed. */
static int relay_once(http_fixture *fixture, fixture_socket from, fixture_socket to, int records) {
    char buffer[16384];
    int received = (int)recv(from, buffer, sizeof buffer, 0);
    if (received <= 0) {
        return 0;
    }
    if (records) {
        record_tunnel(fixture, buffer, (size_t)received);
    }
    return send_all(to, buffer, (size_t)received);
}

/** Relays both ways between the client and the target until either closes, recording what the client sent. */
static void relay_between(http_fixture *fixture, fixture_socket client, fixture_socket target) {
    int open = 1;
    while (open && !is_raised(&fixture->stopping)) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(client, &readable);
        FD_SET(target, &readable);
        struct timeval wait = {0, 200000};
        int highest = (int)(client > target ? client : target);
        int ready = select(highest + 1, &readable, NULL, NULL, &wait);
        if (ready < 0) {
            break;
        }
        if (ready > 0 && FD_ISSET(client, &readable)) {
            open = relay_once(fixture, client, target, 1);
        }
        if (open && ready > 0 && FD_ISSET(target, &readable)) {
            open = relay_once(fixture, target, client, 0);
        }
    }
}

/** The authority a tunnel reaches: the one the fixture carries every request to, else the one the CONNECT names. */
static fixture_socket tunnel_target(const http_fixture *fixture, const char *authority) {
    return connect_to(fixture->mode == HTTP_PROXY_CARRIES ? fixture->expected : authority);
}

static void relay(http_fixture *fixture, fixture_socket client, const char *head) {
    char authority[300];
    if (sscanf(head, "CONNECT %299s ", authority) != 1) {
        return;
    }
    fixture_socket target = tunnel_target(fixture, authority);
    if (target == INVALID_FIXTURE_SOCKET) {
        answer_text(client, "HTTP/1.1 502 Fixture Cannot Reach\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    answer_text(client, "HTTP/1.1 200 Connection established\r\n\r\n");
    relay_between(fixture, client, target);
    close_socket(target);
}

/**
 * Forwards an absolute-form request, `GET http://host:port/path HTTP/1.1` as a client sends plain http to a proxy, to
 * the authority the fixture carries every request to, its target written in origin form, then relays the answer.
 */
static void forward(http_fixture *fixture, fixture_socket client, const char *head) {
    const char *scheme = strstr(head, " http://");
    const char *line_end = strstr(head, "\r\n");
    const char *path = scheme == NULL ? NULL : strchr(scheme + strlen(" http://"), '/');
    if (scheme == NULL || path == NULL || line_end == NULL || path > line_end) {
        answer_text(client, "HTTP/1.1 400 Fixture Reads No Absolute Form\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    fixture_socket target = connect_to(fixture->expected);
    if (target == INVALID_FIXTURE_SOCKET) {
        answer_text(client, "HTTP/1.1 502 Fixture Cannot Reach\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    if (send_all(target, head, (size_t)(scheme + 1 - head)) && send_all(target, path, strlen(path))) {
        relay_between(fixture, client, target);
    }
    close_socket(target);
}

static void serve_proxy(http_fixture *fixture, fixture_socket connection, const char *head) {
    int is_connect = strncmp(head, "CONNECT ", 8) == 0;
    if (fixture->mode == HTTP_PROXY_CARRIES && !is_connect) {
        forward(fixture, connection, head);
    } else if (fixture->mode == HTTP_PROXY_REFUSES || !is_connect) {
        answer_text(connection, "HTTP/1.1 502 Fixture Refuses\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if (fixture->mode == HTTP_PROXY_WANTS_CREDENTIALS &&
               !header_equals(head, "Proxy-Authorization", fixture->expected)) {
        answer_text(connection, "HTTP/1.1 407 Fixture Wants Credentials\r\nProxy-Authenticate: Basic "
                                "realm=\"fixture\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if (fixture->mode == HTTP_PROXY_WANTS_SIGN_IN) {
        answer_text(connection, "HTTP/1.1 407 Fixture Wants A Sign-in\r\nProxy-Authenticate: NTLM\r\n"
                                "Proxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if (fixture->mode == HTTP_PROXY_RELAYS || fixture->mode == HTTP_PROXY_CARRIES) {
        relay(fixture, connection, head);
    } else if (fixture->mode == HTTP_PROXY_OPENS_A_SILENT_TUNNEL) {
        answer_text(connection, "HTTP/1.1 200 Connection established\r\n\r\n");
        record_until_gone(fixture, connection);
    } else {
        answer_text(connection, "HTTP/1.1 200 Connection established\r\n\r\n");
        record_until_quiet(fixture, connection);
    }
}

/** Answers a SOCKS5 greeting with version 5 and 255, no way to sign in that is acceptable. */
static void refuse_every_socks_sign_in(fixture_socket connection) {
    char greeting[16];
    if (recv(connection, greeting, sizeof greeting, 0) > 0) {
        send_all(connection, "\5\xff", 2);
    }
}

static void serve_connection(http_fixture *fixture, fixture_socket connection) {
    char head[REQUEST_LIMIT];
    if (fixture->is_proxy && fixture->mode == HTTP_PROXY_KEEPS_SILENT) {
        record_until_gone(fixture, connection);
        return;
    }
    if (fixture->is_proxy && fixture->mode == HTTP_PROXY_TAKES_NO_SOCKS_SIGN_IN) {
        refuse_every_socks_sign_in(connection);
        return;
    }
    size_t length = read_request(connection, head, sizeof head);
    if (length == 0) {
        return;
    }
    record(fixture, head, length);
    if (fixture->is_proxy) {
        serve_proxy(fixture, connection, head);
        return;
    }
    const http_route *route = route_for(fixture, head);
    if (route == NULL) {
        answer_text(connection, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else {
        answer_route(fixture, connection, route, head);
    }
}

static void serve(http_fixture *fixture) {
    while (!is_raised(&fixture->stopping)) {
        fixture_socket connection = accept(fixture->listener, NULL, NULL);
        if (connection == INVALID_FIXTURE_SOCKET) {
            continue;
        }
        if (!is_raised(&fixture->stopping)) {
            add_one(&fixture->connections);
            serve_connection(fixture, connection);
        }
#if defined(_WIN32)
        shutdown(connection, SD_SEND);
#else
        shutdown(connection, SHUT_WR);
#endif
        close_socket(connection);
    }
}

#if defined(_WIN32)
static DWORD WINAPI serving_entry(LPVOID argument) {
    serve(argument);
    return 0;
}
#else
static void *serving_entry(void *argument) {
    serve(argument);
    return NULL;
}
#endif

static int open_ipv4(http_fixture *fixture) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr = fixture->address;
    socklen_t size = sizeof address;
    if (bind(fixture->listener, (struct sockaddr *)&address, sizeof address) != 0 ||
        getsockname(fixture->listener, (struct sockaddr *)&address, &size) != 0) {
        return 0;
    }
    fixture->port = ntohs(address.sin_port);
    return 1;
}

static int open_ipv6(http_fixture *fixture) {
    struct sockaddr_in6 address;
    memset(&address, 0, sizeof address);
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_loopback;
    socklen_t size = sizeof address;
    if (bind(fixture->listener, (struct sockaddr *)&address, sizeof address) != 0 ||
        getsockname(fixture->listener, (struct sockaddr *)&address, &size) != 0) {
        return 0;
    }
    fixture->port = ntohs(address.sin6_port);
    return 1;
}

static int open_listener(http_fixture *fixture) {
    fixture->listener = socket(fixture->ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fixture->listener == INVALID_FIXTURE_SOCKET) {
        return 0;
    }
    int bound = fixture->ipv6 ? open_ipv6(fixture) : open_ipv4(fixture);
    if (!bound || listen(fixture->listener, 16) != 0) {
        close_socket(fixture->listener);
        return 0;
    }
    return 1;
}

/** @implNote A client that gave up closes its end mid-answer, and macOS has no MSG_NOSIGNAL to stop that write raising SIGPIPE. */
static http_fixture *start(http_fixture *fixture) {
#if defined(_WIN32)
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        free(fixture);
        return NULL;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    if (!open_listener(fixture)) {
        free(fixture);
        return NULL;
    }
#if defined(_WIN32)
    fixture->thread = CreateThread(NULL, 0, serving_entry, fixture, 0, NULL);
    int started = fixture->thread != NULL;
#else
    int started = pthread_create(&fixture->thread, NULL, serving_entry, fixture) == 0;
#endif
    if (!started) {
        close_socket(fixture->listener);
        free(fixture);
        return NULL;
    }
    return fixture;
}

static http_fixture *new_fixture(void) {
    http_fixture *fixture = calloc(1, sizeof *fixture);
    if (fixture != NULL) {
        fixture->address.s_addr = htonl(INADDR_LOOPBACK);
    }
    return fixture;
}

unsigned short http_free_port(void) {
    http_fixture *unserved = new_fixture();
    unsigned short port = 0;
#if defined(_WIN32)
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    if (open_listener(unserved)) {
        port = unserved->port;
        close_socket(unserved->listener);
    }
#if defined(_WIN32)
    WSACleanup();
#endif
    free(unserved);
    return port;
}

http_fixture *http_fixture_start(const http_route *routes, size_t count) {
    http_fixture *fixture = new_fixture();
    if (fixture == NULL) {
        return NULL;
    }
    fixture->routes = routes;
    fixture->route_count = count;
    return start(fixture);
}

static int is_private(const struct sockaddr *address) {
    if (address == NULL || address->sa_family != AF_INET) {
        return 0;
    }
    unsigned long bits = ntohl(((const struct sockaddr_in *)(const void *)address)->sin_addr.s_addr);
    return bits >> 24 == 10 || bits >> 20 == 0xac1 || bits >> 16 == 0xc0a8;
}

static int write_address(const struct sockaddr *address, char *text, size_t capacity) {
    const struct in_addr *bytes = &((const struct sockaddr_in *)(const void *)address)->sin_addr;
    return inet_ntop(AF_INET, bytes, text, (socklen_t)capacity) != NULL;
}

#if defined(_WIN32)
int http_fixture_private_address(char *address, size_t capacity) {
    union {
        SOCKET_ADDRESS_LIST list;
        char bytes[4096];
    } found;
    WSADATA data;
    DWORD size = 0;
    int written = 0;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return 0;
    }
    SOCKET asked = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (asked != INVALID_SOCKET &&
        WSAIoctl(asked, SIO_ADDRESS_LIST_QUERY, NULL, 0, &found, sizeof found, &size, NULL, NULL) == 0) {
        for (int index = 0; index < found.list.iAddressCount && !written; index++) {
            const struct sockaddr *at = found.list.Address[index].lpSockaddr;
            written = is_private(at) && write_address(at, address, capacity);
        }
    }
    close_socket(asked);
    return written;
}
#else
int http_fixture_private_address(char *address, size_t capacity) {
    struct ifaddrs *found = NULL;
    int written = 0;
    if (getifaddrs(&found) != 0) {
        return 0;
    }
    for (const struct ifaddrs *at = found; at != NULL && !written; at = at->ifa_next) {
        written = is_private(at->ifa_addr) && write_address(at->ifa_addr, address, capacity);
    }
    freeifaddrs(found);
    return written;
}
#endif

http_fixture *http_fixture_start_on(const char *address, const http_route *routes, size_t count) {
    http_fixture *fixture = new_fixture();
    if (fixture == NULL || inet_pton(AF_INET, address, &fixture->address) != 1) {
        free(fixture);
        return NULL;
    }
    fixture->routes = routes;
    fixture->route_count = count;
    return start(fixture);
}

http_fixture *http_fixture_start_ipv6(const http_route *routes, size_t count) {
    http_fixture *fixture = new_fixture();
    if (fixture == NULL) {
        return NULL;
    }
    fixture->routes = routes;
    fixture->route_count = count;
    fixture->ipv6 = 1;
    return start(fixture);
}

http_fixture *http_fixture_start_proxy(http_proxy_mode mode, const char *expected) {
    http_fixture *fixture = new_fixture();
    if (fixture == NULL) {
        return NULL;
    }
    fixture->is_proxy = 1;
    fixture->mode = mode;
    fixture->expected = expected;
    return start(fixture);
}

unsigned short http_fixture_port(const http_fixture *fixture) {
    return fixture->port;
}

unsigned http_fixture_connections(http_fixture *fixture) {
    return read_count(&fixture->connections);
}

static void wake_listener(const http_fixture *fixture) {
    struct sockaddr_in address;
    struct sockaddr_in6 address6;
    memset(&address, 0, sizeof address);
    memset(&address6, 0, sizeof address6);
    address.sin_family = AF_INET;
    address.sin_addr = fixture->address;
    address.sin_port = htons(fixture->port);
    address6.sin6_family = AF_INET6;
    address6.sin6_addr = in6addr_loopback;
    address6.sin6_port = htons(fixture->port);
    fixture_socket waker = socket(fixture->ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (waker != INVALID_FIXTURE_SOCKET) {
        if (fixture->ipv6) {
            connect(waker, (struct sockaddr *)&address6, sizeof address6);
        } else {
            connect(waker, (struct sockaddr *)&address, sizeof address);
        }
        close_socket(waker);
    }
}

char *http_fixture_stop(http_fixture *fixture) {
    raise_flag(&fixture->stopping);
    wake_listener(fixture);
#if defined(_WIN32)
    WaitForSingleObject(fixture->thread, INFINITE);
    CloseHandle(fixture->thread);
#else
    pthread_join(fixture->thread, NULL);
#endif
    close_socket(fixture->listener);
#if defined(_WIN32)
    WSACleanup();
#endif
    char *log = malloc(fixture->log_length + 1);
    if (log != NULL) {
        memcpy(log, fixture->log, fixture->log_length + 1);
    }
    return log;
}

const unsigned char *http_fixture_tunnel_bytes(const http_fixture *fixture, size_t *length) {
    *length = fixture->tunnel_length;
    return fixture->tunnel;
}

void http_fixture_free(http_fixture *fixture) {
    free(fixture);
}

int http_bytes_contain(const unsigned char *bytes, size_t length, const char *needle) {
    size_t needle_length = strlen(needle);
    for (size_t index = 0; needle_length <= length && index + needle_length <= length; index++) {
        if (memcmp(bytes + index, needle, needle_length) == 0) {
            return 1;
        }
    }
    return 0;
}
