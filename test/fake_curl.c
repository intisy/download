#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

/**
 * A libcurl stand-in that reports a transfer the write callback stopped as CURLE_RECV_ERROR (56), as the libcurl
 * macOS ships does over HTTP/2, where the libcurl of Linux distributions reports CURLE_WRITE_ERROR (23). A url ending
 * in "/refused" answers 401 with a declared body; any other answers 200 with an undeclared one. A url ending in
 * "/resolved-elsewhere" or "/resolved-here" first asks the caller's socket function for a socket to 192.0.2.7 or to
 * 127.0.0.1, as a libcurl whose resolver answered that address does, and fails to connect when it gives none. One of a
 * version before 7.55 knows no CURLOPT_SOCKS5_AUTH.
 * It hands a folded header on line by line, as libcurl did before 8.18.0. The urls that ask for one are in
 * `asked_headers`, and "/folded-for-ever" asks for more empty lines than a head may hold. The endings in
 * `cut_heads` end inside the head and are reported as a success, and "/body-without-head" has none, as an HTTP/0.9
 * answer. The endings in `status_lines` answer that status line, whatever lies behind its `length` in the buffer.
 */

typedef size_t (*data_function)(char *, size_t, size_t, void *);

/** curl.h's own names, so the function type matches the caller's, which -fsanitize=function checks. */
typedef enum { CURLSOCKTYPE_IPCXN } curlsocktype;
struct curl_sockaddr {
    int family;
    int socktype;
    int protocol;
    unsigned int addrlen;
    struct sockaddr addr;
};

typedef int (*socket_function)(void *, curlsocktype, struct curl_sockaddr *);

typedef struct fake_handle {
    char url[512];
    data_function header_function;
    void *header_data;
    data_function body_function;
    void *body_data;
    socket_function open_socket;
    void *socket_data;
} fake_handle;

typedef struct curl_slist {
    char *data;
    struct curl_slist *next;
} curl_slist;

enum { OPTION_WRITEDATA = 10001, OPTION_URL = 10002, OPTION_HEADERDATA = 10029, OPTION_WRITEFUNCTION = 20011,
       OPTION_HEADERFUNCTION = 20079, OPTION_OPENSOCKETDATA = 10164, OPTION_OPENSOCKETFUNCTION = 20163,
       OPTION_SOCKS5_AUTH = 267 };
enum { FIRST_WITH_SOCKS5_AUTH = 0x073700 };
enum { UNKNOWN_OPTION = 48, COULD_NOT_CONNECT = 7, RECEIVE_ERROR = 56, UNKNOWN_INFO = 43 };

int curl_global_init(long flags) {
    (void)flags;
    return 0;
}

void *curl_easy_init(void) {
    return calloc(1, sizeof(fake_handle));
}

typedef enum { CURLVERSION_FIRST = 0 } CURLversion;

typedef struct curl_version_info_data {
    CURLversion age;
    const char *version;
    unsigned int version_num;
} curl_version_info_data;

/** Reports the version DOWNLOAD_FAKE_CURL_VERSION names as major.minor.patch, 8.5.0 when it is not set. */
curl_version_info_data *curl_version_info(CURLversion age) {
    static char text[32];
    static curl_version_info_data info;
    const char *named = getenv("DOWNLOAD_FAKE_CURL_VERSION");
    unsigned major = 8;
    unsigned minor = 5;
    unsigned patch = 0;
    (void)age;
    if (named != NULL) {
        char *end = NULL;
        major = (unsigned)strtoul(named, &end, 10);
        minor = end != NULL && *end == '.' ? (unsigned)strtoul(end + 1, &end, 10) : 0;
        patch = end != NULL && *end == '.' ? (unsigned)strtoul(end + 1, &end, 10) : 0;
    }
    snprintf(text, sizeof text, "%u.%u.%u", major, minor, patch);
    info.age = CURLVERSION_FIRST;
    info.version = text;
    info.version_num = (major << 16) | (minor << 8) | patch;
    return &info;
}

int curl_easy_setopt(void *curl, int option, ...) {
    fake_handle *handle = curl;
    if (option == OPTION_SOCKS5_AUTH && curl_version_info(CURLVERSION_FIRST)->version_num < FIRST_WITH_SOCKS5_AUTH) {
        return UNKNOWN_OPTION;
    }
    va_list arguments;
    va_start(arguments, option);
    if (option == OPTION_URL) {
        strncpy(handle->url, va_arg(arguments, const char *), sizeof handle->url - 1);
    } else if (option == OPTION_HEADERFUNCTION) {
        handle->header_function = va_arg(arguments, data_function);
    } else if (option == OPTION_HEADERDATA) {
        handle->header_data = va_arg(arguments, void *);
    } else if (option == OPTION_WRITEFUNCTION) {
        handle->body_function = va_arg(arguments, data_function);
    } else if (option == OPTION_WRITEDATA) {
        handle->body_data = va_arg(arguments, void *);
    } else if (option == OPTION_OPENSOCKETFUNCTION) {
        handle->open_socket = va_arg(arguments, socket_function);
    } else if (option == OPTION_OPENSOCKETDATA) {
        handle->socket_data = va_arg(arguments, void *);
    }
    va_end(arguments);
    return 0;
}

int curl_easy_getinfo(void *curl, int info, ...) {
    (void)curl;
    (void)info;
    return UNKNOWN_INFO;
}

static int send_header(fake_handle *handle, const char *line) {
    size_t length = strlen(line);
    return handle->header_function((char *)line, 1, length, handle->header_data) == length;
}

static int ends_with(const char *text, const char *ending) {
    size_t length = strlen(text);
    size_t ending_length = strlen(ending);
    return length >= ending_length && strcmp(text + length - ending_length, ending) == 0;
}

typedef struct asked_header {
    const char *ending;
    const char *lines[4];
} asked_header;

static const asked_header asked_headers[] = {
    {"/folded", {"X-Folded: a\r\n", " rest\r\n"}},
    {"/folded-with-a-colon", {"X-Folded: a\r\n", "\tX-Forged: b\r\n"}},
    {"/folded-thrice", {"X-Folded: a \r\n", " \t b\r\n", "\tc \r\n", "X-Next: d\r\n"}},
    {"/folded-from-nothing", {"X-Folded:\r\n", " \r\n", " a\r\n", " \r\n"}},
    {"/status-line-in-head", {"X-A: a\r\n", "HTTP/1.1 500 Forged\r\n", "X-B: b\r\n"}},
    {"/folded-first", {" rest\r\n", "X-A: a\r\n"}},
};

static int send_with_a_nul(fake_handle *handle, char *line, size_t length) {
    return handle->header_function(line, 1, length, handle->header_data) == length;
}

static int send_folds_for_ever(fake_handle *handle) {
    int is_taken = send_header(handle, "X-Folded: a\r\n");
    for (int count = 0; is_taken && count < 100000; count++) {
        is_taken = send_header(handle, " \r\n");
    }
    return is_taken;
}

/** The header a url asks for by its ending, line by line. */
static int send_asked_header(fake_handle *handle) {
    char with_nul[] = "X-A: a\0b\r\n";
    char folded_nul[] = " a\0b\r\n";
    if (ends_with(handle->url, "/nul-in-a-header")) {
        return send_with_a_nul(handle, with_nul, sizeof with_nul - 1);
    }
    if (ends_with(handle->url, "/nul-in-a-folded-line")) {
        return send_header(handle, "X-A: a\r\n") && send_with_a_nul(handle, folded_nul, sizeof folded_nul - 1);
    }
    if (ends_with(handle->url, "/folded-for-ever")) {
        return send_folds_for_ever(handle);
    }
    int is_taken = 1;
    for (size_t index = 0; index < sizeof asked_headers / sizeof asked_headers[0]; index++) {
        const asked_header *asked = &asked_headers[index];
        for (size_t line = 0; ends_with(handle->url, asked->ending) && line < 4 && asked->lines[line] != NULL; line++) {
            is_taken = is_taken && send_header(handle, asked->lines[line]);
        }
    }
    return is_taken;
}

typedef struct status_line {
    const char *ending;
    const char *buffer;
    size_t length;
} status_line;

static const status_line status_lines[] = {
    {"/status-on-the-next-line", "HTTP/2 \r\n200", 9},  {"/cut-within-the-status", "HTTP/2 200 \r\n", 9},
    {"/status-of-two-digits", "HTTP/2 20 \r\n", 12},    {"/status-of-four-digits", "HTTP/2 2000 \r\n", 14},
    {"/status-with-a-letter", "HTTP/2 200a \r\n", 14},  {"/status-after-two-blanks", "HTTP/1.1  200 OK\r\n", 18},
    {"/status-alone", "HTTP/1.1 200\r\n", 14},
};

static int send_status_line(fake_handle *handle) {
    for (size_t index = 0; index < sizeof status_lines / sizeof status_lines[0]; index++) {
        const status_line *asked = &status_lines[index];
        if (ends_with(handle->url, asked->ending)) {
            return handle->header_function((char *)asked->buffer, 1, asked->length, handle->header_data) ==
                   asked->length;
        }
    }
    if (ends_with(handle->url, "/refused")) {
        return send_header(handle, "HTTP/2 401 \r\n") && send_header(handle, "content-length: 5\r\n");
    }
    return send_header(handle, "HTTP/2 200 \r\n");
}

typedef struct cut_head {
    const char *ending;
    int has_status_line;
    const char *lines[2];
} cut_head;

/** A libcurl from 8.18.0 on hands over a lone carriage return the connection closed after. */
static const cut_head cut_heads[] = {
    {"/cut-before-head", 0, {NULL}},
    {"/cut-within-the-status", 1, {NULL}},
    {"/cut-in-head", 1, {"X-A: a\r\n"}},
    {"/cut-in-the-last-line-end", 1, {"X-A: a\r\n", "\r"}},
};

static const cut_head *asked_cut(const fake_handle *handle) {
    for (size_t index = 0; index < sizeof cut_heads / sizeof cut_heads[0]; index++) {
        if (ends_with(handle->url, cut_heads[index].ending)) {
            return &cut_heads[index];
        }
    }
    return NULL;
}

static int send_cut_head(fake_handle *handle, const cut_head *cut) {
    int is_taken = !cut->has_status_line || send_status_line(handle);
    for (size_t index = 0; is_taken && index < 2 && cut->lines[index] != NULL; index++) {
        is_taken = send_header(handle, cut->lines[index]);
    }
    return is_taken;
}

/** Whether the caller's socket function gives a socket to `address`; one that set none gets libcurl's own. */
static int connects_to(const fake_handle *handle, const char *address) {
    struct curl_sockaddr resolved;
    struct sockaddr_in named;
    memset(&resolved, 0, sizeof resolved);
    memset(&named, 0, sizeof named);
    named.sin_family = AF_INET;
    inet_pton(AF_INET, address, &named.sin_addr);
    resolved.family = AF_INET;
    resolved.socktype = SOCK_STREAM;
    resolved.addrlen = sizeof named;
    memcpy(&resolved.addr, &named, sizeof named);
    if (handle->open_socket == NULL) {
        return 1;
    }
    int opened = handle->open_socket(handle->socket_data, CURLSOCKTYPE_IPCXN, &resolved);
    if (opened >= 0) {
        close(opened);
    }
    return opened >= 0;
}

int curl_easy_perform(void *curl) {
    fake_handle *handle = curl;
    if ((ends_with(handle->url, "/resolved-elsewhere") && !connects_to(handle, "192.0.2.7")) ||
        (ends_with(handle->url, "/resolved-here") && !connects_to(handle, "127.0.0.1"))) {
        return COULD_NOT_CONNECT;
    }
    char body[] = "nope!";
    const cut_head *cut = asked_cut(handle);
    if (cut != NULL) {
        return send_cut_head(handle, cut) ? 0 : RECEIVE_ERROR;
    }
    if (ends_with(handle->url, "/body-without-head")) {
        return handle->body_function(body, 1, 5, handle->body_data) == 5 ? 0 : RECEIVE_ERROR;
    }
    if (!send_status_line(handle) || !send_asked_header(handle) || !send_header(handle, "\r\n")) {
        return RECEIVE_ERROR;
    }
    return handle->body_function(body, 1, 5, handle->body_data) == 5 ? 0 : RECEIVE_ERROR;
}

void curl_easy_cleanup(void *curl) {
    free(curl);
}

const char *curl_easy_strerror(int code) {
    return code == RECEIVE_ERROR ? "Failure when receiving data from the peer" : "No error";
}

curl_slist *curl_slist_append(curl_slist *list, const char *text) {
    curl_slist *item = calloc(1, sizeof *item);
    if (item == NULL) {
        return NULL;
    }
    item->data = strdup(text);
    if (list == NULL) {
        return item;
    }
    curl_slist *last = list;
    while (last->next != NULL) {
        last = last->next;
    }
    last->next = item;
    return list;
}

void curl_slist_free_all(curl_slist *list) {
    while (list != NULL) {
        curl_slist *next = list->next;
        free(list->data);
        free(list);
        list = next;
    }
}
