#include "address.h"
#include "text.h"

#include <string.h>

#define IPV6_GROUPS 8

static int is_digit(char character) {
    return character >= '0' && character <= '9';
}

static int hex_value(char character) {
    if (is_digit(character)) {
        return character - '0';
    }
    char lower = download_ascii_lower(character);
    return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
}

/** The standard dotted IPv4 form: four decimal parts of 0 to 255, none with a leading zero; 0 for anything else. */
static int read_ipv4(const char *text, size_t length, unsigned char out[4]) {
    size_t at = 0;
    for (int part = 0; part < 4; part++) {
        if (part > 0 && (at >= length || text[at++] != '.')) {
            return 0;
        }
        size_t start = at;
        unsigned value = 0;
        while (at < length && is_digit(text[at]) && at - start < 3) {
            value = value * 10 + (unsigned)(text[at++] - '0');
        }
        size_t digits = at - start;
        if (digits == 0 || value > 255 || (digits > 1 && text[start] == '0')) {
            return 0;
        }
        out[part] = (unsigned char)value;
    }
    return at == length;
}

/** One group of 1 to 4 hex digits at text[*at]; -1 when there is none. */
static long read_group(const char *text, size_t length, size_t *at) {
    long value = 0;
    size_t start = *at;
    while (*at < length && *at - start < 4 && hex_value(text[*at]) >= 0) {
        value = value * 16 + hex_value(text[(*at)++]);
    }
    if (*at == start || (*at < length && hex_value(text[*at]) >= 0)) {
        return -1;
    }
    return value;
}

/** Whether an IPv4 tail starts at text[at]: digits up to a dot before the next colon. */
static int is_ipv4_tail(const char *text, size_t length, size_t at) {
    while (at < length && text[at] != ':') {
        if (text[at] == '.') {
            return 1;
        }
        at++;
    }
    return 0;
}

typedef struct ipv6_reading {
    unsigned short groups[IPV6_GROUPS];
    int count;
    int gap;
} ipv6_reading;

/** Reads groups and the one `::` into reading; 0 on any malformed text. */
static int read_groups(const char *text, size_t length, ipv6_reading *reading, unsigned char tail[4], int *has_tail) {
    size_t at = 0;
    reading->gap = -1;
    *has_tail = 0;
    if (length >= 2 && text[0] == ':' && text[1] == ':') {
        reading->gap = 0;
        at = 2;
    } else if (length > 0 && text[0] == ':') {
        return 0;
    }
    while (at < length) {
        if (is_ipv4_tail(text, length, at)) {
            *has_tail = read_ipv4(text + at, length - at, tail);
            return *has_tail && reading->count <= IPV6_GROUPS - 2;
        }
        long group = read_group(text, length, &at);
        if (group < 0 || reading->count == IPV6_GROUPS) {
            return 0;
        }
        reading->groups[reading->count++] = (unsigned short)group;
        if (at == length) {
            break;
        }
        if (text[at++] != ':' || at == length) {
            return 0;
        }
        if (text[at] == ':') {
            if (reading->gap >= 0) {
                return 0;
            }
            reading->gap = reading->count;
            at++;
        }
    }
    return 1;
}

/** An IPv6 address in any text form inet_pton reads, an IPv4 tail included and a zone id refused. */
static int read_ipv6(const char *text, size_t length, unsigned char out[16]) {
    ipv6_reading reading;
    unsigned char tail[4];
    int has_tail;
    memset(&reading, 0, sizeof reading);
    if (!read_groups(text, length, &reading, tail, &has_tail)) {
        return 0;
    }
    int filled = reading.count + (has_tail ? 2 : 0);
    if ((reading.gap < 0 && filled != IPV6_GROUPS) || (reading.gap >= 0 && filled > IPV6_GROUPS - 1)) {
        return 0;
    }
    unsigned short all[IPV6_GROUPS];
    memset(all, 0, sizeof all);
    int after_gap = reading.gap < 0 ? 0 : reading.count - reading.gap;
    for (int index = 0; index < reading.count; index++) {
        int place = reading.gap >= 0 && index >= reading.gap ? IPV6_GROUPS - (has_tail ? 2 : 0) - after_gap +
                                                                   (index - reading.gap)
                                                             : index;
        all[place] = reading.groups[index];
    }
    for (int index = 0; index < IPV6_GROUPS; index++) {
        out[index * 2] = (unsigned char)(all[index] >> 8);
        out[index * 2 + 1] = (unsigned char)(all[index] & 0xff);
    }
    if (has_tail) {
        memcpy(out + 12, tail, 4);
    }
    return 1;
}

static int is_name_byte(char character, int allow_unicode) {
    unsigned char byte = (unsigned char)character;
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || is_digit(character) || byte == '-' ||
           byte == '.' || (allow_unicode && byte >= 0x80);
}

/** The last label of a name, a single trailing dot aside. */
static const char *last_label(const char *host, size_t length) {
    size_t end = length > 0 && host[length - 1] == '.' ? length - 1 : length;
    size_t start = end;
    while (start > 0 && host[start - 1] != '.') {
        start--;
    }
    return host + start;
}

static int is_name(const char *host, size_t length, int allow_unicode) {
    for (size_t index = 0; index < length; index++) {
        int empty_label = host[index] == '.' && (index == 0 || host[index - 1] == '.');
        if (!is_name_byte(host[index], allow_unicode) || empty_label) {
            return 0;
        }
    }
    return length > 0 && !(length == 1 && host[0] == '.');
}

host_address download_read_host(const char *host, size_t length, int allow_unicode) {
    host_address read;
    memset(&read, 0, sizeof read);
    read.kind = HOST_INVALID;
    if (length >= 2 && host[0] == '[' && host[length - 1] == ']') {
        read.kind = read_ipv6(host + 1, length - 2, read.bytes) ? HOST_IPV6 : HOST_INVALID;
        return read;
    }
    if (!is_name(host, length, allow_unicode)) {
        return read;
    }
    if (is_digit(*last_label(host, length))) {
        read.kind = read_ipv4(host, length, read.bytes) ? HOST_IPV4 : HOST_INVALID;
        return read;
    }
    read.kind = HOST_NAME;
    return read;
}

static int is_ipv4_loopback(const unsigned char *bytes) {
    static const unsigned char unspecified[4] = {0, 0, 0, 0};
    return bytes[0] == 127 || memcmp(bytes, unspecified, 4) == 0;
}

static int is_ipv6_loopback(const unsigned char *bytes) {
    static const unsigned char zeros[16] = {0};
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    int unspecified_or_loopback = memcmp(bytes, zeros, 15) == 0 && (bytes[15] == 0 || bytes[15] == 1);
    int carries_ipv4 = memcmp(bytes, mapped, 12) == 0 || memcmp(bytes, zeros, 12) == 0;
    return unspecified_or_loopback || (carries_ipv4 && is_ipv4_loopback(bytes + 12));
}

static int is_loopback_name(const char *text, size_t length) {
    size_t end = length > 0 && text[length - 1] == '.' ? length - 1 : length;
    const char *suffix = ".localhost";
    size_t suffix_length = strlen(suffix);
    return download_equal_ignoring_case(text, end, "localhost") ||
           (end > suffix_length && download_equal_ignoring_case(text + end - suffix_length, suffix_length, suffix));
}

int download_is_loopback(const host_address *host, const char *text, size_t length) {
    switch (host->kind) {
    case HOST_IPV4:
        return is_ipv4_loopback(host->bytes);
    case HOST_IPV6:
        return is_ipv6_loopback(host->bytes);
    case HOST_NAME:
        return is_loopback_name(text, length);
    default:
        return 0;
    }
}
