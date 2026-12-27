#include "headers.h"
#include "memory_internal.h"

#include <string.h>

int download_headers_append(header_list *list, const char *name, size_t name_length, const char *value,
                            size_t value_length) {
    kept_header *header = download_allocate(sizeof *header + name_length + value_length + 2);
    if (header == NULL) {
        return 0;
    }
    char *kept_name = (char *)(header + 1);
    char *kept_value = kept_name + name_length + 1;
    memcpy(kept_name, name, name_length);
    kept_name[name_length] = 0;
    memcpy(kept_value, value, value_length);
    kept_value[value_length] = 0;
    header->name = kept_name;
    header->value = kept_value;
    header->next = NULL;
    if (list->last == NULL) {
        list->first = header;
    } else {
        list->last->next = header;
    }
    list->last = header;
    return 1;
}

void download_headers_release(header_list *list) {
    while (list->first != NULL) {
        kept_header *header = list->first;
        list->first = header->next;
        download_release(header);
    }
    list->last = NULL;
}

static int is_name_letter(char letter) {
    return (letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z') || (letter >= '0' && letter <= '9') ||
           (letter != 0 && strchr("!#$%&'*+-.^_`|~", letter) != NULL);
}

static int is_value_byte(char letter) {
    unsigned char byte = (unsigned char)letter;
    return byte == '\t' || (byte >= ' ' && byte != 0x7F);
}

int download_header_name_is_allowed(const char *name, size_t length) {
    int is_allowed = length > 0;
    for (size_t index = 0; is_allowed && index < length; index++) {
        is_allowed = is_name_letter(name[index]);
    }
    return is_allowed;
}

int download_header_value_is_allowed(const char *value, size_t length) {
    int is_allowed = 1;
    for (size_t index = 0; is_allowed && index < length; index++) {
        is_allowed = is_value_byte(value[index]);
    }
    return is_allowed;
}

int download_header_is_allowed(const char *name, size_t name_length, const char *value, size_t value_length) {
    return download_header_name_is_allowed(name, name_length) && download_header_value_is_allowed(value, value_length);
}

static int is_blank(char letter) {
    return letter == ' ' || letter == '\t';
}

const char *download_trim_header_value(const char *value, size_t *length) {
    while (*length > 0 && is_blank(value[0])) {
        value++;
        (*length)--;
    }
    while (*length > 0 && is_blank(value[*length - 1])) {
        (*length)--;
    }
    return value;
}

static int make_room(header_line *held, size_t needed) {
    if (needed <= held->capacity) {
        return 1;
    }
    size_t capacity = needed > held->capacity * 2 ? needed : held->capacity * 2;
    char *text = download_allocate(capacity);
    if (text == NULL) {
        return 0;
    }
    if (held->length > 0) {
        memcpy(text, held->text, held->length);
    }
    download_release(held->text);
    held->text = text;
    held->capacity = capacity;
    return 1;
}

int download_header_line_start(header_line *held, const char *line, size_t length) {
    held->length = 0;
    if (!make_room(held, length)) {
        return 0;
    }
    memcpy(held->text, line, length);
    held->length = length;
    return 1;
}

int download_header_line_continue(header_line *held, const char *rest, size_t length) {
    rest = download_trim_header_value(rest, &length);
    while (held->length > 0 && is_blank(held->text[held->length - 1])) {
        held->length--;
    }
    if (!make_room(held, held->length + 1 + length)) {
        return 0;
    }
    held->text[held->length++] = ' ';
    memcpy(held->text + held->length, rest, length);
    held->length += length;
    return 1;
}

void download_header_line_release(header_line *held) {
    download_release(held->text);
    memset(held, 0, sizeof *held);
}
