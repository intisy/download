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

int download_header_is_allowed(const char *name, size_t name_length, const char *value, size_t value_length) {
    int is_allowed = name_length > 0;
    for (size_t index = 0; is_allowed && index < name_length; index++) {
        is_allowed = is_name_letter(name[index]);
    }
    for (size_t index = 0; is_allowed && index < value_length; index++) {
        is_allowed = is_value_byte(value[index]);
    }
    return is_allowed;
}
