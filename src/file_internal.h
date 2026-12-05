#ifndef DOWNLOAD_FILE_INTERNAL_H
#define DOWNLOAD_FILE_INTERNAL_H

#include "download/sha256.h"

typedef enum hash_result {
    HASHED,
    HASH_UNREADABLE,
    HASH_OUT_OF_MEMORY
} hash_result;

/** The sha256 of the file at path, as 64 lowercase hex digits. */
hash_result download_hash_file(const char *path, char out_hex[DOWNLOAD_SHA256_HEX_SIZE]);

#endif
