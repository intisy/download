#ifndef DOWNLOAD_SHA256_H
#define DOWNLOAD_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DOWNLOAD_SHA256_SIZE 32
#define DOWNLOAD_SHA256_HEX_SIZE 65

typedef struct download_sha256 {
    uint32_t state[8];
    uint64_t length;
    uint8_t block[64];
    size_t filled;
} download_sha256;

void download_sha256_start(download_sha256 *hash);

void download_sha256_add(download_sha256 *hash, const uint8_t *bytes, size_t length);

/** Ends the hash and writes its 32 byte digest. The hash is spent: start it again before reuse. */
void download_sha256_finish(download_sha256 *hash, uint8_t out_digest[DOWNLOAD_SHA256_SIZE]);

/** download_sha256_finish written as 64 lowercase hex digits and a NUL. */
void download_sha256_hex(download_sha256 *hash, char out_hex[DOWNLOAD_SHA256_HEX_SIZE]);

/** Whether text is a sha256 as this library names one: exactly 64 lowercase hex digits. */
int download_sha256_is_hex(const char *text);

#ifdef __cplusplus
}
#endif

#endif
