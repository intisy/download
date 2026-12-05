#ifndef DOWNLOAD_FILE_H
#define DOWNLOAD_FILE_H

#include "download/fetch.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Fetches a 2xx body into `destination`, an absolute path whose folders are made, under `sha256`, 64 lowercase hex
 * digits, or NULL to take any body and report its hash. The body is written to a partial file beside the destination,
 * named per process and per call and hashed as it is written, and renamed over the destination only once its hash
 * matches: HASH_MISMATCH and every other failure remove the partial file and leave the destination as it stood. A 304
 * to a request that carried no validator is REFUSED.
 *
 * @implNote On Windows a rename onto a file another process holds open fails, and when two programs share one folder
 * that file is the very one being written, so a destination already holding the pinned bytes is accepted.
 */
void download_fetch_into_file(const download_request *request, const char *destination, const char *sha256,
                              download_answer *answer);

#ifdef __cplusplus
}
#endif

#endif
