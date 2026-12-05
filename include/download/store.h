#ifndef DOWNLOAD_STORE_H
#define DOWNLOAD_STORE_H

#include "download/fetch.h"
#include "download/memory.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum download_store_lookup {
    DOWNLOAD_STORE_PRESENT,
    DOWNLOAD_STORE_ABSENT,
    DOWNLOAD_STORE_UNREADABLE,
    DOWNLOAD_STORE_OUT_OF_MEMORY
} download_store_lookup;

/**
 * Finds the file of `sha256` in the store at `directory`, hashing it first: PRESENT with its path, released with
 * download_release; ABSENT when there is none, or when the file under that name holds other bytes, which is removed
 * once it still holds them under the hash's lock (waited for up to 30 seconds), so a file another process has just
 * verified and placed is never removed.
 *
 * @implNote Reading is by hash only, which is what makes a store safe to share between programs: a hash answers for
 * its bytes whoever wrote them.
 */
download_store_lookup download_store_find(const char *directory, const char *sha256, char **out_path);

/**
 * Answers the file of `sha256` from the store at `directory`, fetching it through download_fetch_into_file when the
 * store lacks it. A process fetching a hash holds that hash's lock, so another process wanting it waits up to
 * `wait_milliseconds` and then reads the first one's result instead of fetching it again; a wait that runs out is
 * REFUSED. RECEIVED carries the file's path in `*out_path`, released with download_release, and `already_stored` when
 * no transfer was made.
 */
void download_store_fetch(const char *directory, const download_request *request, const char *sha256,
                          unsigned wait_milliseconds, download_answer *answer, char **out_path);

#ifdef __cplusplus
}
#endif

#endif
