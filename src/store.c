#include "download/store.h"
#include "download/file.h"
#include "file_internal.h"
#include "file_system.h"
#include "memory_internal.h"
#include "transfer.h"

#include <stdio.h>
#include <string.h>

#define LOCK_FOLDER "locks"
#define STORE_FIND_WAIT_MILLISECONDS 30000u
#define BUSY_FIX "try again once the other process has finished fetching it"

/** folder joined with up to two names below it, NULL when memory ran out. */
static char *joined(const char *folder, const char *first, const char *second) {
    size_t size = strlen(folder) + strlen(first) + (second == NULL ? 0 : strlen(second)) + 3;
    char *path = download_allocate(size);
    if (path != NULL) {
        snprintf(path, size, second == NULL ? "%s/%s" : "%s/%s/%s", folder, first, second == NULL ? "" : second);
    }
    return path;
}

typedef enum stored_state {
    STORED_VERIFIED,
    STORED_NONE,
    STORED_OTHER_BYTES,
    STORED_UNREADABLE,
    STORED_OUT_OF_MEMORY
} stored_state;

static stored_state judge(const char *path, const char *sha256) {
    int exists = download_file_exists(path);
    if (exists <= 0) {
        return exists < 0 ? STORED_OUT_OF_MEMORY : STORED_NONE;
    }
    char present[DOWNLOAD_SHA256_HEX_SIZE];
    hash_result hashed = download_hash_file(path, present);
    if (hashed != HASHED) {
        return hashed == HASH_OUT_OF_MEMORY ? STORED_OUT_OF_MEMORY : STORED_UNREADABLE;
    }
    return strcmp(present, sha256) == 0 ? STORED_VERIFIED : STORED_OTHER_BYTES;
}

static lock_result lock_hash(const char *directory, const char *sha256, unsigned wait, download_file_lock **out_lock);

/** Removes a file holding other bytes; ABSENT once it is gone. */
static download_store_lookup remove_other_bytes(const char *path) {
    int removed = download_remove_file(path);
    return removed > 0 ? DOWNLOAD_STORE_ABSENT : removed < 0 ? DOWNLOAD_STORE_OUT_OF_MEMORY : DOWNLOAD_STORE_UNREADABLE;
}

/**
 * Judges a file found holding other bytes again under the hash's lock, which a holder keeps while it renames the
 * verified file into place, and removes it only if it still holds them.
 */
static stored_state judge_under_lock(const char *directory, const char *sha256, const char *path, int lock_held,
                                     download_store_lookup *removal) {
    download_file_lock *lock = NULL;
    *removal = DOWNLOAD_STORE_ABSENT;
    if (!lock_held) {
        lock_result locked = lock_hash(directory, sha256, STORE_FIND_WAIT_MILLISECONDS, &lock);
        if (locked != LOCK_HELD) {
            return locked == LOCK_OUT_OF_MEMORY ? STORED_OUT_OF_MEMORY : STORED_UNREADABLE;
        }
    }
    stored_state again = judge(path, sha256);
    if (again == STORED_OTHER_BYTES) {
        *removal = remove_other_bytes(path);
    }
    download_unlock_file(lock);
    return again;
}

static download_store_lookup lookup_of(stored_state state) {
    switch (state) {
    case STORED_VERIFIED:
        return DOWNLOAD_STORE_PRESENT;
    case STORED_UNREADABLE:
        return DOWNLOAD_STORE_UNREADABLE;
    case STORED_OUT_OF_MEMORY:
        return DOWNLOAD_STORE_OUT_OF_MEMORY;
    default:
        return DOWNLOAD_STORE_ABSENT;
    }
}

static download_store_lookup find(const char *directory, const char *sha256, int lock_held, char **out_path) {
    *out_path = NULL;
    if (directory == NULL || !download_sha256_is_hex(sha256)) {
        return DOWNLOAD_STORE_UNREADABLE;
    }
    char *path = joined(directory, sha256, NULL);
    if (path == NULL) {
        return DOWNLOAD_STORE_OUT_OF_MEMORY;
    }
    stored_state state = judge(path, sha256);
    download_store_lookup removal = DOWNLOAD_STORE_ABSENT;
    if (state == STORED_OTHER_BYTES) {
        state = judge_under_lock(directory, sha256, path, lock_held, &removal);
    }
    download_store_lookup found = state == STORED_OTHER_BYTES ? removal : lookup_of(state);
    if (found == DOWNLOAD_STORE_PRESENT) {
        *out_path = path;
    } else {
        download_release(path);
    }
    return found;
}

download_store_lookup download_store_find(const char *directory, const char *sha256, char **out_path) {
    return find(directory, sha256, 0, out_path);
}

/** Answers a file the store already holds; 1 when it settled the answer, 0 when the store lacks the file. */
static int answered_from_store(const char *directory, const char *sha256, int lock_held, download_answer *answer,
                               char **out_path) {
    download_store_lookup found = find(directory, sha256, lock_held, out_path);
    if (found == DOWNLOAD_STORE_ABSENT) {
        return 0;
    }
    if (found == DOWNLOAD_STORE_OUT_OF_MEMORY) {
        download_out_of_memory(answer);
    } else if (found == DOWNLOAD_STORE_UNREADABLE && download_lacks_open_files(1)) {
        download_refuse_for_open_files(answer, directory, "could not be read");
    } else if (found == DOWNLOAD_STORE_UNREADABLE) {
        download_refuse(answer, "check that the store's folder can be read",
                        "the stored file of %s in %s could not be read", sha256, directory);
    } else {
        answer->outcome = DOWNLOAD_RECEIVED;
        answer->already_stored = 1;
        memcpy(answer->sha256, sha256, DOWNLOAD_SHA256_HEX_SIZE);
    }
    return 1;
}

static void refuse_lock(lock_result locked, const char *directory, const char *sha256, unsigned wait,
                        download_answer *answer) {
    if (locked == LOCK_OUT_OF_MEMORY) {
        download_out_of_memory(answer);
    } else if (locked == LOCK_TIMED_OUT) {
        download_refuse(answer, BUSY_FIX, "another process kept fetching %s into %s past the %u ms waited", sha256,
                        directory, wait);
    } else if (download_lacks_open_files(1)) {
        download_refuse_for_open_files(answer, directory, "could not be written");
    } else {
        download_refuse(answer, "check that the store's folder can be written",
                        "the lock of %s in %s could not be taken", sha256, directory);
    }
}

/** Takes the hash's lock in the store's lock folder; LOCK_HELD with *out_lock set, or the reason it was not taken. */
static lock_result lock_hash(const char *directory, const char *sha256, unsigned wait, download_file_lock **out_lock) {
    char *folder = joined(directory, LOCK_FOLDER, NULL);
    char *path = joined(directory, LOCK_FOLDER, sha256);
    int made = folder == NULL ? -1 : download_make_folders(folder);
    lock_result locked = path == NULL || made < 0 ? LOCK_OUT_OF_MEMORY
                         : made == 0              ? LOCK_FAILED
                                                  : download_lock_file(path, wait, out_lock);
    download_release(folder);
    download_release(path);
    return locked;
}

static void fetch_holding_lock(const char *directory, const download_request *request, const char *sha256,
                               download_answer *answer, char **out_path) {
    if (answered_from_store(directory, sha256, 1, answer, out_path)) {
        return;
    }
    char *path = joined(directory, sha256, NULL);
    if (path == NULL) {
        download_out_of_memory(answer);
        return;
    }
    download_fetch_into_file(request, path, sha256, answer);
    if (answer->outcome == DOWNLOAD_RECEIVED) {
        *out_path = path;
    } else {
        download_release(path);
    }
}

void download_store_fetch(const char *directory, const download_request *request, const char *sha256,
                          unsigned wait_milliseconds, download_answer *answer, char **out_path) {
    *out_path = NULL;
    if (!download_answer_start(answer)) {
        return;
    }
    if (directory == NULL || !download_sha256_is_hex(sha256)) {
        download_refuse(answer, "name the store's folder and the file by 64 lowercase hex digits",
                        "a store fetch names no folder or no usable sha256");
        return;
    }
    if (answered_from_store(directory, sha256, 0, answer, out_path)) {
        return;
    }
    download_file_lock *lock = NULL;
    lock_result locked = lock_hash(directory, sha256, wait_milliseconds, &lock);
    if (locked != LOCK_HELD) {
        refuse_lock(locked, directory, sha256, wait_milliseconds, answer);
        return;
    }
    fetch_holding_lock(directory, request, sha256, answer, out_path);
    download_unlock_file(lock);
}
