#include "download/store.h"
#include "download/file.h"
#include "file_internal.h"
#include "file_system.h"
#include "memory_internal.h"
#include "transfer.h"

#include <stdio.h>
#include <string.h>

#define LOCK_FOLDER "locks"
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

download_store_lookup download_store_find(const char *directory, const char *sha256, char **out_path) {
    *out_path = NULL;
    if (directory == NULL || !download_sha256_is_hex(sha256)) {
        return DOWNLOAD_STORE_UNREADABLE;
    }
    char *path = joined(directory, sha256, NULL);
    if (path == NULL) {
        return DOWNLOAD_STORE_OUT_OF_MEMORY;
    }
    int exists = download_file_exists(path);
    char present[DOWNLOAD_SHA256_HEX_SIZE];
    hash_result hashed = exists > 0 ? download_hash_file(path, present) : HASH_UNREADABLE;
    if (exists > 0 && hashed == HASHED && strcmp(present, sha256) == 0) {
        *out_path = path;
        return DOWNLOAD_STORE_PRESENT;
    }
    if (exists > 0 && hashed == HASHED) {
        download_remove_file(path);
    }
    download_release(path);
    if (exists < 0 || hashed == HASH_OUT_OF_MEMORY) {
        return DOWNLOAD_STORE_OUT_OF_MEMORY;
    }
    return exists > 0 ? (hashed == HASHED ? DOWNLOAD_STORE_ABSENT : DOWNLOAD_STORE_UNREADABLE) : DOWNLOAD_STORE_ABSENT;
}

/** Answers a file the store already holds; 1 when it settled the answer, 0 when the store lacks the file. */
static int answered_from_store(const char *directory, const char *sha256, download_answer *answer, char **out_path) {
    download_store_lookup found = download_store_find(directory, sha256, out_path);
    if (found == DOWNLOAD_STORE_ABSENT) {
        return 0;
    }
    if (found == DOWNLOAD_STORE_OUT_OF_MEMORY) {
        download_out_of_memory(answer);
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
    if (answered_from_store(directory, sha256, answer, out_path)) {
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
    if (answered_from_store(directory, sha256, answer, out_path)) {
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
