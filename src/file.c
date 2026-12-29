#include "download/file.h"
#include "file_internal.h"
#include "file_system.h"
#include "memory_internal.h"
#include "request.h"
#include "transport.h"
#include "url.h"

#include <stdio.h>
#include <string.h>

#define FILE_CHUNK 65536
#define UNWRITABLE_FIX "free space where the file is written, or name a writable destination"

/** Keeps a file's bytes out of a buffer of the C library, which would free it as it is. */
static void keep_unbuffered(FILE *file) {
    setvbuf(file, NULL, _IONBF, 0);
}

hash_result download_hash_file(const char *path, char out_hex[DOWNLOAD_SHA256_HEX_SIZE]) {
    int out_of_memory;
    FILE *file = download_open_file(path, 0, &out_of_memory);
    if (file == NULL) {
        return out_of_memory ? HASH_OUT_OF_MEMORY : HASH_UNREADABLE;
    }
    keep_unbuffered(file);
    uint8_t *chunk = download_allocate(FILE_CHUNK);
    if (chunk == NULL) {
        fclose(file);
        return HASH_OUT_OF_MEMORY;
    }
    download_sha256 hash;
    download_sha256_start(&hash);
    size_t read;
    while ((read = fread(chunk, 1, FILE_CHUNK, file)) > 0) {
        download_sha256_add(&hash, chunk, read);
    }
    int failed = ferror(file);
    fclose(file);
    download_release(chunk);
    download_sha256_hex(&hash, out_hex);
    download_overwrite(&hash, sizeof hash);
    return failed ? HASH_UNREADABLE : HASHED;
}

static int is_absolute(const char *path) {
#if defined(_WIN32)
    char letter = (char)(path[0] | 0x20);
    int drive = letter >= 'a' && letter <= 'z' && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
    return drive || (path[0] == '\\' && path[1] == '\\');
#else
    return path[0] == '/';
#endif
}

typedef struct partial_file {
    char *path;
    FILE *file;
    int moved;
} partial_file;

static transfer_stop write_bytes(void *context, const uint8_t *bytes, size_t length) {
    partial_file *partial = context;
    return fwrite(bytes, 1, length, partial->file) == length ? STOP_NONE : STOP_UNWRITABLE;
}

static void refuse_unwritable(download_answer *answer, const char *destination, int lacks_files) {
    if (lacks_files) {
        download_refuse_for_open_files(answer, destination, "could not be written");
    } else {
        download_refuse(answer, UNWRITABLE_FIX, "%s could not be written", destination);
    }
    answer->outcome = DOWNLOAD_UNWRITABLE;
}

/** How much of destination is its folder, the separator after it included; 0 for a bare name. */
static size_t folder_length(const char *destination) {
    const char *last = strrchr(destination, '/');
#if defined(_WIN32)
    const char *backslash = strrchr(destination, '\\');
    last = backslash != NULL && (last == NULL || backslash > last) ? backslash : last;
#endif
    return last == NULL ? 0 : (size_t)(last - destination) + 1;
}

/** Writes `<destination's folder>.download-<part>.partial` into path. */
static void name_in_folder(const char *destination, const char *part, char *path, size_t size) {
    snprintf(path, size, "%.*s.download-%s.partial", (int)folder_length(destination), destination, part);
}

/**
 * Names the partial file in destination's folder by a random part alone; 0 with no random part.
 *
 * @implNote The name is short and of fixed length whatever the destination's name, so a destination whose name or path
 * is near its limit (NAME_MAX on POSIX, MAX_PATH before the extended-length prefix on Windows) never has a partial
 * file past it. The random part means no other program can name it in advance and plant something there.
 */
static int name_with_random_part(const char *destination, char *path, size_t size) {
    char random[17];
    if (!download_random_text(random)) {
        return 0;
    }
    name_in_folder(destination, random, path, size);
    return 1;
}

#ifdef DOWNLOAD_TEST_HOOKS
static const char *fixed_partial_part;

void download_use_partial_suffix(const char *suffix) {
    fixed_partial_part = suffix;
}

static int name_partial(const char *destination, char *path, size_t size) {
    if (fixed_partial_part == NULL) {
        return name_with_random_part(destination, path, size);
    }
    name_in_folder(destination, fixed_partial_part, path, size);
    return 1;
}
#else
static int name_partial(const char *destination, char *path, size_t size) {
    return name_with_random_part(destination, path, size);
}
#endif

/**
 * Creates the partial file beside destination; 0 with the answer settled when it cannot be.
 *
 * @implNote Created only where nothing stands, never through a link at its name, and readable by its owner alone: a
 * link planted at the name would otherwise carry the body into whatever file it names, a refused hash or not.
 */
static int open_partial(const char *destination, partial_file *partial, download_answer *answer) {
    size_t size = strlen(destination) + 80;
    partial->file = NULL;
    partial->moved = 0;
    partial->path = download_allocate(size);
    if (partial->path == NULL) {
        download_out_of_memory(answer);
        return 0;
    }
    int named = name_partial(destination, partial->path, size);
    int made = named ? download_make_parent_folders(destination) : 0;
    int out_of_memory = made < 0;
    partial->file = made > 0 ? download_create_file(partial->path, &out_of_memory) : NULL;
    if (partial->file != NULL) {
        keep_unbuffered(partial->file);
        return 1;
    }
    download_release(partial->path);
    partial->path = NULL;
    if (out_of_memory) {
        download_out_of_memory(answer);
    } else {
        refuse_unwritable(answer, destination, download_lacks_open_files(1));
    }
    return 0;
}

/** Closes and removes the partial file unless it was moved into place; -1 when memory ran out removing it. */
static int discard_partial(partial_file *partial) {
    if (partial->file != NULL) {
        fclose(partial->file);
        partial->file = NULL;
    }
    int removed = partial->path == NULL || partial->moved ? 1 : download_remove_file(partial->path);
    download_release(partial->path);
    partial->path = NULL;
    return removed;
}

/** Moves the verified partial file over destination; 1 when it stands there, -1 when memory ran out, 0 otherwise. */
static int move_into_place(partial_file *partial, const char *destination, const char *sha256) {
    int moved = download_move_over(partial->path, destination);
    partial->moved = moved > 0;
    if (moved != 0) {
        return moved;
    }
    char present[DOWNLOAD_SHA256_HEX_SIZE];
    hash_result hashed = download_hash_file(destination, present);
    if (hashed != HASHED) {
        return hashed == HASH_OUT_OF_MEMORY ? -1 : 0;
    }
    return strcmp(present, sha256) == 0 ? 1 : 0;
}

static void settle_received(partial_file *partial, const char *destination, const char *sha256,
                            download_answer *answer) {
    if (sha256 != NULL && strcmp(answer->sha256, sha256) != 0) {
        download_refuse(answer, "never use it: ask the publisher to correct the file or its pinned hash",
                        "the body has SHA-256 %s, but the request pins %s", answer->sha256, sha256);
        answer->outcome = DOWNLOAD_HASH_MISMATCH;
        return;
    }
    int granted = download_grant_created_mode(partial->file, partial->path);
    int lacks_files = granted == 0 && download_lacks_open_files(1);
    int closed = fclose(partial->file) == 0;
    partial->file = NULL;
    if (granted < 0) {
        download_out_of_memory(answer);
        return;
    }
    if (granted == 0 || !closed) {
        refuse_unwritable(answer, destination, lacks_files);
        return;
    }
    int moved = move_into_place(partial, destination, answer->sha256);
    if (moved < 0) {
        download_out_of_memory(answer);
    } else if (moved == 0) {
        refuse_unwritable(answer, destination, download_lacks_open_files(1));
    }
}

static void settle(const download_request *request, partial_file *partial, const char *destination,
                   const char *sha256, download_answer *answer) {
    if (answer->outcome == DOWNLOAD_RECEIVED) {
        settle_received(partial, destination, sha256, answer);
    }
    if (answer->outcome == DOWNLOAD_NOT_MODIFIED && request->etag == NULL && request->last_modified == NULL) {
        char shown[DOWNLOAD_SHOWN_URL_SIZE];
        download_refuse(answer, "send the etag or last_modified the last stored answer carried, or neither",
                        "%s answered 304 to a request that carried no etag or last_modified",
                        download_show_url(request->url, shown));
    }
    if (discard_partial(partial) < 0) {
        download_out_of_memory(answer);
    }
}

static int is_usable_order(const download_request *request, const char *destination, const char *sha256,
                           download_answer *answer) {
    if (request == NULL || request->size < DOWNLOAD_REQUEST_FIRST_SHAPE) {
        download_refuse(answer, "send a request whose size covers its first shape",
                        "the request is smaller than its first shape");
        return 0;
    }
    if (destination == NULL || !is_absolute(destination)) {
        download_refuse(answer, "name the destination by an absolute path", "the destination is not an absolute path");
        return 0;
    }
    if (sha256 != NULL && !download_sha256_is_hex(sha256)) {
        download_refuse(answer, "pin the file by 64 lowercase hex digits, or by none",
                        "the pinned sha256 is not 64 lowercase hex digits");
        return 0;
    }
    return 1;
}

void download_fetch_into_file(const download_request *request, const char *destination, const char *sha256,
                              download_answer *answer) {
    if (!download_answer_start(answer) || !is_usable_order(request, destination, sha256, answer)) {
        return;
    }
    partial_file partial;
    if (!open_partial(destination, &partial, answer)) {
        download_release(partial.path);
        return;
    }
    transfer_consumer consumer = {&partial, 0, 1, NULL, write_bytes, NULL};
    download_run(request, answer, &consumer);
    settle(request, &partial, destination, sha256, answer);
}
