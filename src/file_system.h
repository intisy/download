#ifndef DOWNLOAD_FILE_SYSTEM_H
#define DOWNLOAD_FILE_SYSTEM_H

#include <stdint.h>
#include <stdio.h>

/**
 * @file
 * The few file operations the file path and the store need, on UTF-8 paths, one definition per platform.
 */

/** Opens path to read or to write from empty; NULL with *out_of_memory set when memory ran out. */
FILE *download_open_file(const char *path, int for_writing, int *out_of_memory);

/** Makes path's folder and every folder above it; 1 when they stand, -1 when memory ran out, 0 otherwise. */
int download_make_parent_folders(const char *path);

/** Makes the folder at path and every one above it; 1 when it stands, -1 when memory ran out, 0 otherwise. */
int download_make_folders(const char *path);

/** Renames from over to, replacing what stood there, durably; 1 when moved, -1 when memory ran out, 0 otherwise. */
int download_move_over(const char *from, const char *to);

/**
 * Creates path to write, only when nothing stands there: a planted file or a link at that name is never opened or
 * followed. Readable by its owner alone. NULL with *out_of_memory set when memory ran out.
 */
FILE *download_create_file(const char *path, int *out_of_memory);

/**
 * Gives the file open at path, created owner-only, the mode a file the process creates would have, 0666 less the
 * umask, as it is about to be put in place; 1 when given, -1 when memory ran out, 0 otherwise. On Windows the file
 * inherits its folder's access rules when it is created, and nothing is changed here.
 *
 * @implNote The umask is read from a file created beside path for that purpose: umask() reads it only by changing it,
 * for the whole process at once, which another thread creating a file meanwhile would see.
 */
int download_grant_created_mode(FILE *file, const char *path);

/** Writes 16 random lowercase hex digits and a NUL from the system's random source; 0 when it cannot be read. */
int download_random_text(char out[17]);

/** Removes the file at path; 1 when none stands there after, -1 when memory ran out first, 0 otherwise. */
int download_remove_file(const char *path);

/** 1 when a file stands at path, 0 when none does, -1 when memory ran out. */
int download_file_exists(const char *path);

/** Whether this process may open fewer than `needed` more files, 32 at most; never on Windows, which sets no limit. */
int download_lacks_open_files(int needed);

/** How many files this process may have open; 0 on Windows. */
uint64_t download_open_file_limit(void);

unsigned long download_process_id(void);

/** A number no other call in this process answers, for naming a partial file. */
unsigned long download_next_number(void);

void download_pause(unsigned milliseconds);

unsigned long long download_now_milliseconds(void);

typedef struct download_file_lock download_file_lock;

typedef enum lock_result {
    LOCK_HELD,
    LOCK_TIMED_OUT,
    LOCK_FAILED,
    LOCK_OUT_OF_MEMORY
} lock_result;

/**
 * Takes the exclusive lock on the file at path, made if absent, waiting up to wait_milliseconds while another holder
 * keeps it; the lock is per open file, so two threads of one process exclude each other as two processes do.
 */
lock_result download_lock_file(const char *path, unsigned wait_milliseconds, download_file_lock **out_lock);

void download_unlock_file(download_file_lock *lock);

#endif
