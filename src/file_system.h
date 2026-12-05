#ifndef DOWNLOAD_FILE_SYSTEM_H
#define DOWNLOAD_FILE_SYSTEM_H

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

void download_remove_file(const char *path);

/** 1 when a file stands at path, 0 when none does, -1 when memory ran out. */
int download_file_exists(const char *path);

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
