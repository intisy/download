#ifndef DOWNLOAD_TEST_SCRATCH_H
#define DOWNLOAD_TEST_SCRATCH_H

#include <stddef.h>

/** Makes folder empty: removes the files directly in it and its child folders' files, then makes it. */
void scratch_start(const char *folder);

/** How many entries directly in folder have fragment in their name. */
size_t scratch_count_named(const char *folder, const char *fragment);

int scratch_file_exists(const char *path);

/** Removes the file or link at path. */
void scratch_remove(const char *path);

/** Writes length bytes to path, replacing it; 1 when written. */
int scratch_write(const char *path, const char *bytes, size_t length);

/** Reads up to capacity bytes of path; how many, or -1 when it cannot be read. */
long scratch_read(const char *path, char *bytes, size_t capacity);

unsigned long scratch_process_id(void);

/**
 * Plants a symbolic link at link naming target: 1 when planted, 0 when this system refuses an unprivileged link, in
 * which case nothing is planted.
 */
int scratch_plant_link(const char *link, const char *target);

#endif
