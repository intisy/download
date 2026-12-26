#ifndef DOWNLOAD_MEMORY_H
#define DOWNLOAD_MEMORY_H

#ifdef __cplusplus
extern "C" {
#endif

/** Overwrites and frees a block the library answered, such as a stored file's path; NULL does nothing. */
void download_release(void *block);

#ifdef __cplusplus
}
#endif

#endif
