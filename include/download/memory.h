#ifndef DOWNLOAD_MEMORY_H
#define DOWNLOAD_MEMORY_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Overwrites and frees a block the library answered, such as a stored file's path; NULL does nothing. It takes only
 * such a block, and such a block goes only here, never to free: the pointer stands behind the block's length, not at
 * the start of what was allocated.
 */
void download_release(void *block);

#ifdef __cplusplus
}
#endif

#endif
