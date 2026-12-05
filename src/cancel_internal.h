#ifndef DOWNLOAD_CANCEL_INTERNAL_H
#define DOWNLOAD_CANCEL_INTERNAL_H

#include "download/cancel.h"

typedef enum cancel_claim {
    CANCEL_CLAIMED,
    CANCEL_BUSY
} cancel_claim;

/** Claims the token for one transfer; BUSY while another transfer holds it. A NULL token is always claimed. */
cancel_claim download_cancel_claim(download_cancel *token);

/** Gives the token back and forgets its action. */
void download_cancel_unclaim(download_cancel *token);

/**
 * Sets what a stop does to the running transfer, run on the stopping thread with the token's lock held, so it never
 * races its own removal. 0, and nothing set, when the token is already stopped; a NULL action clears it.
 */
int download_cancel_set_action(download_cancel *token, void (*action)(void *context), void *context);

#endif
