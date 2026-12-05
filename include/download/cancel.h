#ifndef DOWNLOAD_CANCEL_H
#define DOWNLOAD_CANCEL_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A cancellation token: a transfer that names it ends as DOWNLOAD_CANCELLED once any thread stops it. A host binds its
 * own cancellation to it by calling download_cancel_stop from that cancellation's callback.
 *
 * @implNote A token serves one transfer at a time; a request naming a token another transfer is using is refused, so
 * a stop never reaches a transfer its caller did not mean.
 */
typedef struct download_cancel download_cancel;

/** A new token, not stopped; NULL when memory ran out. Released with download_cancel_release. */
download_cancel *download_cancel_create(void);

/** Stops the token and the transfer using it, from any thread. A token once stopped stays stopped. */
void download_cancel_stop(download_cancel *token);

int download_cancel_is_stopped(download_cancel *token);

/** Releases the token; no transfer may be using it. */
void download_cancel_release(download_cancel *token);

#ifdef __cplusplus
}
#endif

#endif
