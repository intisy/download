#ifndef DOWNLOAD_PROXY_H
#define DOWNLOAD_PROXY_H

#include "transfer.h"
#include "url.h"

typedef enum proxy_way {
    PROXY_OF_THE_SYSTEM,
    PROXY_NONE,
    PROXY_NAMED
} proxy_way;

/**
 * How one hop leaves. PROXY_NAMED goes through `scheme`://`host`:`port`, with `user` and `password` both given or both
 * NULL, which the request named, or `variable` of the environment. `value` is the variable's own text, which the user
 * and the password point into. A proxy the system names has a `host` only once the stack told it, and then no port.
 */
typedef struct hop_proxy {
    proxy_way way;
    const char *variable;
    const char *scheme;
    char host[DOWNLOAD_HOST_LIMIT];
    unsigned port;
    const char *user;
    const char *password;
    char *value;
} hop_proxy;

/**
 * Chooses how the hop to url leaves: through the proxy the request names; else, for this machine and plain http,
 * through none; else as the environment's variables say, by the rules in docs/platforms.md; else as the system says. 0
 * with the answer settled when a variable names no proxy that can be used or memory ran out. Released with
 * download_release_proxy either way.
 *
 * @implNote The variables are read here for libcurl too, which could read them itself: which entries of NO_PROXY count
 * differs between its versions, and what it reports of a value it cannot read holds the password.
 */
int download_choose_proxy(const transfer *state, const char *url, hop_proxy *proxy);

void download_release_proxy(hop_proxy *proxy);

/** Settles a hop whose proxy answered the CONNECT with status, which was no 2xx. */
void download_refuse_tunnel(const transfer *state, const hop_proxy *proxy, long status);

/** Marks the answer, already refused, with the request's own proxy as one that cannot be used. */
void download_mark_unusable_proxy(download_answer *answer, const char *proxy);

/** Settles a hop whose proxy refused it for `reason` before a tunnel stood, over the login when `wants_sign_in`. */
void download_refuse_by_proxy(const transfer *state, const hop_proxy *proxy, int wants_sign_in, const char *reason);

/** Settles a hop whose proxy was not reached, for `reason`. */
void download_refuse_unreached_proxy(const transfer *state, const hop_proxy *proxy, const char *reason);

/** Tells of an answer already cut off by a time limit that the hop's proxy was not reached by then. */
void download_blame_unreached_proxy(const transfer *state, const hop_proxy *proxy);

/** Settles a hop that failed for `reason`, telling the variable that named its proxy. */
void download_refuse_unfetched(const transfer *state, const hop_proxy *proxy, const char *reason);

#endif
