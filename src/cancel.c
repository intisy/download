#include "cancel_internal.h"
#include "memory_internal.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
typedef SRWLOCK cancel_lock;
#define lock_start(lock) InitializeSRWLock(lock)
#define lock_hold(lock) AcquireSRWLockExclusive(lock)
#define lock_free(lock) ReleaseSRWLockExclusive(lock)
#define lock_end(lock) ((void)(lock))
#else
#include <pthread.h>
typedef pthread_mutex_t cancel_lock;
#define lock_start(lock) pthread_mutex_init(lock, NULL)
#define lock_hold(lock) pthread_mutex_lock(lock)
#define lock_free(lock) pthread_mutex_unlock(lock)
#define lock_end(lock) pthread_mutex_destroy(lock)
#endif

struct download_cancel {
    cancel_lock lock;
    int stopped;
    int claimed;
    void (*action)(void *context);
    void *context;
};

download_cancel *download_cancel_create(void) {
    download_cancel *token = download_allocate(sizeof *token);
    if (token != NULL) {
        memset(token, 0, sizeof *token);
        lock_start(&token->lock);
    }
    return token;
}

void download_cancel_stop(download_cancel *token) {
    if (token == NULL) {
        return;
    }
    lock_hold(&token->lock);
    token->stopped = 1;
    if (token->action != NULL) {
        token->action(token->context);
    }
    lock_free(&token->lock);
}

int download_cancel_is_stopped(download_cancel *token) {
    if (token == NULL) {
        return 0;
    }
    lock_hold(&token->lock);
    int stopped = token->stopped;
    lock_free(&token->lock);
    return stopped;
}

void download_cancel_release(download_cancel *token) {
    if (token != NULL) {
        lock_end(&token->lock);
        download_release(token);
    }
}

cancel_claim download_cancel_claim(download_cancel *token) {
    if (token == NULL) {
        return CANCEL_CLAIMED;
    }
    lock_hold(&token->lock);
    cancel_claim claim = token->claimed ? CANCEL_BUSY : CANCEL_CLAIMED;
    token->claimed = 1;
    lock_free(&token->lock);
    return claim;
}

void download_cancel_unclaim(download_cancel *token) {
    if (token == NULL) {
        return;
    }
    lock_hold(&token->lock);
    token->claimed = 0;
    token->action = NULL;
    token->context = NULL;
    lock_free(&token->lock);
}

int download_cancel_set_action(download_cancel *token, void (*action)(void *context), void *context) {
    if (token == NULL) {
        return 1;
    }
    lock_hold(&token->lock);
    int running = !token->stopped || action == NULL;
    token->action = running ? action : NULL;
    token->context = running ? context : NULL;
    lock_free(&token->lock);
    return running;
}
