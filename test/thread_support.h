#ifndef DOWNLOAD_TEST_THREAD_SUPPORT_H
#define DOWNLOAD_TEST_THREAD_SUPPORT_H

#if defined(_WIN32)
#include <windows.h>
typedef HANDLE test_thread;
#else
#include <pthread.h>
typedef pthread_t test_thread;
#endif

typedef void (*test_thread_body)(void *argument);

typedef struct test_thread_start {
    test_thread_body body;
    void *argument;
} test_thread_start;

#if defined(_WIN32)
static DWORD WINAPI test_thread_entry(LPVOID argument) {
    test_thread_start *start = argument;
    start->body(start->argument);
    return 0;
}

static inline int test_thread_run(test_thread *thread, test_thread_start *start) {
    *thread = CreateThread(NULL, 0, test_thread_entry, start, 0, NULL);
    return *thread != NULL;
}

static inline void test_thread_join(test_thread thread) {
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
}
#else
static void *test_thread_entry(void *argument) {
    test_thread_start *start = argument;
    start->body(start->argument);
    return NULL;
}

static inline int test_thread_run(test_thread *thread, test_thread_start *start) {
    return pthread_create(thread, NULL, test_thread_entry, start) == 0;
}

static inline void test_thread_join(test_thread thread) {
    pthread_join(thread, NULL);
}
#endif

#endif
