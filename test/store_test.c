#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/memory.h"
#include "download/store.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#include "file_system.h"
#include "scratch.h"
#include "thread_support.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <spawn.h>
#include <sys/wait.h>
#endif

#ifndef DOWNLOAD_TEST_SCRATCH
#error "DOWNLOAD_TEST_SCRATCH names the folder a test may write into"
#endif

#define BODY_LENGTH 20000
#define STALL_MILLISECONDS 1500u
#define WAIT_MILLISECONDS 30000u
#define FETCHED_EXIT 10
#define FROM_STORE_EXIT 11
#define FAILED_EXIT 1

static char body[BODY_LENGTH];
static char body_sha256[DOWNLOAD_SHA256_HEX_SIZE];

static void prepare_body(void) {
    for (size_t index = 0; index < BODY_LENGTH; index++) {
        body[index] = (char)('A' + index % 26);
    }
    download_sha256 hash;
    download_sha256_start(&hash);
    download_sha256_add(&hash, (const uint8_t *)body, BODY_LENGTH);
    download_sha256_hex(&hash, body_sha256);
}

/** Fetches the body's hash into the store through url; FETCHED_EXIT, FROM_STORE_EXIT or FAILED_EXIT. */
static int fetch_into_store(const char *store, const char *url) {
    download_request request = limited_request_for(url, 20000, BODY_LENGTH);
    download_answer answer = empty_answer();
    char *path = NULL;
    download_store_fetch(store, &request, body_sha256, WAIT_MILLISECONDS, &answer, &path);
    int outcome = answer.outcome != DOWNLOAD_RECEIVED || path == NULL ? FAILED_EXIT
                  : answer.already_stored                           ? FROM_STORE_EXIT
                                                                    : FETCHED_EXIT;
    if (outcome == FAILED_EXIT) {
        fprintf(stderr, "a store fetch answered outcome %d: %s\n", (int)answer.outcome, answer.detail);
    }
    download_release(path);
    download_answer_release(&answer);
    return outcome;
}

#if defined(_WIN32)
typedef HANDLE child_process;

static int spawn_child(const char *store, const char *url, child_process *child) {
    char program[MAX_PATH];
    char command[4096];
    GetModuleFileNameA(NULL, program, sizeof program);
    snprintf(command, sizeof command, "\"%s\" child \"%s\" \"%s\"", program, store, url);
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    memset(&startup, 0, sizeof startup);
    startup.cb = sizeof startup;
    if (!CreateProcessA(program, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        return 0;
    }
    CloseHandle(process.hThread);
    *child = process.hProcess;
    return 1;
}

static int wait_child(child_process child) {
    DWORD code = FAILED_EXIT;
    WaitForSingleObject(child, INFINITE);
    GetExitCodeProcess(child, &code);
    CloseHandle(child);
    return (int)code;
}
#else
extern char **environ;
typedef pid_t child_process;

static const char *own_program;

static int spawn_child(const char *store, const char *url, child_process *child) {
    char *arguments[] = {(char *)own_program, "child", (char *)store, (char *)url, NULL};
    return posix_spawn(child, own_program, NULL, NULL, arguments, environ) == 0;
}

static int wait_child(child_process child) {
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) {
        return FAILED_EXIT;
    }
    return WEXITSTATUS(status);
}
#endif

/**
 * Two processes want one hash while the server stalls its answer: the first holds the hash's lock and fetches, the
 * second waits on the lock and then reads the stored file, so the server sees exactly one request.
 */
static void two_processes_fetching_one_hash_download_it_once(const char *store, const char *url,
                                                              http_fixture *server) {
    child_process child;
    int spawned = spawn_child(store, url, &child);
    CHECK(spawned);
    if (!spawned) {
        return;
    }
    http_pause(200);
    int own = fetch_into_store(store, url);
    int other = wait_child(child);
    CHECK(own != FAILED_EXIT && other != FAILED_EXIT);
    CHECK((own == FETCHED_EXIT) + (other == FETCHED_EXIT) == 1);
    CHECK((own == FROM_STORE_EXIT) + (other == FROM_STORE_EXIT) == 1);
    char *log = http_fixture_stop(server);
    size_t requests = log == NULL ? 0 : occurrences(log, "GET /blob ");
    if (requests != 1) {
        fprintf(stderr, "the server saw %zu requests for one hash (exits %d and %d)\n", requests, own, other);
    }
    CHECK(requests == 1);
    free(log);
}

static void a_stored_file_holding_other_bytes_is_removed_when_found(const char *store) {
    char path[1200];
    snprintf(path, sizeof path, "%s/%s", store, body_sha256);
    CHECK(scratch_write(path, "tampered", 8));
    char *found = NULL;
    CHECK(download_store_find(store, body_sha256, &found) == DOWNLOAD_STORE_ABSENT && found == NULL);
    CHECK(!scratch_file_exists(path));
}

typedef struct finding {
    const char *store;
    download_store_lookup found;
} finding;

static void find_in_store(void *argument) {
    finding *search = argument;
    char *path = NULL;
    search->found = download_store_find(search->store, body_sha256, &path);
    download_release(path);
}

/**
 * A holder of the hash's lock is about to rename the verified file over a stale one; a find meeting the stale bytes
 * meanwhile waits for the lock and judges the file again, so it never deletes what the holder has just placed.
 */
static void a_find_meeting_other_bytes_under_a_held_lock_waits_and_keeps_the_verified_file(const char *store) {
    char locks[1200];
    char lock_path[1300];
    char path[1200];
    snprintf(locks, sizeof locks, "%s/locks", store);
    snprintf(lock_path, sizeof lock_path, "%s/%s", locks, body_sha256);
    snprintf(path, sizeof path, "%s/%s", store, body_sha256);
    CHECK(download_make_folders(locks) == 1);
    download_file_lock *lock = NULL;
    CHECK(download_lock_file(lock_path, 1000, &lock) == LOCK_HELD);
    CHECK(scratch_write(path, "stale", 5));
    finding search = {store, DOWNLOAD_STORE_UNREADABLE};
    test_thread_start start = {find_in_store, &search};
    test_thread thread;
    CHECK(test_thread_run(&thread, &start));
    http_pause(500);
    CHECK(scratch_write(path, body, BODY_LENGTH));
    download_unlock_file(lock);
    test_thread_join(thread);
    if (search.found != DOWNLOAD_STORE_PRESENT) {
        fprintf(stderr, "a find under a held lock answered %d\n", (int)search.found);
    }
    CHECK(search.found == DOWNLOAD_STORE_PRESENT);
    CHECK(scratch_file_exists(path));
}

static void a_store_finds_what_it_holds_by_hash(const char *store) {
    char *found = NULL;
    CHECK(download_store_find(store, body_sha256, &found) == DOWNLOAD_STORE_PRESENT && found != NULL);
    download_release(found);
    CHECK(download_store_find(store, "0000000000000000000000000000000000000000000000000000000000000000", &found) ==
          DOWNLOAD_STORE_ABSENT);
    CHECK(download_store_find(store, "not-a-hash", &found) == DOWNLOAD_STORE_UNREADABLE);
}

int main(int count, char **arguments) {
    download_allow_plain_http(1);
    prepare_body();
    if (count == 4 && strcmp(arguments[1], "child") == 0) {
        return fetch_into_store(arguments[2], arguments[3]);
    }
#if !defined(_WIN32)
    own_program = arguments[0];
#else
    (void)arguments;
#endif
    char store[1024];
    snprintf(store, sizeof store, "%s/store-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    scratch_start(store);
    const http_route routes[] = {
        {"/blob", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, STALL_MILLISECONDS, 0, NULL, NULL}};
    http_fixture *server = http_fixture_start(routes, 1);
    CHECK(server != NULL);
    if (server == NULL) {
        return check_summary("store_test");
    }
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", http_fixture_port(server), "/blob");
    two_processes_fetching_one_hash_download_it_once(store, url, server);
    http_fixture_free(server);
    a_store_finds_what_it_holds_by_hash(store);
    a_stored_file_holding_other_bytes_is_removed_when_found(store);
    a_find_meeting_other_bytes_under_a_held_lock_waits_and_keeps_the_verified_file(store);
    return check_summary("store_test");
}
