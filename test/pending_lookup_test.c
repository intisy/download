#include <winsock2.h>
#include <ws2tcpip.h>

#include <stdio.h>
#include <string.h>
#include <windows.h>

#include "check.h"
#include "download/cancel.h"
#include "download/fetch.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#include "thread_support.h"

#define ENDED_AFTER_MILLISECONDS 500u
#define ANSWERED_WITHIN_MILLISECONDS 1500u
#define JUMP_LENGTH 12

/**
 * @file
 * On Windows, a request whose name, or whose proxy's, is still looked up ends when it is told to. In this process alone
 * GetAddrInfoExW is one whose answer never comes, so no DNS server is asked.
 */

static volatile LONG lookups_begun;

static INT WSAAPI look_up_for_ever(PCWSTR name, PCWSTR service, DWORD provider, LPGUID provider_id,
                                   const ADDRINFOEXW *hints, PADDRINFOEXW *found, struct timeval *limit,
                                   LPOVERLAPPED pending, LPLOOKUPSERVICE_COMPLETION_ROUTINE completed, LPHANDLE handle) {
    (void)name;
    (void)service;
    (void)provider;
    (void)provider_id;
    (void)hints;
    (void)limit;
    (void)completed;
    (void)handle;
    *found = NULL;
    CHECK(pending != NULL);
    InterlockedIncrement(&lookups_begun);
    return WSA_IO_PENDING;
}

/** Writes over the function's first bytes `mov rax, look_up_for_ever; jmp rax`. */
static int replace_the_lookup(void) {
    INT(WSAAPI *replacement)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, struct timeval *,
                             LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE) = look_up_for_ever;
    unsigned char jump[JUMP_LENGTH] = {0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0};
    HMODULE sockets = GetModuleHandleW(L"ws2_32.dll");
    void *lookup = sockets == NULL ? NULL : (void *)GetProcAddress(sockets, "GetAddrInfoExW");
    DWORD protection;
    memcpy(jump + 2, &replacement, sizeof replacement);
    if (lookup == NULL || !VirtualProtect(lookup, sizeof jump, PAGE_EXECUTE_READWRITE, &protection)) {
        return 0;
    }
    memcpy(lookup, jump, sizeof jump);
    return VirtualProtect(lookup, sizeof jump, protection, &protection) &&
           FlushInstructionCache(GetCurrentProcess(), lookup, sizeof jump);
}

static void stop_once_a_lookup_runs(void *argument) {
    while (InterlockedCompareExchange(&lookups_begun, 0, 0) == 0) {
        http_pause(10);
    }
    http_pause(ENDED_AFTER_MILLISECONDS);
    download_cancel_stop(argument);
}

static void expect_ended_early(const download_request *request, download_outcome outcome, const char *what) {
    download_answer answer = empty_answer();
    unsigned long long started = http_now_milliseconds();
    download_fetch_into_memory(request, &answer);
    unsigned long long took = http_now_milliseconds() - started;
    printf("%s: outcome %d after %llu ms, %ld lookups\n", what, (int)answer.outcome, took, lookups_begun);
    CHECK(answer.outcome == outcome && lookups_begun > 0 && took < ANSWERED_WITHIN_MILLISECONDS);
    download_answer_release(&answer);
    InterlockedExchange(&lookups_begun, 0);
}

static void the_deadline_ends_the_lookup(const char *what) {
    download_request request = limited_request_for("https://silent.invalid/", ENDED_AFTER_MILLISECONDS, 100);
    expect_ended_early(&request, DOWNLOAD_CUT_OFF, what);
}

static void a_stopped_token_ends_the_lookup(void) {
    download_request request = limited_request_for("https://silent.invalid/", NOT_TIMED_MILLISECONDS, 100);
    download_cancel *token = download_cancel_create();
    test_thread_start stop = {stop_once_a_lookup_runs, token};
    test_thread stopping;
    request.cancel = token;
    CHECK(test_thread_run(&stopping, &stop));
    expect_ended_early(&request, DOWNLOAD_CANCELLED, "a stopped token");
    test_thread_join(stopping);
    download_cancel_release(token);
}

int main(void) {
    WSADATA data;
    CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    if (!replace_the_lookup()) {
        fprintf(stderr, "pending_lookup_test: the lookup could not be replaced\n");
        return 1;
    }
    the_deadline_ends_the_lookup("the deadline");
    a_stopped_token_ends_the_lookup();
    download_windows_use_system_proxy(L"silent.invalid:8080", NULL);
    the_deadline_ends_the_lookup("the deadline, behind a system proxy");
    download_windows_use_system_proxy(NULL, NULL);
    return check_summary("pending_lookup_test");
}
