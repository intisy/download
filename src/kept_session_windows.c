#include "kept_session_windows.h"
#include "hooks.h"

#include <windows.h>
#include <winhttp.h>

/** Says in the process's own atom table, which no other process sees, that a copy of the library keeps a session. */
#define KEPT_MARK L"github.com/intisy/download keeps a WinHTTP session"

static SRWLOCK kept_lock = SRWLOCK_INIT;
static int is_kept;

#if defined(DOWNLOAD_TEST_HOOKS)
static int refusals_left;

void download_windows_refuse_kept_session(int count) {
    refusals_left = count;
}

static int is_refused_for_a_test(void) {
    return refusals_left > 0 && refusals_left-- > 0;
}
#else
static int is_refused_for_a_test(void) {
    return 0;
}
#endif

/** Lets WinHTTP outlast the module that carries this copy, since the session does. */
static int pin_winhttp(void) {
    HMODULE winhttp = NULL;
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"winhttp.dll", &winhttp);
}

/** @implNote Copies that ask at the same moment each open one; there are never more than copies. */
static int open_and_mark(void) {
    if (is_refused_for_a_test() || !pin_winhttp()) {
        return 0;
    }
    HINTERNET session = WinHttpOpen(L"download", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    if (session != NULL && AddAtomW(KEPT_MARK) == 0) {
        WinHttpCloseHandle(session);
        return 0;
    }
    return session != NULL;
}

void download_keep_session(void) {
    AcquireSRWLockExclusive(&kept_lock);
    is_kept = is_kept || FindAtomW(KEPT_MARK) != 0 || open_and_mark();
    ReleaseSRWLockExclusive(&kept_lock);
}
