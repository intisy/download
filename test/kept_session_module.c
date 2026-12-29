#include "download/fetch.h"
#include "hooks.h"
#include "request_support.h"

#define ANSWER_LIMIT 64

/** A DLL that carries its own copy of the library, as a program's plugins do. */

/** The status answered for `url`, or 0 when it answered none; `outcome` is how the request ended. */
__declspec(dllexport) int fetch_status(const char *url, int *outcome) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, ANSWER_LIMIT);
    download_answer answer = empty_answer();
    download_fetch_into_memory(&request, &answer);
    int status = answer.status;
    *outcome = (int)answer.outcome;
    download_answer_release(&answer);
    return status;
}

#if defined(DOWNLOAD_TEST_HOOKS)
__declspec(dllexport) void refuse_kept_session(int count) {
    download_windows_refuse_kept_session(count);
}
#endif
