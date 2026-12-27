#ifndef DOWNLOAD_TEST_ENVIRONMENT_SUPPORT_H
#define DOWNLOAD_TEST_ENVIRONMENT_SUPPORT_H

#include <stdlib.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/** Sets a variable of this process alone, NULL removing it; a file using it asks for POSIX's setenv first. */
static inline void set_variable(const char *name, const char *value) {
#if defined(_WIN32)
    SetEnvironmentVariableA(name, value);
#else
    if (value == NULL) {
        unsetenv(name);
    } else {
        setenv(name, value, 1);
    }
#endif
}

static inline void clear_proxy_environment(void) {
    static const char *const names[] = {"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy",
                                        "ALL_PROXY",  "no_proxy",   "NO_PROXY"};
    for (size_t index = 0; index < sizeof names / sizeof names[0]; index++) {
        set_variable(names[index], NULL);
    }
}

#endif
