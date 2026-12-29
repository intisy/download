#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "openssl_program.h"

#include <stdio.h>
#include <stdlib.h>

#define COMMAND_CAPACITY 2048

#if defined(_WIN32)
#include <windows.h>

struct openssl_program {
    HANDLE process;
    HANDLE job;
};

/** A job that ends what is in it when this test ends, however it ends. */
static HANDLE job_ending_with_this_process(void) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    HANDLE job = CreateJobObjectW(NULL, NULL);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits);
    return job;
}

openssl_program *openssl_start(const char *arguments) {
    char command[COMMAND_CAPACITY];
    STARTUPINFOA startup = {0};
    PROCESS_INFORMATION started;
    openssl_program *program = calloc(1, sizeof *program);
    startup.cb = sizeof startup;
    snprintf(command, sizeof command, "\"%s\" %s", DOWNLOAD_TEST_OPENSSL, arguments);
    if (program == NULL || !CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL,
                                           NULL, &startup, &started)) {
        free(program);
        return NULL;
    }
    program->process = started.hProcess;
    program->job = job_ending_with_this_process();
    AssignProcessToJobObject(program->job, started.hProcess);
    ResumeThread(started.hThread);
    CloseHandle(started.hThread);
    return program;
}

void openssl_stop(openssl_program *program) {
    if (program != NULL) {
        CloseHandle(program->job);
        WaitForSingleObject(program->process, INFINITE);
        CloseHandle(program->process);
        free(program);
    }
}

int openssl_run(const char *arguments) {
    DWORD code = 1;
    openssl_program *program = openssl_start(arguments);
    if (program != NULL) {
        WaitForSingleObject(program->process, INFINITE);
        GetExitCodeProcess(program->process, &code);
        openssl_stop(program);
    }
    return code == 0;
}

int openssl_work_in(const char *folder) {
    return SetCurrentDirectoryA(folder);
}
#else
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

struct openssl_program {
    pid_t process;
};

openssl_program *openssl_start(const char *arguments) {
    char command[COMMAND_CAPACITY];
    openssl_program *program = calloc(1, sizeof *program);
    snprintf(command, sizeof command, "exec '%s' %s </dev/null >/dev/null 2>&1", DOWNLOAD_TEST_OPENSSL, arguments);
    program->process = fork();
    if (program->process == 0) {
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }
    return program;
}

void openssl_stop(openssl_program *program) {
    if (program != NULL) {
        kill(program->process, SIGKILL);
        waitpid(program->process, NULL, 0);
        free(program);
    }
}

int openssl_run(const char *arguments) {
    int status = 1;
    openssl_program *program = openssl_start(arguments);
    waitpid(program->process, &status, 0);
    free(program);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int openssl_work_in(const char *folder) {
    return chdir(folder) == 0;
}
#endif
