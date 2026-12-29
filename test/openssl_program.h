#ifndef DOWNLOAD_TEST_OPENSSL_PROGRAM_H
#define DOWNLOAD_TEST_OPENSSL_PROGRAM_H

/** The openssl program, started with `arguments` in the current folder; NULL when it did not start. */
typedef struct openssl_program openssl_program;

openssl_program *openssl_start(const char *arguments);

/** The same, with what the program prints written to the file `output`, made anew. */
openssl_program *openssl_start_telling(const char *arguments, const char *output);

/** Ends the program if it still runs, and releases it. */
void openssl_stop(openssl_program *program);

/** Runs it to its end; 1 when it succeeded. */
int openssl_run(const char *arguments);

/** Makes `folder` the current one, so that arguments name files without a path; 1 when it is. */
int openssl_work_in(const char *folder);

#endif
