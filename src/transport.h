#ifndef DOWNLOAD_TRANSPORT_H
#define DOWNLOAD_TRANSPORT_H

#include "transfer.h"

#define DOWNLOAD_MAXIMUM_REDIRECTS 5

/**
 * Runs a started transfer over the operating system's stack and settles its answer: WinHTTP on Windows, libcurl loaded
 * at run time elsewhere. One definition per platform.
 */
void download_transport_run(transfer *state);

/**
 * The text of an environment variable to release, NULL when it is empty or not set, or with *out_of_memory set to 1
 * when memory ran out. One definition per platform.
 */
char *download_environment_text(const char *name, int *out_of_memory);

/** Whether the stack can send a user or a password of these bytes, NULL among them. One definition per platform. */
int download_transport_takes_credential(const char *text);

/** Whether the stack can speak to a proxy of `scheme`, one of proxy.c's. One definition per platform. */
int download_transport_takes_proxy(const char *scheme);

/**
 * Starts a transfer of request into consumer, runs it and settles the answer, with the request's token claimed for
 * its length; what every public fetch goes through.
 */
void download_run(const download_request *request, download_answer *answer, const transfer_consumer *consumer);

#endif
