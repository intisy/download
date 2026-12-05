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
 * Starts a transfer of request into consumer, runs it and settles the answer, with the request's token claimed for
 * its length; what every public fetch goes through.
 */
void download_run(const download_request *request, download_answer *answer, const transfer_consumer *consumer);

#endif
