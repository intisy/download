#ifndef DOWNLOAD_CERTIFICATE_H
#define DOWNLOAD_CERTIFICATE_H

#include "transfer.h"

typedef enum certificate_holder {
    CERTIFICATE_OF_THE_SERVER,
    CERTIFICATE_OF_THE_PROXY
} certificate_holder;

/**
 * Settles a hop to `url` whose certificate the system refused for `faults`, of download_certificate_fault and at least
 * one. `reason` is what the stack said, told only when the faults say nothing by themselves; NULL when it said nothing.
 */
void download_refuse_certificate(transfer *state, const char *url, certificate_holder holder, unsigned faults,
                                 const char *reason);

#endif
