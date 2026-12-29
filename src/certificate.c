#include "certificate.h"

#include <stdio.h>
#include <string.h>

#define FAULTS_CAPACITY 256

#define TRUST_FIX                                                                                                      \
    " own; if it is and you trust its issuer, install the issuer's certificate in the system's certificate store"

typedef struct fault_text {
    unsigned fault;
    const char *text;
} fault_text;

static const fault_text fault_texts[] = {
    {DOWNLOAD_CERTIFICATE_UNTRUSTED, "comes from an issuer this system does not trust"},
    {DOWNLOAD_CERTIFICATE_OUT_OF_DATE, "has expired or is not valid yet"},
    {DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME, "is for another name"},
    {DOWNLOAD_CERTIFICATE_UNACCEPTABLE, "was not accepted"},
};

static void tell_faults(unsigned faults, char *told, size_t capacity) {
    told[0] = 0;
    for (size_t index = 0; index < sizeof fault_texts / sizeof fault_texts[0]; index++) {
        if ((faults & fault_texts[index].fault) == 0) {
            continue;
        }
        size_t length = strlen(told);
        snprintf(told + length, capacity - length, "%s%s", length == 0 ? "" : " and ", fault_texts[index].text);
    }
}

/** @implNote libcurl tells the first fault alone, so an issuer that is not trusted may hide a certificate not its own. */
static const char *fix_for(unsigned faults, certificate_holder holder) {
    if (faults == DOWNLOAD_CERTIFICATE_UNTRUSTED) {
        return holder == CERTIFICATE_OF_THE_PROXY ? "check that the certificate is the proxy's" TRUST_FIX
                                                  : "check that the certificate is this server's" TRUST_FIX;
    }
    if ((faults & DOWNLOAD_CERTIFICATE_UNTRUSTED) != 0) {
        return "check the host's name and this machine's date, or ask whoever runs that machine to correct the "
               "certificate; trusting its issuer would not be enough";
    }
    if (faults == DOWNLOAD_CERTIFICATE_OUT_OF_DATE) {
        return "check this machine's date, or ask whoever runs that machine to renew the certificate";
    }
    if (faults == DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME) {
        return "check the host's name, or ask whoever runs that machine for a certificate that has it";
    }
    return "ask whoever runs that machine to correct the certificate";
}

void download_refuse_certificate(transfer *state, const char *url, certificate_holder holder, unsigned faults,
                                 const char *reason) {
    char shown[DOWNLOAD_SHOWN_URL_SIZE];
    char told[FAULTS_CAPACITY];
    int tells_reason = (faults & DOWNLOAD_CERTIFICATE_UNACCEPTABLE) != 0;
    tell_faults(faults, told, sizeof told);
    download_refuse(state->answer, fix_for(faults, holder), "%s was not fetched: the certificate of %s %s%s%s",
                    download_show_url(url, shown), holder == CERTIFICATE_OF_THE_PROXY ? "the proxy" : "its server", told,
                    tells_reason ? ": " : "", tells_reason ? reason : "");
    download_mark_certificate(state->answer, faults);
}
