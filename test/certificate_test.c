#if defined(__linux__)
#define _GNU_SOURCE
#include <dlfcn.h>
#elif !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "environment_support.h"
#include "http_fixture.h"
#include "openssl_program.h"
#include "request_support.h"
#include "scratch.h"

#define SERVER_STARTS_WITHIN_MILLISECONDS 20000u
#define MOMENT_MILLISECONDS 50u
#define TOLD "told.txt"
#define NOT_THE_ISSUER_ALONE                                                                                           \
    "check the host's name and this machine's date, or ask whoever runs that machine to correct the certificate; "     \
    "trusting its issuer would not be enough"

/**
 * @file
 * What an answer says of a certificate the system refuses, from servers on this machine whose certificates the test
 * makes. Nothing is installed anywhere: on Linux libcurl is handed the test's issuer in place of the system's file of
 * issuers when a case trusts it, and elsewhere that issuer stays unknown.
 */

static const char settings[] =
    "[req]\nprompt = no\ndistinguished_name = name\n"
    "[name]\nCN = download test\n"
    "[issuer]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign\n"
    "[here]\nsubjectAltName = DNS:localhost\n"
    "[elsewhere]\nsubjectAltName = DNS:elsewhere.invalid\n"
    "[ca]\ndefault_ca = own\n"
    "[own]\ndatabase = issued.txt\nnew_certs_dir = .\nrand_serial = yes\ndefault_md = sha256\npolicy = any\n"
    "unique_subject = no\n"
    "[any]\ncommonName = supplied\n";

#define ISSUE "ca -batch -notext -config settings.cnf -in server.csr -cert issuer.pem -keyfile issuer.key -extfile settings.cnf "

static int make_certificates(void) {
    return scratch_write("settings.cnf", settings, sizeof settings - 1) && scratch_write("issued.txt", "", 0) &&
           openssl_run("req -x509 -newkey rsa:2048 -nodes -keyout issuer.key -out issuer.pem -days 2 -config settings.cnf "
                       "-extensions issuer -subj \"/CN=download test issuer\"") &&
           openssl_run("req -new -newkey rsa:2048 -nodes -keyout server.key -out server.csr -config settings.cnf") &&
           openssl_run(ISSUE "-extensions here -days 2 -out good.pem") &&
           openssl_run(ISSUE "-extensions elsewhere -days 2 -out elsewhere.pem") &&
           openssl_run(ISSUE "-extensions here -startdate 20200101000000Z -enddate 20200201000000Z -out expired.pem");
}

#if defined(__linux__)
static int is_issuer_trusted;

typedef FILE *(*open_function)(const char *path, const char *mode);

static int ends_with(const char *text, const char *end) {
    size_t length = strlen(text);
    return length >= strlen(end) && strcmp(text + length - strlen(end), end) == 0;
}

static int is_file_of_issuers(const char *path) {
    return ends_with(path, "/ca-certificates.crt") || ends_with(path, "/ca-bundle.crt") || ends_with(path, "/cert.pem");
}

static FILE *open_by(const char *function, const char *path, const char *mode) {
    open_function open_really = NULL;
    void *address = dlsym(RTLD_NEXT, function);
    memcpy(&open_really, &address, sizeof open_really);
    return open_really(is_issuer_trusted && is_file_of_issuers(path) ? "issuer.pem" : path, mode);
}

/** @implNote The loader gives libcurl's TLS library these two in place of the system's. */
FILE *fopen(const char *restrict path, const char *restrict mode) {
    return open_by("fopen", path, mode);
}

FILE *fopen64(const char *restrict path, const char *restrict mode) {
    return open_by("fopen64", path, mode);
}
#endif

static void fetch(const char *url, download_answer *answer) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 65536);
    download_fetch_into_memory(&request, answer);
}

/** The port in the line `ACCEPT 127.0.0.1:port`, which the server prints once it listens; 0 before. */
static unsigned told_port(void) {
    char printed[1024];
    unsigned port = 0;
    int line_end = 0;
    long length = scratch_read(TOLD, printed, sizeof printed - 1);
    printed[length < 0 ? 0 : length] = 0;
    const char *line = strstr(printed, "ACCEPT ");
    int is_read = line != NULL && strchr(line, '\n') != NULL &&
                  sscanf(line, "ACCEPT 127.0.0.1:%u%n", &port, &line_end) == 1 && line_end > 0;
    return is_read ? port : 0;
}

/** Starts a server with `certificate` on a port the system gives it, and writes its url once it listens. */
static openssl_program *start_server(const char *certificate, char *url, size_t capacity) {
    char arguments[256];
    unsigned long long started = http_now_milliseconds();
    unsigned port = 0;
    snprintf(arguments, sizeof arguments, "s_server -www -accept 127.0.0.1:0 -cert %s -key server.key", certificate);
    openssl_program *server = openssl_start_telling(arguments, TOLD);
    while (server != NULL && port == 0 && http_now_milliseconds() - started < SERVER_STARTS_WITHIN_MILLISECONDS) {
        http_pause(MOMENT_MILLISECONDS);
        port = told_port();
    }
    CHECK(port != 0);
    snprintf(url, capacity, "https://localhost:%u/", port);
    return server;
}

static download_answer fetch_from_a_server_with(const char *certificate) {
    char url[64];
    openssl_program *server = start_server(certificate, url, sizeof url);
    download_answer answer = empty_answer();
    fetch(url, &answer);
    openssl_stop(server);
    return answer;
}

static void expect_faults(const char *certificate, unsigned faults, const char *told, const char *fix) {
    download_answer answer = fetch_from_a_server_with(certificate);
    printf("%s: %s; %s\n", certificate, answer.detail, answer.fix == NULL ? "" : answer.fix);
    if (answer.outcome != DOWNLOAD_REFUSED || answer.certificate_faults != faults || answer.host_unresolved ||
        strstr(answer.detail, told) == NULL || strcmp(answer.fix, fix) != 0) {
        fprintf(stderr, "%s: outcome %d, faults %llu\n", certificate, (int)answer.outcome,
                (unsigned long long)answer.certificate_faults);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void an_answer_without_the_member_is_not_written_past_its_end(void) {
    download_answer answer = empty_answer();
    char url[64];
    openssl_program *server = start_server("good.pem", url, sizeof url);
    answer.size = (uint32_t)offsetof(download_answer, certificate_faults);
    answer.certificate_faults = 77;
    fetch(url, &answer);
    openssl_stop(server);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "does not trust") != NULL);
    CHECK(answer.certificate_faults == 77);
    download_answer_release(&answer);
}

static void a_server_that_is_not_there_is_no_fault_of_a_certificate(void) {
    download_answer answer = empty_answer();
    fetch("https://127.0.0.1:1/", &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && answer.certificate_faults == 0);
    download_answer_release(&answer);
}

#if defined(_WIN32)
static void every_fault_is_told_at_once(void) {
    expect_faults("expired.pem", DOWNLOAD_CERTIFICATE_UNTRUSTED | DOWNLOAD_CERTIFICATE_OUT_OF_DATE,
                  "does not trust and has expired", NOT_THE_ISSUER_ALONE);
    expect_faults("elsewhere.pem", DOWNLOAD_CERTIFICATE_UNTRUSTED | DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME,
                  "does not trust and is for another name", NOT_THE_ISSUER_ALONE);
}
#elif defined(__linux__)
static void a_trusted_issuer_leaves_the_other_faults(void) {
    is_issuer_trusted = 1;
    download_answer answer = fetch_from_a_server_with("good.pem");
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.certificate_faults == 0 && answer.bytes > 0);
    download_answer_release(&answer);
    expect_faults("expired.pem", DOWNLOAD_CERTIFICATE_OUT_OF_DATE, "has expired",
                  "check this machine's date, or ask whoever runs that machine to renew the certificate");
    expect_faults("elsewhere.pem", DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME, "is for another name",
                  "check the host's name, or ask whoever runs that machine for a certificate that has it");
    is_issuer_trusted = 0;
}
#endif

#if !defined(_WIN32)
/** WinHTTP speaks TLS to no proxy, so only libcurl meets a proxy's certificate. */
static void a_proxys_certificate_is_told_as_the_proxys(void) {
    char url[64];
    openssl_program *server = start_server("good.pem", url, sizeof url);
    download_answer answer = empty_answer();
    set_variable("HTTPS_PROXY", url);
    fetch("https://target.invalid/", &answer);
    set_variable("HTTPS_PROXY", NULL);
    openssl_stop(server);
    printf("a proxy: %s; %s\n", answer.detail, answer.fix == NULL ? "" : answer.fix);
    CHECK(answer.certificate_faults == DOWNLOAD_CERTIFICATE_UNTRUSTED && strstr(answer.detail, "the proxy") != NULL);
    CHECK(answer.fix != NULL && strstr(answer.fix, "check that the certificate is the proxy's own; if it is") != NULL);
    download_answer_release(&answer);
}
#endif

int main(void) {
    char folder[1024];
    snprintf(folder, sizeof folder, "%s/certificates-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    scratch_start(folder);
    CHECK(openssl_work_in(folder));
    if (!make_certificates()) {
        fprintf(stderr, "certificate_test: %s made no certificates in %s\n", DOWNLOAD_TEST_OPENSSL, folder);
        return 1;
    }
    expect_faults("good.pem", DOWNLOAD_CERTIFICATE_UNTRUSTED, "does not trust",
                  "check that the certificate is this server's own; if it is and you trust its issuer, install the issuer's "
                  "certificate in the system's certificate store");
#if !defined(_WIN32)
    a_proxys_certificate_is_told_as_the_proxys();
#endif
#if defined(_WIN32)
    every_fault_is_told_at_once();
#elif defined(__linux__)
    a_trusted_issuer_leaves_the_other_faults();
#endif
    an_answer_without_the_member_is_not_written_past_its_end();
    a_server_that_is_not_there_is_no_fault_of_a_certificate();
    return check_summary("certificate_test");
}
