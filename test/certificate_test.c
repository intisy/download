#if defined(__linux__)
#define _GNU_SOURCE
#include <dlfcn.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "download/fetch.h"
#include "http_fixture.h"
#include "openssl_program.h"
#include "request_support.h"
#include "scratch.h"

#define SERVER_STARTS_WITHIN_MILLISECONDS 20000u
#define MOMENT_MILLISECONDS 50u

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

static unsigned short free_port(void) {
    static const http_route route = {"/", 200, NULL, "", 0, HTTP_ROUTE_BODY_LENGTH, NULL, NULL, 0, 0, NULL, NULL};
    http_fixture *fixture = http_fixture_start(&route, 1);
    unsigned short port = http_fixture_port(fixture);
    free(http_fixture_stop(fixture));
    http_fixture_free(fixture);
    return port;
}

static void fetch(const char *url, download_answer *answer) {
    download_request request = limited_request_for(url, NOT_TIMED_MILLISECONDS, 65536);
    download_fetch_into_memory(&request, answer);
}

/** Asks again until the server listens. */
static download_answer fetch_once_it_listens(const char *url) {
    unsigned long long started = http_now_milliseconds();
    download_answer answer = empty_answer();
    fetch(url, &answer);
    while (answer.outcome == DOWNLOAD_REFUSED && answer.certificate_faults == 0 &&
           http_now_milliseconds() - started < SERVER_STARTS_WITHIN_MILLISECONDS) {
        download_answer_release(&answer);
        http_pause(MOMENT_MILLISECONDS);
        answer = empty_answer();
        fetch(url, &answer);
    }
    return answer;
}

static download_answer fetch_from_a_server_with(const char *certificate) {
    char arguments[256];
    char url[64];
    unsigned port = free_port();
    snprintf(arguments, sizeof arguments, "s_server -quiet -www -accept 127.0.0.1:%u -cert %s -key server.key", port,
             certificate);
    snprintf(url, sizeof url, "https://localhost:%u/", port);
    openssl_program *server = openssl_start(arguments);
    CHECK(server != NULL);
    download_answer answer = fetch_once_it_listens(url);
    openssl_stop(server);
    return answer;
}

static void expect_faults(const char *certificate, unsigned faults, const char *told, const char *fix) {
    download_answer answer = fetch_from_a_server_with(certificate);
    printf("%s: %s; %s\n", certificate, answer.detail, answer.fix == NULL ? "" : answer.fix);
    if (answer.outcome != DOWNLOAD_REFUSED || answer.certificate_faults != faults || answer.host_unresolved ||
        strstr(answer.detail, told) == NULL || strstr(answer.fix, fix) == NULL) {
        fprintf(stderr, "%s: outcome %d, faults %llu\n", certificate, (int)answer.outcome,
                (unsigned long long)answer.certificate_faults);
        check_failures++;
    }
    download_answer_release(&answer);
}

static void an_answer_without_the_member_is_not_written_past_its_end(void) {
    download_answer answer = empty_answer();
    char url[64];
    char arguments[256];
    unsigned port = free_port();
    snprintf(arguments, sizeof arguments, "s_server -quiet -www -accept 127.0.0.1:%u -cert good.pem -key server.key", port);
    snprintf(url, sizeof url, "https://localhost:%u/", port);
    openssl_program *server = openssl_start(arguments);
    download_answer whole = fetch_once_it_listens(url);
    download_answer_release(&whole);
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
                  "does not trust and has expired", "corrected first");
    expect_faults("elsewhere.pem", DOWNLOAD_CERTIFICATE_UNTRUSTED | DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME,
                  "does not trust and is for another name", "corrected first");
}
#elif defined(__linux__)
static void a_trusted_issuer_leaves_the_other_faults(void) {
    is_issuer_trusted = 1;
    download_answer answer = fetch_from_a_server_with("good.pem");
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.certificate_faults == 0 && answer.bytes > 0);
    download_answer_release(&answer);
    expect_faults("expired.pem", DOWNLOAD_CERTIFICATE_OUT_OF_DATE, "has expired", "date");
    expect_faults("elsewhere.pem", DOWNLOAD_CERTIFICATE_OF_ANOTHER_NAME, "is for another name", "name");
    is_issuer_trusted = 0;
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
    expect_faults("good.pem", DOWNLOAD_CERTIFICATE_UNTRUSTED, "does not trust", "store");
#if defined(_WIN32)
    every_fault_is_told_at_once();
#elif defined(__linux__)
    a_trusted_issuer_leaves_the_other_faults();
#endif
    an_answer_without_the_member_is_not_written_past_its_end();
    a_server_that_is_not_there_is_no_fault_of_a_certificate();
    return check_summary("certificate_test");
}
