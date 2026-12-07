#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "check.h"
#include "download/file.h"
#include "file_internal.h"
#include "file_system.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#include "scratch.h"

#ifndef DOWNLOAD_TEST_SCRATCH
#error "DOWNLOAD_TEST_SCRATCH names the folder a test may write into"
#endif

#define BODY_LENGTH 100000
#define CUT_BODY_LENGTH 500
#define ETAG "\"one\""
#define WRONG_SHA256 "0000000000000000000000000000000000000000000000000000000000000000"
#define EARLIER "earlier bytes"

static char body[BODY_LENGTH];
static char body_sha256[DOWNLOAD_SHA256_HEX_SIZE];
static char folder[1100];
static char destination[1200];
static unsigned short port;

static void prepare(void) {
    for (size_t index = 0; index < BODY_LENGTH; index++) {
        body[index] = (char)('a' + index % 26);
    }
    download_sha256 hash;
    download_sha256_start(&hash);
    download_sha256_add(&hash, (const uint8_t *)body, BODY_LENGTH);
    download_sha256_hex(&hash, body_sha256);
    char root[1000];
    snprintf(root, sizeof root, "%s/file-%lu", DOWNLOAD_TEST_SCRATCH, scratch_process_id());
    scratch_start(root);
    snprintf(folder, sizeof folder, "%s/bundles", root);
    snprintf(destination, sizeof destination, "%s/file.bin", folder);
}

static download_answer fetch_path(const char *path, const char *sha256, const char *etag, uint64_t limit) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, path);
    download_request request = limited_request_for(url, 5000, limit);
    request.etag = etag;
    download_answer answer = empty_answer();
    download_fetch_into_file(&request, destination, sha256, &answer);
    return answer;
}

static void expect_no_partial(const char *label) {
    if (scratch_count_named(folder, ".download-") != 0) {
        fprintf(stderr, "%s: a partial file is left\n", label);
        check_failures++;
    }
}

static void expect_destination(const char *expected, size_t length, const char *label) {
    static char read[BODY_LENGTH + 1];
    long got = scratch_read(destination, read, sizeof read);
    if (got != (long)length || memcmp(read, expected, length) != 0) {
        fprintf(stderr, "%s: the destination holds %ld bytes, not the %zu expected\n", label, got, length);
        check_failures++;
    }
}

static void put_earlier_bytes(void) {
    scratch_write(destination, EARLIER, strlen(EARLIER));
}

static void a_200_under_its_pin_is_stored_with_its_hash(void) {
    put_earlier_bytes();
    download_answer answer = fetch_path("/file", body_sha256, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED && answer.bytes == BODY_LENGTH);
    check_text(answer.sha256, body_sha256, "stored hash");
    check_text(answer.etag, ETAG, "stored etag");
    expect_destination(body, BODY_LENGTH, "a pinned 200");
    expect_no_partial("a pinned 200");
    download_answer_release(&answer);
}

#if !defined(_WIN32)
/**
 * The partial file is its owner's alone while it is written, but the file put in place carries the mode any file the
 * process creates would: 0666 less the umask, here 0644 and, under a stricter umask, 0640.
 */
static void a_stored_file_carries_the_mode_the_umask_gives(void) {
    const mode_t masks[] = {022, 027};
    for (size_t index = 0; index < sizeof masks / sizeof masks[0]; index++) {
        mode_t before = umask(masks[index]);
        download_answer answer = fetch_path("/file", body_sha256, NULL, BODY_LENGTH);
        umask(before);
        struct stat status;
        CHECK(answer.outcome == DOWNLOAD_RECEIVED && stat(destination, &status) == 0);
        unsigned mode = (unsigned)(status.st_mode & 0777);
        unsigned expected = (unsigned)(0666 & ~masks[index]);
        if (mode != expected) {
            fprintf(stderr, "under umask %03o the stored file has mode %03o, not %03o\n", (unsigned)masks[index], mode,
                    expected);
            check_failures++;
        }
        download_answer_release(&answer);
    }
}
#endif

static void an_unpinned_200_is_stored_reporting_its_hash(void) {
    download_answer answer = fetch_path("/file", NULL, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    check_text(answer.sha256, body_sha256, "reported hash");
    expect_no_partial("an unpinned 200");
    download_answer_release(&answer);
}

static void a_mismatched_hash_is_refused_and_leaves_the_destination_as_it_stood(void) {
    put_earlier_bytes();
    download_answer answer = fetch_path("/file", WRONG_SHA256, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_HASH_MISMATCH);
    CHECK(strstr(answer.detail, body_sha256) != NULL && strstr(answer.detail, WRONG_SHA256) != NULL);
    expect_destination(EARLIER, strlen(EARLIER), "a mismatched hash");
    expect_no_partial("a mismatched hash");
    download_answer_release(&answer);
}

static void a_body_cut_off_leaves_nothing(void) {
    put_earlier_bytes();
    download_answer answer = fetch_path("/cut", NULL, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_CUT_OFF && answer.cut == DOWNLOAD_CUT_SHORT);
    expect_destination(EARLIER, strlen(EARLIER), "a body cut off");
    expect_no_partial("a body cut off");
    download_answer_release(&answer);
}

static void a_body_past_the_limit_leaves_nothing(void) {
    put_earlier_bytes();
    download_answer answer = fetch_path("/file", body_sha256, NULL, BODY_LENGTH - 1);
    CHECK(answer.outcome == DOWNLOAD_TOO_LARGE && answer.declared_known);
    expect_destination(EARLIER, strlen(EARLIER), "a body past the limit");
    expect_no_partial("a body past the limit");
    download_answer_release(&answer);
}

static void a_304_stores_nothing_and_one_never_asked_for_is_refused(void) {
    put_earlier_bytes();
    download_answer answer = fetch_path("/file", body_sha256, ETAG, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_NOT_MODIFIED);
    expect_destination(EARLIER, strlen(EARLIER), "a 304");
    download_answer_release(&answer);
    answer = fetch_path("/unasked-304", NULL, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "carried no etag") != NULL);
    expect_destination(EARLIER, strlen(EARLIER), "an unasked 304");
    expect_no_partial("a 304");
    download_answer_release(&answer);
}

static void another_status_stores_nothing(void) {
    download_answer answer = fetch_path("/missing", NULL, NULL, BODY_LENGTH);
    CHECK(answer.outcome == DOWNLOAD_STATUS && answer.status == 404);
    expect_no_partial("a 404");
    download_answer_release(&answer);
}

static void an_unusable_order_is_refused(void) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_request request = limited_request_for(url, 5000, BODY_LENGTH);
    download_answer answer = empty_answer();
    download_fetch_into_file(&request, "relative/file.bin", NULL, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "absolute") != NULL);
    answer = empty_answer();
    download_fetch_into_file(&request, destination, "ABC", &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED && strstr(answer.detail, "sha256") != NULL);
    answer = empty_answer();
    download_fetch_into_file(&request, NULL, NULL, &answer);
    CHECK(answer.outcome == DOWNLOAD_REFUSED);
}

/**
 * Something planted where the partial file is to be created is never written through: a link there would carry the
 * body into whatever file it names, a refused hash or not, and a plain file there would be overwritten. The partial
 * file is created only where nothing stands, so the fetch is refused as unwritable and both stay as they were.
 */
static void something_planted_at_the_partial_name_is_never_written_through(void) {
    char victim[1200];
    char planted[1300];
    snprintf(victim, sizeof victim, "%s/victim.txt", folder);
    snprintf(planted, sizeof planted, "%s/.download-planted.partial", folder);
    CHECK(scratch_write(victim, "precious contents", 17));
    int linked = scratch_plant_link(planted, victim);
    if (!linked) {
        fprintf(stderr, "this system refuses an unprivileged link, so a plain file is planted instead\n");
        CHECK(scratch_write(planted, "planted contents", 16));
    }
    download_use_partial_suffix("planted");
    download_answer answer = fetch_path("/file", WRONG_SHA256, NULL, BODY_LENGTH);
    download_use_partial_suffix(NULL);
    char contents[64] = "";
    long length = scratch_read(linked ? victim : planted, contents, sizeof contents - 1);
    contents[length < 0 ? 0 : length] = 0;
    if (answer.outcome != DOWNLOAD_UNWRITABLE) {
        fprintf(stderr, "a planted %s answered outcome %d: %s\n", linked ? "link" : "file", (int)answer.outcome,
                answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_UNWRITABLE);
    check_text(contents, linked ? "precious contents" : "planted contents", "what the planted name leads to");
    download_answer_release(&answer);
    scratch_remove(planted);
}

/** Fetches /file under its pin into path, expecting it stored there whole and no partial file left in its folder. */
static void expect_stored_at(const char *path, const char *path_folder, const char *label) {
    char url[128];
    url_of(url, sizeof url, "127.0.0.1", port, "/file");
    download_request request = limited_request_for(url, 5000, BODY_LENGTH);
    download_answer answer = empty_answer();
    download_fetch_into_file(&request, path, body_sha256, &answer);
    if (answer.outcome != DOWNLOAD_RECEIVED) {
        fprintf(stderr, "%s: outcome %d: %s\n", label, (int)answer.outcome, answer.detail);
    }
    CHECK(answer.outcome == DOWNLOAD_RECEIVED);
    char stored[DOWNLOAD_SHA256_HEX_SIZE] = "";
    CHECK(download_hash_file(path, stored) == HASHED);
    check_text(stored, body_sha256, label);
    if (scratch_count_named(path_folder, ".download-") != 0) {
        fprintf(stderr, "%s: a partial file is left\n", label);
        check_failures++;
    }
    CHECK(download_remove_file(path) == 1);
    download_answer_release(&answer);
}

/**
 * A destination whose path passes MAX_PATH is stored: Windows takes such a path only with the extended-length
 * prefix, and the partial file beside it is longer still.
 */
static void a_destination_past_260_characters_is_stored(void) {
    char deep[1200];
    snprintf(deep, sizeof deep, "%s", folder);
    while (strlen(deep) < 300) {
        strcat(deep, "/a-folder-with-a-long-enough-name");
    }
    char path[1300];
    snprintf(path, sizeof path, "%s/file.bin", deep);
    expect_stored_at(path, deep, "a destination past 260 characters");
}

/**
 * A destination whose name is near the 255 a file name may hold is stored: the partial file is named apart from it,
 * so a long name never puts the partial file's name past the limit.
 */
static void a_destination_named_near_the_name_limit_is_stored(void) {
    char name[256];
    memset(name, 'n', 240);
    memcpy(name + 240, ".bin", 5);
    char path[1400];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    expect_stored_at(path, folder, "a name near the limit");
}

int main(void) {
    char cut_body[CUT_BODY_LENGTH];
    memset(cut_body, 'c', sizeof cut_body);
    prepare();
    const http_route routes[] = {
        {"/file", 200, NULL, body, BODY_LENGTH, HTTP_ROUTE_BODY_LENGTH, ETAG, NULL, 0, 0, NULL, NULL},
        {"/cut", 200, NULL, cut_body, CUT_BODY_LENGTH, 1000, NULL, NULL, 0, 0, NULL, NULL},
        {"/unasked-304", 304, NULL, "", 0, HTTP_ROUTE_UNTIL_CLOSE, NULL, NULL, 0, 0, NULL, NULL},
    };
    download_allow_plain_http(1);
    http_fixture *server = http_fixture_start(routes, sizeof routes / sizeof routes[0]);
    CHECK(server != NULL);
    if (server == NULL) {
        return check_summary("file_test");
    }
    port = http_fixture_port(server);
    a_200_under_its_pin_is_stored_with_its_hash();
    an_unpinned_200_is_stored_reporting_its_hash();
#if !defined(_WIN32)
    a_stored_file_carries_the_mode_the_umask_gives();
#endif
    a_mismatched_hash_is_refused_and_leaves_the_destination_as_it_stood();
    a_body_cut_off_leaves_nothing();
    a_body_past_the_limit_leaves_nothing();
    a_304_stores_nothing_and_one_never_asked_for_is_refused();
    another_status_stores_nothing();
    an_unusable_order_is_refused();
    something_planted_at_the_partial_name_is_never_written_through();
    a_destination_past_260_characters_is_stored();
    a_destination_named_near_the_name_limit_is_stored();
    free(http_fixture_stop(server));
    http_fixture_free(server);
    return check_summary("file_test");
}
