#include <stdio.h>
#include <string.h>

#include "check.h"
#include "download/origin.h"

/**
 * @file
 * The public origin reader, through its header alone: what a caller checking a url before sending it reads.
 */

static void expect_text(const char *url, const char *expected) {
    char text[DOWNLOAD_ORIGIN_TEXT_SIZE];
    memset(text, 'x', sizeof text);
    CHECK(download_origin_text(url, text, sizeof text) == 1);
    check_text(text, expected, url);
}

static void expect_no_text(const char *url, size_t size) {
    char text[DOWNLOAD_ORIGIN_TEXT_SIZE];
    memset(text, 'x', sizeof text);
    if (download_origin_text(url, text, size) != 0 || (size > 0 && text[0] != '\0')) {
        fprintf(stderr, "%s in %u bytes should answer no origin and an empty text\n", url, (unsigned)size);
        check_failures++;
    }
}

static void an_origin_names_its_scheme_host_and_port(void) {
    expect_text("https://Example.org/path?query#fragment", "https://Example.org:443");
    expect_text("https://example.org:8443/path", "https://example.org:8443");
    expect_text("http://example.org", "http://example.org:80");
    expect_text("HTTPS://example.org/", "https://example.org:443");
    expect_text("https://[::1]/", "https://[::1]:443");
    expect_text("http://127.0.0.1:8080/x", "http://127.0.0.1:8080");
}

static void a_url_the_library_refuses_has_no_origin(void) {
    expect_no_text("ftp://example.org/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://user@example.org/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://allowed.test@evil.test/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://example.org\\@evil.test/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://2130706433/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://example.org:0/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://example.org:65536/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text("https://example.org:/", DOWNLOAD_ORIGIN_TEXT_SIZE);
    expect_no_text(NULL, DOWNLOAD_ORIGIN_TEXT_SIZE);
}

static void an_origin_that_does_not_fit_is_none(void) {
    expect_no_text("https://example.org/", strlen("https://example.org:443"));
    expect_no_text("https://example.org/", 0);
    char text[sizeof "https://example.org:443"];
    CHECK(download_origin_text("https://example.org/", text, sizeof text) == 1);
    check_text(text, "https://example.org:443", "an origin of exactly its size");
}

static void a_host_of_the_longest_name_fits(void) {
    char url[300];
    char expected[DOWNLOAD_ORIGIN_TEXT_SIZE];
    char host[256];
    memset(host, 'a', 255);
    host[255] = '\0';
    for (size_t label = 63; label < 255; label += 64) {
        host[label] = '.';
    }
    snprintf(url, sizeof url, "https://%s:65535/", host);
    snprintf(expected, sizeof expected, "https://%s:65535", host);
    expect_text(url, expected);
}

static void two_urls_are_one_origin_by_scheme_host_and_port(void) {
    CHECK(download_same_origin("https://Example.ORG/a", "https://example.org:443/b"));
    CHECK(download_same_origin("https://[::1]/a", "https://[0:0:0:0:0:0:0:1]:443/b"));
    CHECK(!download_same_origin("https://example.org/", "http://example.org:443/"));
    CHECK(!download_same_origin("https://example.org/", "https://example.org:8443/"));
    CHECK(!download_same_origin("https://example.org/", "https://example.org.evil/"));
    CHECK(!download_same_origin("https://allowed.test@evil.test/", "https://allowed.test/"));
    CHECK(!download_same_origin(NULL, "https://example.org/"));
}

int main(void) {
    an_origin_names_its_scheme_host_and_port();
    a_url_the_library_refuses_has_no_origin();
    an_origin_that_does_not_fit_is_none();
    a_host_of_the_longest_name_fits();
    two_urls_are_one_origin_by_scheme_host_and_port();
    return check_summary("origin_test");
}
