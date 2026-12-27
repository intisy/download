#include <stdio.h>
#include <string.h>

#include "check.h"
#include "request.h"
#include "request_support.h"
#include "url.h"

static void expect_origin(const char *url, const char *host, unsigned port) {
    download_origin origin;
    CHECK(download_url_origin(url, &origin));
    check_text(origin.host, host, url);
    if (origin.port != port) {
        fprintf(stderr, "%s: expected port %u, got %u\n", url, port, origin.port);
        check_failures++;
    }
}

static void expect_no_origin(const char *url) {
    download_origin origin;
    if (download_url_origin(url, &origin)) {
        fprintf(stderr, "%s should not be a usable url\n", url);
        check_failures++;
    }
}

static void an_origin_is_the_host_and_port_a_url_names(void) {
    expect_origin("https://Example.org/path?query#fragment", "Example.org", 443);
    expect_origin("https://example.org:8443/path", "example.org", 8443);
    expect_origin("http://example.org/", "example.org", 80);
    expect_origin("https://[::1]:8443/x", "[::1]", 8443);
    expect_origin("https://[2001:db8::1]/x", "[2001:db8::1]", 443);
    expect_origin("https://127.0.0.1/x", "127.0.0.1", 443);
}

static void a_url_the_library_does_not_take_has_no_origin(void) {
    const char *urls[] = {"no scheme here", "ftp://example.org/", "https://user:secret@example.org:9000/x",
                          "https://example.org/a b", "https://example.org/a\r\nX: y", "https://example.org/\x7f",
                          "https://127.0.0.1\\@example.com/", "https://2130706433/", "https://0x7f000001/",
                          "https://0177.0.0.1/", "https://0/", "https://127.1/", "https://[::1/", "https://[zz::1]/",
                          "https://example.org:0/", "https://example.org:65536/", "https://example.org:/",
                          "https://exa_mple.org/", "https:///path", "https://a..b/"};
    for (size_t index = 0; index < sizeof urls / sizeof urls[0]; index++) {
        expect_no_origin(urls[index]);
    }
}

/**
 * The stacks map a host past ASCII onto ASCII before they connect: fullwidth `ｌｏｃａｌｈｏｓｔ` and `１２７．０．０．１`, and
 * `127。0。0。1` with ideographic stops, all reach loopback while reading as names here. So a host holds ASCII alone,
 * and a caller gives an international name as punycode.
 */
static const char *const non_ascii_hosts[] = {
    "\xEF\xBD\x8C\xEF\xBD\x8F\xEF\xBD\x83\xEF\xBD\x81\xEF\xBD\x8C\xEF\xBD\x88\xEF\xBD\x8F\xEF\xBD\x93\xEF\xBD\x94",
    "\xEF\xBC\x91\xEF\xBC\x92\xEF\xBC\x97\xEF\xBC\x8E\xEF\xBC\x90\xEF\xBC\x8E\xEF\xBC\x90\xEF\xBC\x8E\xEF\xBC\x91",
    ("127\xE3\x80\x82" "0\xE3\x80\x82" "0\xE3\x80\x82" "1"),
    ("l\xC3\xB6" "calhost"),
    "LOCALHOS\xE2\x84\xAA"};

static void a_host_past_ascii_has_no_origin_first_or_after_a_redirect(void) {
    download_request direct = request_for("https://example.org/", 5000);
    for (size_t index = 0; index < sizeof non_ascii_hosts / sizeof non_ascii_hosts[0]; index++) {
        char url[160];
        snprintf(url, sizeof url, "https://%s:8443/file", non_ascii_hosts[index]);
        expect_no_origin(url);
        if (download_may_follow(&direct, "https://example.org/", url)) {
            fprintf(stderr, "a redirect to %s should be refused\n", url);
            check_failures++;
        }
    }
    expect_origin("https://xn--lcalhost-90a.test/", "xn--lcalhost-90a.test", 443);
}

static void expect_loopback(const char *url, int expected) {
    if (download_is_loopback_url(url) != expected) {
        fprintf(stderr, "%s should %sbe loopback\n", url, expected ? "" : "not ");
        check_failures++;
    }
}

static void loopback_is_every_spelling_of_this_machine(void) {
    const char *loopback[] = {"https://localhost/", "https://LOCALHOST/", "https://localhost./", "https://api.localhost/",
                              "https://127.0.0.1/", "https://127.8.9.10/", "https://0.0.0.0/", "https://[::1]/",
                              "https://[0:0:0:0:0:0:0:1]/", "https://[0::1]/", "https://[::0:1]/", "https://[::]/",
                              "https://[::ffff:7f00:1]/", "https://[::ffff:127.0.0.1]/", "https://[::127.0.0.1]/",
                              "https://[0:0:0:0:0:ffff:7f00:1]/"};
    const char *elsewhere[] = {"https://localhost.example.org/", "https://example.org/", "https://128.0.0.1/",
                               "https://[2001:db8::1]/", "https://10.0.0.1/", "https://[::ffff:8.8.8.8]/",
                               "https://[::2]/"};
    for (size_t index = 0; index < sizeof loopback / sizeof loopback[0]; index++) {
        expect_loopback(loopback[index], 1);
    }
    for (size_t index = 0; index < sizeof elsewhere / sizeof elsewhere[0]; index++) {
        expect_loopback(elsewhere[index], 0);
    }
}

/**
 * Hosts are compared with A to Z folded and nothing else: CYRILLIC SMALL ER (D1 80) and CAPITAL OMEGA (D1 A0) differ in
 * bit 0x20 of their second byte alone, and a fold of that bit would call two domains one origin.
 */
static void an_origin_folds_ascii_letters_only(void) {
    CHECK(download_same_origin("https://Example.ORG/a", "https://example.org:443/b"));
    CHECK(download_same_origin("https://[::1]/a", "https://[0:0:0:0:0:0:0:1]:443/b"));
    CHECK(!download_same_origin("https://\xD1\x80" "ay.test/", "https://\xD1\xA0" "ay.test/"));
    CHECK(!download_same_origin("https://\xE2\x84\xAA" "ey.test/", "https://key.test/"));
    CHECK(!download_same_origin("https://example.org/", "http://example.org:443/"));
    CHECK(!download_same_origin("https://example.org/", "https://example.org:8443/"));
    CHECK(!download_same_origin("https://example.org/", "https://example.org.evil/"));
}

static void a_redirect_follows_only_where_the_request_may_go(void) {
    download_request direct = request_for("https://example.org/", 5000);
    download_request proxied = direct;
    proxied.proxy = "http://proxy.example.org:3128";
    CHECK(download_may_follow(&direct, NULL, "https://example.org/next"));
    CHECK(download_may_follow(&direct, NULL, "https://127.0.0.1/next"));
    CHECK(download_may_follow(&direct, "https://127.0.0.1/", "https://localhost/next"));
    CHECK(!download_may_follow(&direct, "https://example.org/", "https://127.0.0.1/next"));
    CHECK(!download_may_follow(&direct, "https://example.org/", "https://[0::1]/next"));
    CHECK(!download_may_follow(&direct, NULL, "ftp://example.org/next"));
    CHECK(download_may_follow(&proxied, NULL, "https://example.org/next"));
    CHECK(!download_may_follow(&proxied, NULL, "https://127.0.0.1/next"));
    CHECK(!download_may_follow(&proxied, "https://127.0.0.1/", "https://localhost:8443/next"));
    CHECK(!download_may_follow(&proxied, NULL, "https://[::0:1]/next"));
    CHECK(!download_may_follow(&proxied, NULL, "http://example.org/next"));
}

static void expect_requestable(const char *url, int expected) {
    if (download_may_request(url) != expected) {
        fprintf(stderr, "%s should %sbe requestable\n", url, expected ? "" : "not ");
        check_failures++;
    }
}

static void plain_http_is_requested_of_three_loopback_hosts_alone(void) {
    const char *requestable[] = {"https://example.org/", "https://localhost./", "http://localhost/",
                                 "HTTP://LOCALHOST:11434/v1", "http://127.0.0.1:1/", "http://[::1]:8080/",
                                 "http://[0:0:0:0:0:0:0:1]/"};
    const char *refused[] = {"http://example.org/", "http://localhost./", "http://a.localhost/", "http://127.0.0.2/",
                             "http://0.0.0.0/", "http://[::]/", "http://[::ffff:127.0.0.1]/", "http://[::127.0.0.1]/",
                             "http://localhost.example.org/", "http://localhost:0/", "http://localhost:65536/",
                             "http:/localhost/", "http:localhost", "ftp://localhost/", "localhost", ""};
    for (size_t index = 0; index < sizeof requestable / sizeof requestable[0]; index++) {
        expect_requestable(requestable[index], 1);
    }
    for (size_t index = 0; index < sizeof refused / sizeof refused[0]; index++) {
        expect_requestable(refused[index], 0);
    }
    CHECK(!download_may_request(NULL));
}

static const char *const private_urls[] = {
    "http://10.0.0.1/", "http://10.255.255.254:11434/v1", "http://172.16.0.1/", "http://172.31.255.254/",
    "http://192.168.1.5:11434/v1", "HTTP://192.168.1.5/", "http://169.254.7.7/", "http://[fc00::1]/", "http://[fdff::1]:81/",
    "http://[fe80::1]/", "http://[febf::1]/", "http://[FD00:0:0:0:0:0:0:1]/"};

/** What is not the private network, or is not written as its address. */
static const char *const never_private_urls[] = {
    "http://9.255.255.255/", "http://11.0.0.1/", "http://172.15.255.255/", "http://172.32.0.1/", "http://192.167.1.1/",
    "http://192.169.1.1/", "http://169.253.1.1/", "http://169.255.1.1/", "http://100.64.0.1/", "http://8.8.8.8/",
    "http://0.0.0.0/", "http://127.0.0.2/", "http://224.0.0.1/", "http://255.255.255.255/", "http://[2001:db8::1]/",
    "http://[fbff::1]/", "http://[fe00::1]/", "http://[fe7f::1]/", "http://[fec0::1]/", "http://[ff02::1]/",
    "http://[::ffff:192.168.1.5]/", "http://[::ffff:c0a8:105]/", "http://[::192.168.1.5]/", "http://[64:ff9b::192.168.1.5]/",
    "http://[2002:c0a8:105::1]/", "http://[fe80::1%25eth0]/", "http://[fe80::1%eth0]/", "http://192.168.1/",
    "http://192.168.261/", "http://3232235781/", "http://0xc0a80105/", "http://0300.0250.1.5/", "http://192.168.1.05/",
    "http://192.168.1.5./", "http://192.168.1.5.example.org/", "http://192-168-1-5.example.org/", "http://nas.local/",
    "http://nas/", "http://router.home.arpa/", "http://192.168.1.5@example.org/", "http://user@192.168.1.5/",
    "http://192.168.1.5\\@example.org/", "http://192.168.1.5:0/", "http://192.168.1.5:65536/", "http:/192.168.1.5/",
    "https://192.168.1.5/", "ftp://192.168.1.5/", "192.168.1.5", ""};

static void expect_in_clear(const char *url, int expected) {
    if (download_travels_in_clear(url) != expected) {
        fprintf(stderr, "%s should %sbe plain http to the private network\n", url, expected ? "" : "not ");
        check_failures++;
    }
}

static void plain_http_to_the_private_network_is_an_address_there(void) {
    for (size_t index = 0; index < sizeof private_urls / sizeof private_urls[0]; index++) {
        expect_in_clear(private_urls[index], 1);
    }
    for (size_t index = 0; index < sizeof never_private_urls / sizeof never_private_urls[0]; index++) {
        expect_in_clear(never_private_urls[index], 0);
    }
    expect_in_clear("http://localhost/", 0);
    CHECK(!download_travels_in_clear(NULL));
}

static int allow_every_hop(void *context, const char *url) {
    (void)context;
    (void)url;
    return 1;
}

/** Every spelling, by any scheme, of the addresses a cloud machine reads its own credentials from. */
static const char *const metadata_urls[] = {
    "http://169.254.169.254/latest/meta-data/", "http://169.254.169.254:80", "HTTP://169.254.169.254:8080/",
    "https://169.254.169.254/", "http://169.254.170.2/v2/credentials", "https://169.254.170.2/",
    "http://[fd00:ec2::254]/", "http://[FD00:0EC2:0:0:0:0:0:254]:80/", "https://[fd00:ec2::254]/",
    "http://[fd20:ce::254]/", "http://[fd20:00ce::0.0.2.84]/", "https://[fd20:ce::254]/",
    "https://[::ffff:169.254.169.254]/", "https://[::ffff:a9fe:aa02]/"};

static const char *const beside_metadata_urls[] = {
    "http://169.254.169.253/", "http://169.254.169.255/", "http://169.254.170.1/", "http://169.254.170.3/",
    "http://169.254.7.7/", "http://[fd00:ec2::253]/", "http://[fd00:ec2:0:0:1::254]/", "http://[fd20:ce::255]/",
    "http://[fd20:cf::254]/", "http://[fe80::a9fe:a9fe]/"};

static void a_metadata_address_is_reached_by_nobody(void) {
    download_request request = request_for("http://192.168.1.5/", 5000);
    request.user_listed = 1;
    request.hop_check = allow_every_hop;
    for (size_t index = 0; index < sizeof metadata_urls / sizeof metadata_urls[0]; index++) {
        const char *url = metadata_urls[index];
        download_answer answer = {0};
        CHECK(download_is_metadata_url(url));
        expect_in_clear(url, 0);
        expect_requestable(url, 0);
        CHECK(!download_may_follow(&request, NULL, url));
        CHECK(!download_may_follow(&request, "http://192.168.1.5/", url));
        request.url = url;
        CHECK(!download_request_is_usable(&request, url, &answer));
        CHECK(strstr(answer.detail, "credentials") != NULL && strstr(answer.fix, "169.254") == NULL);
        request.url = "http://192.168.1.5/";
        download_answer_release(&answer);
    }
    for (size_t index = 0; index < sizeof beside_metadata_urls / sizeof beside_metadata_urls[0]; index++) {
        CHECK(!download_is_metadata_url(beside_metadata_urls[index]));
        CHECK(download_may_follow(&request, NULL, beside_metadata_urls[index]));
    }
    CHECK(!download_is_metadata_url(NULL) && !download_is_metadata_url("http://metadata.example/"));
    request.url = "https://example.org/";
    request.proxy = "http://169.254.169.254:80";
    download_answer answer = {0};
    CHECK(!download_request_is_usable(&request, request.url, &answer));
    download_answer_release(&answer);
}

static void the_private_network_is_reached_in_clear_only_when_the_user_listed_it(void) {
    download_request request = request_for("http://192.168.1.5/", 5000);
    for (size_t index = 0; index < sizeof private_urls / sizeof private_urls[0]; index++) {
        request.user_listed = 0;
        expect_requestable(private_urls[index], 0);
        CHECK(!download_may_follow(&request, NULL, private_urls[index]));
        request.user_listed = 1;
        CHECK(download_may_follow(&request, NULL, private_urls[index]));
    }
    for (size_t index = 0; index < sizeof never_private_urls / sizeof never_private_urls[0]; index++) {
        int secure = strncmp(never_private_urls[index], "https:", 6) == 0;
        CHECK(download_may_follow(&request, NULL, never_private_urls[index]) == secure);
    }
    CHECK(download_may_follow(&request, NULL, "http://localhost/") && download_may_follow(&request, NULL, "https://a.example/"));
    CHECK(!download_may_follow(&request, NULL, "http://a.example/"));
}

static void a_redirect_to_the_private_network_needs_the_callers_word(void) {
    download_request request = request_for("http://192.168.1.5/", 5000);
    request.user_listed = 1;
    CHECK(download_may_follow(&request, "http://192.168.1.5/", "http://192.168.1.5:80/next"));
    CHECK(!download_may_follow(&request, "http://192.168.1.5/", "http://192.168.1.5:81/next"));
    CHECK(!download_may_follow(&request, "http://192.168.1.5/", "http://192.168.1.6/next"));
    CHECK(!download_may_follow(&request, "http://192.168.1.5/", "http://127.0.0.1/next"));
    CHECK(!download_may_follow(&request, "http://192.168.1.5/", "http://a.example/next"));
    CHECK(!download_may_follow(&request, "https://192.168.1.5/", "http://192.168.1.5/next"));
    CHECK(download_may_follow(&request, "http://192.168.1.5/", "https://192.168.1.5/next"));
    request.hop_check = allow_every_hop;
    CHECK(download_may_follow(&request, "http://192.168.1.5/", "http://192.168.1.6/next"));
    CHECK(download_may_follow(&request, "http://127.0.0.1/", "http://192.168.1.6/next"));
    CHECK(!download_may_follow(&request, "https://a.example/", "http://192.168.1.6/next"));
    request.user_listed = 0;
    CHECK(!download_may_follow(&request, "http://127.0.0.1/", "http://192.168.1.6/next"));
    request.user_listed = 1;
    request.proxy = "http://proxy.example.org:3128";
    CHECK(!download_may_follow(&request, NULL, "http://192.168.1.5/"));
    CHECK(download_may_follow(&request, NULL, "https://192.168.1.5/"));
}

static void a_direct_connection_goes_to_the_address_the_url_writes(void) {
    const struct {
        const char *url;
        const char *connected;
        int expected;
    } judged[] = {{"http://192.168.1.5/", "192.168.1.5", 1}, {"http://192.168.1.5/", "192.168.1.6", 0},
                  {"http://192.168.1.5/", "127.0.0.1", 0},   {"http://[fd00::1]/", "[fd00:0::1]", 1},
                  {"http://[fd00::1]/", "[fd00::2]", 0},     {"http://localhost/", "127.0.0.1", 1},
                  {"http://localhost/", "[::1]", 1},         {"http://localhost/", "192.168.1.5", 0},
                  {"http://127.0.0.1/", "127.0.0.1", 1},     {"http://127.0.0.1/", "8.8.8.8", 0}};
    for (size_t index = 0; index < sizeof judged / sizeof judged[0]; index++) {
        host_address connected = download_read_host(judged[index].connected, strlen(judged[index].connected));
        if (download_is_address_of(judged[index].url, &connected) != judged[index].expected) {
            fprintf(stderr, "%s connected to %s should %sdo\n", judged[index].url, judged[index].connected,
                    judged[index].expected ? "" : "not ");
            check_failures++;
        }
    }
}

/** However long the url is, a detail still says what went wrong with it. */
static void a_long_url_never_pushes_the_reason_out_of_a_detail(void) {
    static char url[6000];
    static char proxy[6000];
    char shown[DOWNLOAD_SHOWN_URL_SIZE];
    download_answer answer = {0};
    snprintf(url, sizeof url, "https://example.org/%05000d", 0);
    snprintf(proxy, sizeof proxy, "http://proxy.example.org:3128/%05000d", 0);
    CHECK(strcmp(download_show_url(url, shown) + strlen(shown) - 4, "0...") == 0);
    download_request request = request_for(url, 0);
    CHECK(!download_request_is_usable(&request, shown, &answer));
    CHECK(strstr(answer.detail, "so it could wait for ever") != NULL);
    download_answer_release(&answer);
    snprintf(url, sizeof url, "https://localhost/%05000d", 0);
    download_show_url(url, shown);
    request = request_for(url, 5000);
    request.proxy = proxy;
    CHECK(!download_request_is_usable(&request, shown, &answer));
    CHECK(strstr(answer.detail, "... may reach") != NULL);
    download_answer_release(&answer);
}

static void a_redirect_never_leaves_https_for_plain_http(void) {
    download_request direct = request_for("https://localhost/", 5000);
    CHECK(!download_may_follow(&direct, "https://localhost/", "http://localhost/next"));
    CHECK(!download_may_follow(&direct, "https://127.0.0.1:8443/", "http://127.0.0.1:8443/next"));
    CHECK(!download_may_follow(&direct, "https://example.org/", "http://localhost/next"));
    CHECK(!download_may_follow(&direct, "http://localhost/", "http://example.org/next"));
    CHECK(download_may_follow(&direct, "http://localhost/", "http://127.0.0.1:81/next"));
    CHECK(download_may_follow(&direct, "http://localhost/", "https://localhost/next"));
    direct.proxy = "http://proxy.example.org:3128";
    CHECK(!download_may_follow(&direct, NULL, "http://localhost/"));
}

static void expect_shown(const char *url, const char *expected) {
    char shown[DOWNLOAD_SHOWN_URL_SIZE];
    check_text(download_show_url(url, shown), expected, url);
}

/** A key may sit in a url's user part, query or fragment, and a detail is written to logs. */
static void a_url_is_shown_without_its_user_part_query_or_fragment(void) {
    expect_shown("https://example.org:8443/a/b?key=SECRET#SECRET", "https://example.org:8443/a/b");
    expect_shown("https://example.org/@scope/name#SECRET", "https://example.org/@scope/name");
    expect_shown("https://user:SECRET@example.org/a?key=SECRET", "https://example.org/a");
    expect_shown("https://user:SEC?RET@example.org/a", "https://...");
    expect_shown("https://example.org:0/?mail=a@SECRET", "https://...");
    expect_shown("https://user:SEC/RET@example.org/a", "https://example.org/a");
    expect_shown("https:\\\\user:SECRET@example.org/a", "example.org/a");
    expect_shown("user:SECRET@example.org?SECRET", "example.org");
    expect_shown("ftp://user:SECRET@example.org/a", "ftp://example.org/a");
    expect_shown("not a url", "not a url");
    expect_shown("", "");
    expect_shown(NULL, "(no url)");
}

static void a_proxy_host_is_a_name_or_an_address(void) {
    char host[DOWNLOAD_HOST_LIMIT];
    unsigned port = 0;
    CHECK(download_split_proxy("http://proxy-1.example.org:3128", host, sizeof host, &port) && port == 3128);
    CHECK(download_split_proxy("http://10.0.0.1:8080/", host, sizeof host, &port));
    CHECK(download_split_proxy("http://[2001:db8::1]:8080", host, sizeof host, &port));
    check_text(host, "[2001:db8::1]", "an IPv6 proxy host");
    const char *refused[] = {"http://http=127.0.0.1:3128", "http://a;b:3128", "http://a b:3128", "http://a_b:3128",
                             "http://0x7f000001:3128", ("http://\xD1\x80" "ay.test:3128"), "http://[::1:3128",
                             "http://example.org", "http://example.org:0", "http://example.org:3128/path"};
    for (size_t index = 0; index < sizeof refused / sizeof refused[0]; index++) {
        if (download_split_proxy(refused[index], host, sizeof host, &port)) {
            fprintf(stderr, "%s should not be a usable proxy\n", refused[index]);
            check_failures++;
        }
    }
}

int main(void) {
    an_origin_is_the_host_and_port_a_url_names();
    a_url_the_library_does_not_take_has_no_origin();
    a_host_past_ascii_has_no_origin_first_or_after_a_redirect();
    loopback_is_every_spelling_of_this_machine();
    an_origin_folds_ascii_letters_only();
    a_redirect_follows_only_where_the_request_may_go();
    plain_http_is_requested_of_three_loopback_hosts_alone();
    plain_http_to_the_private_network_is_an_address_there();
    the_private_network_is_reached_in_clear_only_when_the_user_listed_it();
    a_metadata_address_is_reached_by_nobody();
    a_redirect_to_the_private_network_needs_the_callers_word();
    a_direct_connection_goes_to_the_address_the_url_writes();
    a_long_url_never_pushes_the_reason_out_of_a_detail();
    a_redirect_never_leaves_https_for_plain_http();
    a_url_is_shown_without_its_user_part_query_or_fragment();
    a_proxy_host_is_a_name_or_an_address();
    return check_summary("request_test");
}
