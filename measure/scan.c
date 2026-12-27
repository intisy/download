#if !defined(_WIN32)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "download/fetch.h"
#include "download/file.h"
#include "hooks.h"
#include "http_fixture.h"
#include "request_support.h"
#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif
static const char *const NAMES[] = {"url", "authorization", "header line", "secret line", "sent body", "answered header", "answered body", "redirect", "proxy password", "unasked header", "body in a file"};
#if defined(_WIN32)
#define FILE_AT "C:/Users/finn/AppData/Local/Temp/claude/s/316612932006/scratchpad/b/overwritten/z/scan-body.bin"
#else
#define FILE_AT "/tmp/scan-body.bin"
#endif
#define COUNT 11
/* the mark is written backwards here, so this program's own text never matches */
static void mark(int k, char *out) { const char *r = "zyxwv-kram"; int n = (int)strlen(r); for (int i = 0; i < n; i++) out[i] = r[n - 1 - i]; out[n] = (char)('A' + k); out[n + 1] = 0; }
static void wipe(void *p, size_t n) { volatile char *c = p; while (n--) *c++ = 0; }
static int found8, found16; static char w8[80]; static unsigned char w16[40]; static size_t n8;
static void look(const unsigned char *b, size_t n) {
    for (size_t i = 0; i + n8 <= n; i++) if (b[i] == (unsigned char)(w8[0] ^ 0x55)) {
        size_t j = 1; while (j < n8 && b[i + j] == (unsigned char)(w8[j] ^ 0x55)) j++;
        if (j == n8) found8++;
        j = 0; while (j < n8 && i + 2 * j + 1 < n && b[i + 2 * j] == (unsigned char)(w8[j] ^ 0x55) && b[i + 2 * j + 1] == 0) j++;
        if (j == n8) found16++; }
}
static void scan_memory(void) {
    found8 = found16 = 0; (void)w16;
#if defined(_WIN32)
    MEMORY_BASIC_INFORMATION i; unsigned char *at = NULL;
    while (VirtualQuery(at, &i, sizeof i)) {
        if (i.State == MEM_COMMIT && i.Type == MEM_PRIVATE && !(i.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            unsigned char *copy = VirtualAlloc(NULL, i.RegionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); SIZE_T got = 0;
            if (copy && ReadProcessMemory(GetCurrentProcess(), i.BaseAddress, copy, i.RegionSize, &got)) look(copy, got);
            if (copy) { SecureZeroMemory(copy, i.RegionSize); VirtualFree(copy, 0, MEM_RELEASE); }
        }
        at = (unsigned char *)i.BaseAddress + i.RegionSize;
    }
#else
    static unsigned long at[4000][2]; int n = 0; static char line[600]; int mem = open("/proc/self/mem", O_RDONLY); FILE *f = fopen("/proc/self/maps", "r"); setvbuf(f, NULL, _IONBF, 0);
    while (n < 4000 && fgets(line, sizeof line, f)) if (strstr(line, " rw-p") && sscanf(line, "%lx-%lx", &at[n][0], &at[n][1]) == 2) n++;
    fclose(f);
    static unsigned char page[1 << 16]; for (int r = 0; r < n; r++) for (unsigned long a = at[r][0]; a < at[r][1]; a += sizeof page - 200) { long g = pread(mem, page, at[r][1] - a < sizeof page ? at[r][1] - a : sizeof page, (off_t)a); if (g > 0 && !(a <= (unsigned long)page + sizeof page && a + sizeof page >= (unsigned long)page)) look(page, (size_t)g); wipe(page, sizeof page); }
    close(mem);
#endif
}
static void scan(int k) { char m[16]; mark(k, m); n8 = strlen(m); for (size_t i = 0; i < n8; i++) w8[i] = (char)(m[i] ^ 0x55); wipe(m, sizeof m); scan_memory(); }
static void scan_basic(int k) {
    static const char set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; char m[40]; strcpy(m, "someone:"); mark(k, m + 8); size_t n = strlen(m); n8 = 0;
    for (size_t i = 0; i + 2 < n; i += 3) { unsigned x = (unsigned)m[i] << 16 | (unsigned)m[i + 1] << 8 | (unsigned)m[i + 2]; for (int j = 18; j >= 0; j -= 6) w8[n8++] = (char)(set[x >> j & 63] ^ 0x55); }
    wipe(m, sizeof m); scan_memory();
}
static void secure_url(char *url) { memmove(url + 5, url + 4, strlen(url + 4) + 1); url[4] = 's'; }
static int serve(void) {
    static char h5[99], h7[199], h9[99], p0[99], b6[99], m[16], auth[64]; http_route r[6]; memset(r, 0, sizeof r);
    for (int i = 0; i < 6; i++) { r[i].status = 200; r[i].body = "ok"; r[i].body_length = 2; r[i].declared_length = HTTP_ROUTE_BODY_LENGTH; }
    r[0].path = "/plain"; mark(0, m); snprintf(p0, 99, "/u?key=%s", m); r[1].path = p0; mark(5, m); snprintf(h5, 99, "X-Asked: %s\r\n", m); r[2].path = "/asked"; r[2].extra_headers = h5;
    mark(6, m); snprintf(b6, 99, "%s", m); r[3].path = "/body"; r[3].body = b6; r[3].body_length = strlen(b6); mark(7, m); r[4].path = "/start"; r[4].status = 302; r[4].extra_headers = h7;
    mark(9, m); snprintf(h9, 99, "X-Other: %s\r\n", m); r[5].path = "/unasked"; r[5].extra_headers = h9;
    http_route all[7]; memcpy(all, r, sizeof r); static char p7[99]; mark(7, m); snprintf(p7, 99, "/plain?key=%s", m); all[6] = r[0]; all[6].path = p7;
    http_fixture *s = http_fixture_start(all, 7); snprintf(h7, 199, "Location: /plain?key=%s\r\n", m);
    snprintf(auth, 64, "127.0.0.1:%u", http_fixture_port(s)); http_fixture *p = http_fixture_start_proxy(HTTP_PROXY_CARRIES, auth);
    printf("%u %u\n", http_fixture_port(s), http_fixture_port(p)); fflush(stdout); http_pause(100000); return 0;
}
int main(int n, char **v) {
    if (n < 3) return serve();
    download_allow_plain_http(1); static char url[200], line[64], m[16], proxy[64]; static const char *names[] = {"X-Asked", NULL}; const char *lines[] = {line, NULL};
    int only = n > 3 ? atoi(v[3]) : -1; int secure = getenv("SECURE") != NULL;
    for (int k = 0; k < COUNT; k++) {
        if (only >= 0 && k != only) continue;
        const char *path = k == 5 ? "/asked" : k == 6 || k == 10 ? "/body" : k == 7 ? "/start" : k == 9 ? "/unasked" : "/plain";
        url_of(url, sizeof url, "127.0.0.1", (unsigned short)atoi(v[1]), path); mark(k, m);
        if (k == 0) { url_of(url, sizeof url, "127.0.0.1", (unsigned short)atoi(v[1]), "/u?key="); strcat(url, m); }
        if (secure) secure_url(url);
        download_request q = limited_request_for(url, 10000, 100000); download_answer a = empty_answer();
        snprintf(line, sizeof line, "X-Key: %s", m); q.response_header_names = names;
        if (k == 1) q.authorization = m;
        if (k == 2) q.header_lines = lines;
        if (k == 3) q.secret_header_lines = lines;
        if (k == 4) { q.method = "POST"; q.body = (const uint8_t *)m; q.body_length = strlen(m); q.content_type = "text/plain"; }
        if (k == 8) { url_of(url, sizeof url, "plain-target.invalid", 8080, "/plain"); if (secure) secure_url(url); snprintf(proxy, sizeof proxy, "http://127.0.0.1:%s", v[2]); q.proxy = proxy; q.proxy_user = "someone"; q.proxy_password = m; }
        if (k == 10) { mark(6, m); download_fetch_into_file(&q, FILE_AT, NULL, &a); } else download_fetch_into_memory(&q, &a);
        int outcome = a.outcome; long status = a.status; download_answer_release(&a);
        wipe(url, sizeof url); wipe(line, sizeof line); wipe(m, sizeof m); scan(k == 10 ? 6 : k);
        printf("%-16s outcome %d status %ld: left %d, wide %d\n", NAMES[k], outcome, status, found8, found16);
        if (k == 8) { scan_basic(8); printf("%-16s left %d, wide %d\n", "  in base64", found8, found16); }
    }
    return 0;
}
