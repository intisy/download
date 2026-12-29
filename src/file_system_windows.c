#include "file_system.h"
#include "memory_internal.h"

#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

#include <windows.h>
#include <bcrypt.h>

#define LOCK_POLL_MILLISECONDS 25u
#define EXTENDED_FROM 248u

struct download_file_lock {
    HANDLE file;
};

/** Whether path already names the device namespace, which takes no further prefix. */
static int has_device_prefix(const wchar_t *path) {
    return wcsncmp(path, L"\\\\?\\", 4) == 0 || wcsncmp(path, L"\\\\.\\", 4) == 0;
}

/** The full form of wide, or NULL when the system gives none; *out_of_memory set when memory ran out. */
static wchar_t *full_path_of(const wchar_t *wide, int *out_of_memory) {
    DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = needed == 0 ? NULL : download_allocate((size_t)needed * sizeof(wchar_t));
    *out_of_memory = needed != 0 && full == NULL;
    if (full != NULL && GetFullPathNameW(wide, needed, full, NULL) >= needed) {
        download_release(full);
        return NULL;
    }
    return full;
}

/** full with the extended-length prefix, `\\?\` or, for a share, `\\?\UNC\`; NULL when memory ran out. */
static wchar_t *extended_of(const wchar_t *full) {
    int is_share = wcsncmp(full, L"\\\\", 2) == 0;
    const wchar_t *prefix = is_share ? L"\\\\?\\UNC\\" : L"\\\\?\\";
    const wchar_t *rest = is_share ? full + 2 : full;
    size_t length = wcslen(prefix) + wcslen(rest) + 1;
    wchar_t *extended = download_allocate(length * sizeof(wchar_t));
    if (extended != NULL) {
        wcscpy(extended, prefix);
        wcscat(extended, rest);
    }
    return extended;
}

/**
 * wide itself, or, when its full form reaches EXTENDED_FROM characters, that full form with the extended-length
 * prefix; NULL with *out_of_memory set when memory ran out. wide is taken over either way.
 *
 * @implNote Past MAX_PATH a plain path is refused by CreateFileW, MoveFileExW and the rest, and a folder's limit is
 * MAX_PATH less 12, so the prefix starts at 248 characters, as `spisor/library`'s `spisor_wide_path` does. The full
 * form comes first because the system resolves no `.` or `..` and takes no forward slash under the prefix.
 */
static wchar_t *extended_if_long(wchar_t *wide, int *out_of_memory) {
    if (has_device_prefix(wide) || wcslen(wide) < EXTENDED_FROM) {
        return wide;
    }
    wchar_t *full = full_path_of(wide, out_of_memory);
    if (full == NULL || wcslen(full) < EXTENDED_FROM) {
        download_release(full);
        if (*out_of_memory) {
            download_release(wide);
            return NULL;
        }
        return wide;
    }
    download_release(wide);
    wchar_t *extended = extended_of(full);
    download_release(full);
    *out_of_memory = extended == NULL;
    return extended;
}

/**
 * path as UTF-16 with its slashes turned, and the extended-length prefix past EXTENDED_FROM characters; NULL with
 * *out_of_memory set when memory ran out, or not set when path is not UTF-8.
 */
static wchar_t *wide_path(const char *path, int *out_of_memory) {
    *out_of_memory = 0;
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (length <= 0) {
        return NULL;
    }
    wchar_t *wide = download_allocate((size_t)length * sizeof(wchar_t));
    if (wide == NULL) {
        *out_of_memory = 1;
        return NULL;
    }
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, length);
    for (wchar_t *at = wide; *at != 0; at++) {
        *at = *at == L'/' ? L'\\' : *at;
    }
    return extended_if_long(wide, out_of_memory);
}

int download_lacks_open_files(int needed) {
    (void)needed;
    return 0;
}

uint64_t download_open_file_limit(void) {
    return 0;
}

FILE *download_open_file(const char *path, int for_writing, int *out_of_memory) {
    wchar_t *wide = wide_path(path, out_of_memory);
    FILE *file = wide == NULL ? NULL : _wfopen(wide, for_writing ? L"wb" : L"rb");
    download_release(wide);
    return file;
}

static int is_folder(const wchar_t *path) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

/** The index just past `\server\share\` at from, which no folder below a share can be made above. */
static size_t past_share(const wchar_t *wide, size_t from) {
    const wchar_t *server_end = wcschr(wide + from, L'\\');
    const wchar_t *share_end = server_end == NULL ? NULL : wcschr(server_end + 1, L'\\');
    return share_end == NULL ? wcslen(wide) : (size_t)(share_end - wide) + 1;
}

/** How much of wide is its root, which is never made: a drive, a share, either under the extended-length prefix. */
static size_t root_length(const wchar_t *wide) {
    if (wcsncmp(wide, L"\\\\?\\UNC\\", 8) == 0) {
        return past_share(wide, 8);
    }
    if (wcsncmp(wide, L"\\\\?\\", 4) == 0) {
        return wcslen(wide) >= 7 && wide[5] == L':' ? 7 : 4;
    }
    if (wcslen(wide) >= 3 && wide[1] == L':') {
        return 3;
    }
    return wide[0] == L'\\' && wide[1] == L'\\' ? past_share(wide, 2) : 1;
}

/** Makes every folder of wide up to, and with make_last also, its last part. */
static int make_folders_of(wchar_t *wide, int make_last) {
    size_t length = wcslen(wide);
    size_t start = root_length(wide);
    for (size_t index = start; index <= length; index++) {
        int at_end = index == length;
        if (!(wide[index] == L'\\' || (at_end && make_last))) {
            continue;
        }
        wchar_t kept = wide[index];
        wide[index] = 0;
        int made = wide[0] == 0 || is_folder(wide) || CreateDirectoryW(wide, NULL) ||
                   GetLastError() == ERROR_ALREADY_EXISTS;
        wide[index] = kept;
        if (!made) {
            return 0;
        }
    }
    return 1;
}

int download_make_parent_folders(const char *path) {
    int out_of_memory;
    wchar_t *wide = wide_path(path, &out_of_memory);
    int made = wide == NULL ? (out_of_memory ? -1 : 0) : make_folders_of(wide, 0);
    download_release(wide);
    return made;
}

int download_make_folders(const char *path) {
    int out_of_memory;
    wchar_t *wide = wide_path(path, &out_of_memory);
    int made = wide == NULL ? (out_of_memory ? -1 : 0) : make_folders_of(wide, 1);
    download_release(wide);
    return made;
}

int download_move_over(const char *from, const char *to) {
    int out_of_memory;
    wchar_t *wide_from = wide_path(from, &out_of_memory);
    int from_short = out_of_memory;
    wchar_t *wide_to = wide_from == NULL ? NULL : wide_path(to, &out_of_memory);
    int moved = wide_from != NULL && wide_to != NULL &&
                MoveFileExW(wide_from, wide_to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    download_release(wide_from);
    download_release(wide_to);
    return moved ? 1 : (from_short || out_of_memory ? -1 : 0);
}

int download_remove_file(const char *path) {
    int out_of_memory;
    wchar_t *wide = wide_path(path, &out_of_memory);
    if (wide == NULL) {
        return out_of_memory ? -1 : 0;
    }
    int removed = DeleteFileW(wide) || GetLastError() == ERROR_FILE_NOT_FOUND;
    download_release(wide);
    return removed;
}

FILE *download_create_file(const char *path, int *out_of_memory) {
    wchar_t *wide = wide_path(path, out_of_memory);
    if (wide == NULL) {
        return NULL;
    }
    HANDLE handle = CreateFileW(wide, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    FILE *file = NULL;
    if (handle != INVALID_HANDLE_VALUE) {
        int descriptor = _open_osfhandle((intptr_t)handle, _O_WRONLY | _O_BINARY);
        file = descriptor < 0 ? NULL : _fdopen(descriptor, "wb");
        if (descriptor < 0) {
            CloseHandle(handle);
        } else if (file == NULL) {
            _close(descriptor);
        }
        if (file == NULL) {
            DeleteFileW(wide);
        }
    }
    download_release(wide);
    return file;
}

int download_grant_created_mode(FILE *file, const char *path) {
    (void)file;
    (void)path;
    return 1;
}

int download_random_text(char out[17]) {
    static const char digits[] = "0123456789abcdef";
    unsigned char bytes[8];
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, bytes, sizeof bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return 0;
    }
    for (size_t index = 0; index < sizeof bytes; index++) {
        out[index * 2] = digits[bytes[index] >> 4];
        out[index * 2 + 1] = digits[bytes[index] & 0x0f];
    }
    out[16] = 0;
    return 1;
}

int download_file_exists(const char *path) {
    int out_of_memory;
    wchar_t *wide = wide_path(path, &out_of_memory);
    if (wide == NULL) {
        return out_of_memory ? -1 : 0;
    }
    DWORD attributes = GetFileAttributesW(wide);
    download_release(wide);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

unsigned long download_process_id(void) {
    return (unsigned long)GetCurrentProcessId();
}

unsigned long download_next_number(void) {
    static volatile LONG number = 0;
    return (unsigned long)InterlockedIncrement(&number);
}

void download_pause(unsigned milliseconds) {
    Sleep(milliseconds);
}

unsigned long long download_now_milliseconds(void) {
    return GetTickCount64();
}

static int try_lock(HANDLE file) {
    OVERLAPPED whole;
    memset(&whole, 0, sizeof whole);
    return LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, MAXDWORD, &whole) != 0;
}

lock_result download_lock_file(const char *path, unsigned wait_milliseconds, download_file_lock **out_lock) {
    *out_lock = NULL;
    int out_of_memory;
    wchar_t *wide = wide_path(path, &out_of_memory);
    if (wide == NULL) {
        return out_of_memory ? LOCK_OUT_OF_MEMORY : LOCK_FAILED;
    }
    HANDLE file = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    download_release(wide);
    if (file == INVALID_HANDLE_VALUE) {
        return LOCK_FAILED;
    }
    unsigned long long give_up = GetTickCount64() + wait_milliseconds;
    while (!try_lock(file)) {
        if (GetTickCount64() >= give_up) {
            CloseHandle(file);
            return LOCK_TIMED_OUT;
        }
        Sleep(LOCK_POLL_MILLISECONDS);
    }
    download_file_lock *lock = download_allocate(sizeof *lock);
    if (lock == NULL) {
        CloseHandle(file);
        return LOCK_OUT_OF_MEMORY;
    }
    lock->file = file;
    *out_lock = lock;
    return LOCK_HELD;
}

void download_unlock_file(download_file_lock *lock) {
    if (lock != NULL) {
        CloseHandle(lock->file);
        download_release(lock);
    }
}
