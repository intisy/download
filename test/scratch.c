#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "scratch.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
static void remove_tree(const char *folder) {
    char pattern[1024];
    snprintf(pattern, sizeof pattern, "%s\\*", folder);
    WIN32_FIND_DATAA found;
    HANDLE search = FindFirstFileA(pattern, &found);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(found.cFileName, ".") == 0 || strcmp(found.cFileName, "..") == 0) {
                continue;
            }
            char path[1024];
            snprintf(path, sizeof path, "%s\\%s", folder, found.cFileName);
            if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                remove_tree(path);
            } else {
                DeleteFileA(path);
            }
        } while (FindNextFileA(search, &found));
        FindClose(search);
    }
    RemoveDirectoryA(folder);
}

void scratch_start(const char *folder) {
    remove_tree(folder);
    _mkdir(folder);
}

size_t scratch_count_named(const char *folder, const char *fragment) {
    char pattern[1024];
    snprintf(pattern, sizeof pattern, "%s\\*", folder);
    WIN32_FIND_DATAA found;
    HANDLE search = FindFirstFileA(pattern, &found);
    size_t count = 0;
    if (search != INVALID_HANDLE_VALUE) {
        do {
            count += strstr(found.cFileName, fragment) != NULL;
        } while (FindNextFileA(search, &found));
        FindClose(search);
    }
    return count;
}

unsigned long scratch_process_id(void) {
    return (unsigned long)GetCurrentProcessId();
}

int scratch_plant_link(const char *link, const char *target) {
    return CreateSymbolicLinkA(link, target, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0;
}
#else
static void remove_tree(const char *folder) {
    DIR *listing = opendir(folder);
    if (listing != NULL) {
        struct dirent *entry;
        while ((entry = readdir(listing)) != NULL) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char path[1024];
            snprintf(path, sizeof path, "%s/%s", folder, entry->d_name);
            struct stat status;
            if (lstat(path, &status) == 0 && S_ISDIR(status.st_mode)) {
                remove_tree(path);
            } else {
                unlink(path);
            }
        }
        closedir(listing);
    }
    rmdir(folder);
}

void scratch_start(const char *folder) {
    remove_tree(folder);
    mkdir(folder, 0777);
}

size_t scratch_count_named(const char *folder, const char *fragment) {
    DIR *listing = opendir(folder);
    size_t count = 0;
    if (listing != NULL) {
        struct dirent *entry;
        while ((entry = readdir(listing)) != NULL) {
            count += strstr(entry->d_name, fragment) != NULL;
        }
        closedir(listing);
    }
    return count;
}

unsigned long scratch_process_id(void) {
    return (unsigned long)getpid();
}

int scratch_plant_link(const char *link, const char *target) {
    return symlink(target, link) == 0;
}
#endif

void scratch_remove(const char *path) {
    remove(path);
}

int scratch_file_exists(const char *path) {
    FILE *file = fopen(path, "rb");
    if (file != NULL) {
        fclose(file);
    }
    return file != NULL;
}

int scratch_write(const char *path, const char *bytes, size_t length) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return 0;
    }
    int written = fwrite(bytes, 1, length, file) == length;
    return fclose(file) == 0 && written;
}

long scratch_read(const char *path, char *bytes, size_t capacity) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    size_t read = fread(bytes, 1, capacity, file);
    fclose(file);
    return (long)read;
}
