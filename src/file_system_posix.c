#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "file_system.h"
#include "memory_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOCK_POLL_MILLISECONDS 25u

struct download_file_lock {
    int descriptor;
};

int download_lacks_open_files(int needed) {
    int opened[32];
    int count = 0;
    while (count < needed && (opened[count] = open("/dev/null", O_RDONLY | O_CLOEXEC)) >= 0) {
        count++;
    }
    int lacks = count < needed && errno == EMFILE;
    while (count > 0) {
        close(opened[--count]);
    }
    return lacks;
}

uint64_t download_open_file_limit(void) {
    struct rlimit files = {0, 0};
    getrlimit(RLIMIT_NOFILE, &files);
    return (uint64_t)files.rlim_cur;
}

FILE *download_open_file(const char *path, int for_writing, int *out_of_memory) {
    errno = 0;
    FILE *file = fopen(path, for_writing ? "wb" : "rb");
    *out_of_memory = file == NULL && errno == ENOMEM;
    return file;
}

static int is_folder(const char *path) {
    struct stat status;
    return stat(path, &status) == 0 && S_ISDIR(status.st_mode);
}

static int make_folders_of(char *path, int make_last) {
    size_t length = strlen(path);
    for (size_t index = 1; index <= length; index++) {
        int at_end = index == length;
        if (!(path[index] == '/' || (at_end && make_last))) {
            continue;
        }
        char kept = path[index];
        path[index] = 0;
        int made = is_folder(path) || mkdir(path, 0777) == 0 || errno == EEXIST;
        path[index] = kept;
        if (!made) {
            return 0;
        }
    }
    return 1;
}

static int make_folders_in_copy(const char *path, int make_last) {
    char *copy = download_copy_text(path, strlen(path));
    if (copy == NULL) {
        return -1;
    }
    int made = make_folders_of(copy, make_last);
    download_release(copy);
    return made;
}

int download_make_parent_folders(const char *path) {
    return make_folders_in_copy(path, 0);
}

int download_make_folders(const char *path) {
    return make_folders_in_copy(path, 1);
}

/** The folder holding path, copied; "/" for a path directly under the root, NULL when memory ran out. */
static char *folder_of(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash == NULL ? download_copy_text(".", 1)
                         : download_copy_text(path, slash == path ? 1 : (size_t)(slash - path));
}

/** Flushes folder, so a rename into it survives a power cut. */
static void flush_folder(const char *folder) {
    int descriptor = open(folder, O_RDONLY);
    if (descriptor >= 0) {
        fsync(descriptor);
        close(descriptor);
    }
}

/** @implNote The folder's path is copied before the rename, so running out of memory can no longer follow a move made. */
int download_move_over(const char *from, const char *to) {
    char *folder = folder_of(to);
    if (folder == NULL) {
        return -1;
    }
    errno = 0;
    int moved = rename(from, to) == 0;
    int out_of_memory = !moved && errno == ENOMEM;
    if (moved) {
        flush_folder(folder);
    }
    download_release(folder);
    return moved ? 1 : (out_of_memory ? -1 : 0);
}

FILE *download_create_file(const char *path, int *out_of_memory) {
    errno = 0;
    int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *file = descriptor < 0 ? NULL : fdopen(descriptor, "wb");
    *out_of_memory = file == NULL && errno == ENOMEM;
    if (descriptor >= 0 && file == NULL) {
        close(descriptor);
        unlink(path);
    }
    return file;
}

/** The mode 0666 less the umask, read from a probe file created beside path; -1 when it cannot be read, -2 out of memory. */
static int created_mode(const char *path) {
    size_t size = strlen(path) + 8;
    char *probe = download_allocate(size);
    if (probe == NULL) {
        return -2;
    }
    snprintf(probe, size, "%s.mode", path);
    int descriptor = open(probe, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
    struct stat status;
    int known = descriptor >= 0 && fstat(descriptor, &status) == 0;
    if (descriptor >= 0) {
        close(descriptor);
        unlink(probe);
    }
    download_release(probe);
    return known ? (int)(status.st_mode & 0777) : -1;
}

int download_grant_created_mode(FILE *file, const char *path) {
    int mode = created_mode(path);
    if (mode < 0) {
        return mode == -2 ? -1 : 0;
    }
    return fchmod(fileno(file), (mode_t)mode) == 0;
}

int download_random_text(char out[17]) {
    static const char digits[] = "0123456789abcdef";
    unsigned char bytes[8];
    int descriptor = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return 0;
    }
    ssize_t read_count = read(descriptor, bytes, sizeof bytes);
    close(descriptor);
    if (read_count != (ssize_t)sizeof bytes) {
        return 0;
    }
    for (size_t index = 0; index < sizeof bytes; index++) {
        out[index * 2] = digits[bytes[index] >> 4];
        out[index * 2 + 1] = digits[bytes[index] & 0x0f];
    }
    out[16] = 0;
    return 1;
}

int download_remove_file(const char *path) {
    return unlink(path) == 0 || errno == ENOENT;
}

int download_file_exists(const char *path) {
    struct stat status;
    return stat(path, &status) == 0 && S_ISREG(status.st_mode);
}

unsigned long download_process_id(void) {
    return (unsigned long)getpid();
}

unsigned long download_next_number(void) {
    static atomic_ulong number = 0;
    return atomic_fetch_add(&number, 1) + 1;
}

void download_pause(unsigned milliseconds) {
    struct timespec duration = {(time_t)(milliseconds / 1000), (long)(milliseconds % 1000) * 1000000L};
    while (nanosleep(&duration, &duration) != 0 && errno == EINTR) {
    }
}

unsigned long long download_now_milliseconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (unsigned long long)now.tv_sec * 1000u + (unsigned long long)now.tv_nsec / 1000000u;
}

/**
 * @implNote flock, not fcntl: an fcntl lock belongs to the process, so a second thread of it would be granted the
 * lock the first holds, where flock's belongs to the open file and excludes it.
 */
lock_result download_lock_file(const char *path, unsigned wait_milliseconds, download_file_lock **out_lock) {
    *out_lock = NULL;
    int descriptor = open(path, O_RDWR | O_CREAT, 0666);
    if (descriptor < 0) {
        return errno == ENOMEM ? LOCK_OUT_OF_MEMORY : LOCK_FAILED;
    }
    unsigned long long give_up = download_now_milliseconds() + wait_milliseconds;
    while (flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
        int held_elsewhere = errno == EWOULDBLOCK || errno == EINTR;
        if (!held_elsewhere || download_now_milliseconds() >= give_up) {
            close(descriptor);
            return held_elsewhere ? LOCK_TIMED_OUT : LOCK_FAILED;
        }
        download_pause(LOCK_POLL_MILLISECONDS);
    }
    download_file_lock *lock = download_allocate(sizeof *lock);
    if (lock == NULL) {
        close(descriptor);
        return LOCK_OUT_OF_MEMORY;
    }
    lock->descriptor = descriptor;
    *out_lock = lock;
    return LOCK_HELD;
}

void download_unlock_file(download_file_lock *lock) {
    if (lock != NULL) {
        close(lock->descriptor);
        download_release(lock);
    }
}
