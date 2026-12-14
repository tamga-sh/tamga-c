/*
 * file_backend_posix.c -- the state file on a POSIX system.
 *
 * The file is written atomically: a temp file in the same directory, fsync,
 * rename, then a best-effort fsync of the directory. The state path is never
 * followed through a symbolic link, and a directory or other non-regular entry
 * there is neither read nor replaced nor deleted: the way out is the owner's.
 * A temp file left behind by a crash is never read, and the next write removes
 * this backend's own that are older than a minute.
 */
/* The strict -std=c11 build hides flock, O_NOFOLLOW and unlinkat unless the
 * platform is asked for them. */
#if defined(__APPLE__)
#if !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#elif defined(__linux__)
#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
#endif

#include "offline/backend.h"

#if !defined(_WIN32)

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(TAMGA_FS_FAULT_SEAM)
/* Test builds only: lets a whitebox test make the system calls below fail. */
#include "support/offline_fs_fault_seam.h"
#endif

#include "offline/state.h"
#include "tamga_mem.h"
#include "util/hex.h"
#include "util/random.h"

#define TEMP_PREFIX "." TAMGA_OFFLINE_STATE_FILE_NAME "."
#define TEMP_SUFFIX ".tmp"
#define STALE_TEMP_AGE_SECS 60
/* A directory that holds more than this many entries is not this backend's. */
#define SWEEP_ENTRY_LIMIT 4096u

static void say(char *message, size_t cap, const char *fmt, ...) TAMGA_PRINTF(3, 4);

static void say(char *message, size_t cap, const char *fmt, ...) {
    va_list args;

    if (cap == 0u) {
        return;
    }
    va_start(args, fmt);
    (void)vsnprintf(message, cap, fmt, args);
    va_end(args);
}

static const char *describe_kind(mode_t mode) {
    if (S_ISLNK(mode)) {
        return "the state path is a symbolic link";
    }
    if (S_ISDIR(mode)) {
        return "the state path is a directory";
    }
    return "the state path is not a regular file";
}

TamgaOfflineStateStatus tamga_offline_fs_load(const char *path, unsigned char **out,
                                              size_t *out_len, char *message, size_t cap) {
    struct stat opened;
    unsigned char *buf;
    size_t total = 0u;
    int fd;

    /* Everything is decided on the opened handle: never follow a link, and never
     * block on a FIFO. Comparing it with an earlier lstat() would call a state
     * file that a concurrent store legitimately renamed over it tampered. */
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) {
            return TAMGA_OFFLINE_STATE_EMPTY;
        }
        if (errno == ELOOP) {
            say(message, cap, "%s: the state path is a symbolic link", path);
            return TAMGA_OFFLINE_STATE_INVALID;
        }
        if (errno == ENXIO || errno == EOPNOTSUPP || errno == ENODEV) {
            /* open() refuses a socket (ENXIO on Linux, EOPNOTSUPP on macOS) and a
             * FIFO nobody writes to. Only an entry that is confirmed not to be a
             * regular file is tampered: a regular file that fails to open this way
             * (a flaky network or FUSE mount) is a backend error, because tampered
             * sends the owner to a recovery that overwrites the record. */
            struct stat entry;
            int open_errno = errno;

            if (lstat(path, &entry) == 0 && !S_ISREG(entry.st_mode)) {
                say(message, cap, "%s: the state path is not a regular file", path);
                return TAMGA_OFFLINE_STATE_INVALID;
            }
            errno = open_errno;
        }
        say(message, cap, "cannot open %s: %s", path, strerror(errno));
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (fstat(fd, &opened) != 0) {
        say(message, cap, "cannot inspect %s: %s", path, strerror(errno));
        (void)close(fd);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (!S_ISREG(opened.st_mode)) {
        (void)close(fd);
        say(message, cap, "%s: %s", path, describe_kind(opened.st_mode));
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    if (opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)TAMGA_OFFLINE_MAX_STATE_BYTES) {
        (void)close(fd);
        say(message, cap, "%s: the state file is larger than 2 MiB", path);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    buf = (unsigned char *)tamga_malloc((size_t)opened.st_size + 1u);
    if (buf == NULL) {
        (void)close(fd);
        say(message, cap, "out of memory reading %s", path);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    for (;;) {
        ssize_t got;

        if (total == (size_t)opened.st_size + 1u) {
            /* It grew while being read past what it was. */
            break;
        }
        got = read(fd, buf + total, ((size_t)opened.st_size + 1u) - total);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            (void)close(fd);
            tamga_free(buf);
            say(message, cap, "cannot read %s: %s", path, strerror(errno));
            return TAMGA_OFFLINE_STATE_ERROR;
        }
        if (got == 0) {
            break;
        }
        total += (size_t)got;
    }
    (void)close(fd);
    if (total > (size_t)opened.st_size) {
        tamga_free(buf);
        say(message, cap, "%s: the state file changed while it was being read", path);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    *out = buf;
    *out_len = total;
    return TAMGA_OFFLINE_STATE_OK;
}

/* Creates `dir` and any missing parent with mode 0700; an existing directory
 * keeps its owner's mode. Returns 0 or an errno value. */
static int make_private_dir(const char *dir) {
    char *copy = tamga_strdup(dir);
    size_t i;
    int result = 0;
    struct stat st;

    if (copy == NULL) {
        return ENOMEM;
    }
    for (i = 1u; copy[i] != '\0' && result == 0; i++) {
        if (copy[i] == '/') {
            copy[i] = '\0';
            if (mkdir(copy, 0700) != 0 && errno != EEXIST) {
                result = errno;
            }
            copy[i] = '/';
        }
    }
    if (result == 0 && mkdir(copy, 0700) != 0 && errno != EEXIST) {
        result = errno;
    }
    if (result == 0 && stat(copy, &st) == 0 && !S_ISDIR(st.st_mode)) {
        result = ENOTDIR;
    }
    tamga_free(copy);
    return result;
}

static bool is_own_temp_name(const char *name) {
    size_t len = strlen(name);
    const size_t prefix = sizeof(TEMP_PREFIX) - 1u;
    const size_t suffix = sizeof(TEMP_SUFFIX) - 1u;

    return len > prefix + suffix && strncmp(name, TEMP_PREFIX, prefix) == 0 &&
           strcmp(name + len - suffix, TEMP_SUFFIX) == 0;
}

/* Removes this backend's own stale temp files. Best effort: a failure here never
 * stops a write. */
static void sweep_stale_temp_files(const char *dir) {
    DIR *handle = opendir(dir);
    const struct dirent *entry;
    time_t now = time(NULL);
    size_t seen = 0u;
    int dir_fd;

    if (handle == NULL) {
        return;
    }
    dir_fd = dirfd(handle);
    while ((entry = readdir(handle)) != NULL && seen++ < SWEEP_ENTRY_LIMIT) {
        struct stat st;
        int fd;

        if (!is_own_temp_name(entry->d_name)) {
            continue;
        }
        /* Decide on the opened entry, not on its name, so a swap between the
         * check and the delete cannot make this remove something else. */
        fd = openat(dir_fd, entry->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && now - st.st_mtime > STALE_TEMP_AGE_SECS) {
            (void)unlinkat(dir_fd, entry->d_name, 0);
        }
        (void)close(fd);
    }
    (void)closedir(handle);
}

static void sync_dir(const char *dir) {
    int fd = open(dir, O_RDONLY | O_CLOEXEC);

    if (fd >= 0) {
        /* Best effort: the rename already landed, so a directory that refuses to
         * sync (some network file systems) never turns the write into an error. */
        (void)fsync(fd);
        (void)close(fd);
    }
}

static bool write_all(int fd, const unsigned char *bytes, size_t len) {
    size_t done = 0u;

    while (done < len) {
        ssize_t n = write(fd, bytes + done, len - done);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        done += (size_t)n;
    }
    return true;
}

TamgaOfflineStateStatus tamga_offline_fs_store(const char *dir, const char *path,
                                               const unsigned char *bytes, size_t len,
                                               char *message, size_t cap) {
    struct stat existing;
    unsigned char suffix[8];
    char hex[(2u * sizeof(suffix)) + 1u];
    char *temp;
    size_t temp_cap;
    int fd;
    int err;

    /* Never replace, and never delete, something that is neither a regular file
     * nor a link: a link is renamed over itself (never followed), so the owner's
     * recovery from a planted link is a plain store (A30). */
    if (lstat(path, &existing) == 0 && !S_ISREG(existing.st_mode) && !S_ISLNK(existing.st_mode)) {
        say(message, cap, "%s: %s; the SDK never deletes it, remove it by hand and retry", path,
            describe_kind(existing.st_mode));
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    err = make_private_dir(dir);
    if (err != 0) {
        say(message, cap, "cannot create the state directory %s: %s", dir, strerror(err));
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    sweep_stale_temp_files(dir);
    if (!tamga_os_random(suffix, sizeof(suffix))) {
        say(message, cap, "the operating system's random number generator failed");
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    tamga_hex_encode(suffix, sizeof(suffix), hex);
    temp_cap = strlen(dir) + 1u + sizeof(TEMP_PREFIX) + sizeof(hex) + sizeof(TEMP_SUFFIX);
    temp = (char *)tamga_malloc(temp_cap);
    if (temp == NULL) {
        say(message, cap, "out of memory writing %s", path);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    (void)snprintf(temp, temp_cap, "%s/%s%s%s", dir, TEMP_PREFIX, hex, TEMP_SUFFIX);

    fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        say(message, cap, "cannot create a temporary file in %s: %s", dir, strerror(errno));
        tamga_free(temp);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (!write_all(fd, bytes, len) || fsync(fd) != 0) {
        err = errno;
        (void)close(fd);
        (void)unlink(temp);
        say(message, cap, "cannot write the state file in %s: %s", dir, strerror(err));
        tamga_free(temp);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (close(fd) != 0 || rename(temp, path) != 0) {
        err = errno;
        (void)unlink(temp);
        say(message, cap, "cannot replace %s: %s", path, strerror(err));
        tamga_free(temp);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    tamga_free(temp);
    sync_dir(dir);
    return TAMGA_OFFLINE_STATE_OK;
}

#define LOCK_FILE_NAME ".offline-state-v1.lock"
#define LOCK_POLL_NANOS 5000000L

struct TamgaOfflineFsLock {
    int fd;
};

static int64_t monotonic_ms(void) {
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    return ((int64_t)now.tv_sec * 1000) + (now.tv_nsec / 1000000L);
}

static void sleep_poll(void) {
    struct timespec pause;

    pause.tv_sec = 0;
    pause.tv_nsec = LOCK_POLL_NANOS;
    (void)nanosleep(&pause, NULL);
}

TamgaOfflineStateStatus tamga_offline_fs_lock(const char *dir, bool create_dir, int timeout_ms,
                                              TamgaOfflineFsLock **out, char *message, size_t cap) {
    struct stat opened;
    TamgaOfflineFsLock *lock;
    char *path;
    size_t path_cap;
    int64_t deadline;
    int err;
    int fd;

    *out = NULL;
    if (create_dir) {
        err = make_private_dir(dir);
        if (err != 0) {
            say(message, cap, "cannot create the state directory %s: %s", dir, strerror(err));
            return TAMGA_OFFLINE_STATE_ERROR;
        }
    }
    path_cap = strlen(dir) + 1u + sizeof(LOCK_FILE_NAME) + 1u;
    path = (char *)tamga_malloc(path_cap);
    lock = (TamgaOfflineFsLock *)tamga_calloc(1u, sizeof(*lock));
    if (path == NULL || lock == NULL) {
        tamga_free(path);
        tamga_free(lock);
        say(message, cap, "out of memory locking %s", dir);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    (void)snprintf(path, path_cap, "%s/%s", dir, LOCK_FILE_NAME);
    fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0 && errno == ENOENT && !create_dir) {
        /* No directory yet: no record to protect. */
        tamga_free(path);
        tamga_free(lock);
        return TAMGA_OFFLINE_STATE_OK;
    }
    if (fd < 0 || fstat(fd, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        say(message, cap, "cannot use the lock file %s: %s", path,
            (fd < 0) ? strerror(errno) : "it is not a regular file");
        if (fd >= 0) {
            (void)close(fd);
        }
        tamga_free(path);
        tamga_free(lock);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    /* One monotonic deadline, checked and slept on by every pass that does not
     * get the lock (an interrupted call included), so no path spins or waits
     * forever. A clock that cannot be read counts as expired. */
    deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            break;
        }
        if (errno != EWOULDBLOCK && errno != EINTR) {
            say(message, cap,
                "this file system cannot lock %s (%s); the state directory must "
                "be on one that can",
                path, strerror(errno));
            (void)close(fd);
            tamga_free(path);
            tamga_free(lock);
            return TAMGA_OFFLINE_STATE_ERROR;
        }
        if (monotonic_ms() < 0 || monotonic_ms() >= deadline) {
            say(message, cap, "the state directory is locked by another holder (%s)", path);
            (void)close(fd);
            tamga_free(path);
            tamga_free(lock);
            return TAMGA_OFFLINE_STATE_ERROR;
        }
        sleep_poll();
    }
    tamga_free(path);
    lock->fd = fd;
    *out = lock;
    return TAMGA_OFFLINE_STATE_OK;
}

void tamga_offline_fs_unlock(TamgaOfflineFsLock *lock) {
    if (lock == NULL) {
        return;
    }
    (void)flock(lock->fd, LOCK_UN);
    (void)close(lock->fd);
    tamga_free(lock);
}

#endif /* !_WIN32 */
