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
#include "offline/backend.h"

#if !defined(_WIN32)

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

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
    struct stat inspected;
    struct stat opened;
    unsigned char *buf;
    size_t total = 0u;
    int fd;

    /* Inspect first (lstat), so a FIFO cannot block the open and a link is
     * refused before it is followed. */
    if (lstat(path, &inspected) != 0) {
        if (errno == ENOENT) {
            return TAMGA_OFFLINE_STATE_EMPTY;
        }
        say(message, cap, "cannot inspect %s: %s", path, strerror(errno));
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (!S_ISREG(inspected.st_mode)) {
        say(message, cap, "%s: %s", path, describe_kind(inspected.st_mode));
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) {
            return TAMGA_OFFLINE_STATE_EMPTY;
        }
        if (errno == ELOOP) {
            say(message, cap, "%s: the state path is a symbolic link", path);
            return TAMGA_OFFLINE_STATE_INVALID;
        }
        say(message, cap, "cannot open %s: %s", path, strerror(errno));
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    /* The opened handle must be the very file the inspection saw. */
    if (fstat(fd, &opened) != 0 || !S_ISREG(opened.st_mode) || opened.st_dev != inspected.st_dev ||
        opened.st_ino != inspected.st_ino) {
        (void)close(fd);
        say(message, cap, "%s: the state path changed while it was being opened", path);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    if (opened.st_size < 0 || (unsigned long long)opened.st_size > TAMGA_OFFLINE_MAX_STATE_BYTES) {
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

    if (handle == NULL) {
        return;
    }
    while ((entry = readdir(handle)) != NULL && seen++ < SWEEP_ENTRY_LIMIT) {
        char *candidate;
        struct stat st;
        size_t dir_len;
        size_t name_len;

        if (!is_own_temp_name(entry->d_name)) {
            continue;
        }
        dir_len = strlen(dir);
        name_len = strlen(entry->d_name);
        candidate = (char *)tamga_malloc(dir_len + 1u + name_len + 1u);
        if (candidate == NULL) {
            break;
        }
        memcpy(candidate, dir, dir_len);
        candidate[dir_len] = '/';
        memcpy(candidate + dir_len + 1u, entry->d_name, name_len + 1u);
        if (lstat(candidate, &st) == 0 && S_ISREG(st.st_mode) &&
            now - st.st_mtime > STALE_TEMP_AGE_SECS) {
            (void)unlink(candidate);
        }
        tamga_free(candidate);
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

    /* Never replace, and never delete, something that is not a regular file. */
    if (lstat(path, &existing) == 0 && !S_ISREG(existing.st_mode)) {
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

#endif /* !_WIN32 */
