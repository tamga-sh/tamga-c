/*
 * hw_linux.c -- the Linux hardware-fingerprint reader: file reads only.
 *
 * Nothing here spawns a process or consults PATH. Every path is built under an
 * injectable root prefix (contract 3.3: `/sys` is read as `<root>/sys`, and so
 * on), so the whole reader runs against a fake tree in tests. It also compiles on macOS and other
 * POSIX systems for exactly that reason; only the dispatch in hardware_fingerprint.c decides
 * whether it is used for real.
 *
 * What is read comes from the kernel and from udev, i.e. from the machine, so
 * no name, length or number in it is trusted: every path is built with a
 * checked snprintf, every directory walk is bounded, and a value that does not
 * fit is refused rather than truncated.
 */
/*
 * realpath (X/Open), readlink, fdopen and O_CLOEXEC (POSIX 2008) are hidden by
 * glibc under a strict -std=c11 unless a feature-test macro asks for them, and
 * _POSIX_C_SOURCE alone does not declare realpath (it is XSI). The build passes
 * `_XOPEN_SOURCE=700` for this one file (cmake/TamgaHardware.cmake), rather than
 * defining a reserved identifier here. A target that compiles this file itself
 * must call tamga_configure_hardware().
 */
#if defined(__GLIBC__) && defined(__STRICT_ANSI__) && !defined(_XOPEN_SOURCE) &&                   \
    !defined(_GNU_SOURCE) && !defined(_DEFAULT_SOURCE)
#error "hw_linux.c needs _XOPEN_SOURCE=700; build it through cmake/TamgaHardware.cmake"
#endif

#include "util/hw_internal.h"

#if !defined(_WIN32)

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tamga_mem.h"
#include "util/buf.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Small sysfs attributes and ID files. */
#define TAMGA_HW_SMALL_FILE 4096u
/* Contract 3.3: more than this many hops down a device chain is io-error. */
#define TAMGA_HW_MAX_STACK_DEPTH 32
/* "maj:min" with generous room for the digits. */
#define TAMGA_HW_DEVNUM_MAX 32u

/* --- small helpers ------------------------------------------------------ */

static tamga_hw_reason tamga_hw_errno_reason(int err) {
    switch (err) {
    case EACCES:
    case EPERM:
        return TAMGA_HW_REASON_PERMISSION_DENIED;
    case ENOENT:
    case ENOTDIR:
        return TAMGA_HW_REASON_MISSING;
    default:
        return TAMGA_HW_REASON_IO_ERROR;
    }
}

/* root + rest into out, or false when it would not fit. */
static bool tamga_hw_join(char *out, size_t cap, const char *root, const char *rest) {
    int n = snprintf(out, cap, "%s%s", root, rest);
    return n >= 0 && (size_t)n < cap;
}

static bool tamga_hw_join3(char *out, size_t cap, const char *a, const char *b, const char *c) {
    int n = snprintf(out, cap, "%s%s%s", a, b, c);
    return n >= 0 && (size_t)n < cap;
}

static bool tamga_hw_is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

/* Strips ASCII whitespace from both ends of buf[0..*len) in place. */
static void tamga_hw_trim(char *buf, size_t *len) {
    size_t start = 0u;
    size_t end = *len;

    while (start < end && tamga_hw_is_space((unsigned char)buf[start])) {
        start++;
    }
    while (end > start && tamga_hw_is_space((unsigned char)buf[end - 1u])) {
        end--;
    }
    if (start > 0u) {
        memmove(buf, buf + start, end - start);
    }
    *len = end - start;
    buf[*len] = '\0';
}

/*
 * Reads a whole file into buf (NUL-terminated, so cap includes the NUL).
 * A file that does not fit is io-error, never a prefix. `*absent` (optional)
 * is set when the file does not exist at all (ENOENT, ENOTDIR): the ordered
 * fallbacks of contract 3.3 skip such a candidate and keep the reason of the
 * first one that does exist.
 */
static tamga_hw_reason tamga_hw_read_file(const char *path, char *buf, size_t cap, size_t *out_len,
                                          bool *absent) {
    size_t used = 0u;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char probe = 0;
    ssize_t n;

    if (absent != NULL) {
        *absent = false;
    }
    if (fd < 0) {
        int err = errno;
        if (absent != NULL) {
            *absent = (err == ENOENT || err == ENOTDIR);
        }
        return tamga_hw_errno_reason(err);
    }
    while (used + 1u < cap) {
        n = read(fd, buf + used, cap - 1u - used);
        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                continue;
            }
            (void)close(fd);
            return tamga_hw_errno_reason(err);
        }
        if (n == 0) {
            break;
        }
        used += (size_t)n;
    }
    if (used + 1u >= cap) {
        /* The buffer is full: the file must end exactly here, or it is too big. */
        do {
            n = read(fd, &probe, 1u);
        } while (n < 0 && errno == EINTR);
        tamga_secure_zero(&probe, 1u);
        if (n != 0) {
            (void)close(fd);
            return TAMGA_HW_REASON_IO_ERROR;
        }
    }
    (void)close(fd);
    buf[used] = '\0';
    *out_len = used;
    return TAMGA_HW_OK;
}

/* Reads `path` and normalises it per `kind`. The raw buffer is wiped. */
static tamga_hw_reason tamga_hw_read_normalised(const char *path, TamgaHwValueKind kind,
                                                TamgaHwValue *out, bool *absent) {
    char raw[TAMGA_HW_SMALL_FILE];
    size_t len = 0u;
    tamga_hw_reason reason = tamga_hw_read_file(path, raw, sizeof(raw), &len, absent);

    if (reason == TAMGA_HW_OK) {
        reason = tamga_hw_normalise(kind, (const unsigned char *)raw, len, out);
    }
    tamga_secure_zero(raw, sizeof(raw));
    return reason;
}

/*
 * Reads a whole file of any size into `buf` (a TamgaBuf, which wipes whatever it
 * releases). Used for the udev record: a disk with many by-id links, or a
 * multipath one, has a record far past any size picked in advance, and refusing
 * it would drop the machine to a weaker source for no reason. The caller frees
 * `buf` with tamga_buf_free() on every path.
 */
static tamga_hw_reason tamga_hw_read_file_dyn(const char *path, TamgaBuf *buf, bool *absent) {
    unsigned char chunk[TAMGA_HW_SMALL_FILE];
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    *absent = false;
    if (fd < 0) {
        int err = errno;
        *absent = (err == ENOENT || err == ENOTDIR);
        return tamga_hw_errno_reason(err);
    }
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));

        if (n < 0) {
            int err = errno;
            if (err == EINTR) {
                continue;
            }
            tamga_secure_zero(chunk, sizeof(chunk));
            (void)close(fd);
            return tamga_hw_errno_reason(err);
        }
        if (n == 0) {
            break;
        }
        tamga_buf_append(buf, chunk, (size_t)n);
    }
    tamga_secure_zero(chunk, sizeof(chunk));
    (void)close(fd);
    return buf->failed ? TAMGA_HW_REASON_IO_ERROR : TAMGA_HW_OK;
}

static bool tamga_hw_path_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static bool tamga_hw_path_is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* The last path component of `path`, as a pointer into it. */
static const char *tamga_hw_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return (slash != NULL) ? slash + 1 : path;
}

static bool tamga_hw_skip_dot_entry(const char *name) {
    return strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
}

/* --- boot-disk-serial --------------------------------------------------- */

/* Parses "maj:min" strictly: digits, one colon, digits. */
static bool tamga_hw_devnum_is_valid(const char *text, size_t len) {
    size_t i;
    size_t colon = len;

    if (len < 3u || len >= TAMGA_HW_DEVNUM_MAX) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (text[i] == ':') {
            if (colon != len) {
                return false;
            }
            colon = i;
        } else if (text[i] < '0' || text[i] > '9') {
            return false;
        }
    }
    return colon != len && colon > 0u && colon + 1u < len;
}

/*
 * Finds the device number of the mount whose mount point is "/". When more
 * than one line claims "/" (a mount stacked over the root, an initramfs
 * rootfs), the last one is the one that is visible, so the last one wins.
 */
static tamga_hw_reason tamga_hw_root_devnum(const char *prefix, char *devnum, size_t cap) {
    char path[PATH_MAX];
    char *line = NULL;
    size_t line_cap = 0u;
    bool found = false;
    bool failed = false;
    FILE *file;
    int fd;

    if (!tamga_hw_join3(path, sizeof(path), prefix, "/proc", "/self/mountinfo")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return tamga_hw_errno_reason(errno);
    }
    file = fdopen(fd, "r");
    if (file == NULL) {
        (void)close(fd);
        return TAMGA_HW_REASON_IO_ERROR;
    }

    /* Neither the file nor a line of it has a size limit. A host with hundreds
     * of mounts (containers, snaps) has a mountinfo of hundreds of kilobytes, and
     * a reader that stopped early or skipped a long line would silently lose the
     * `/` line and fall through to a weaker source -- a different fingerprint for
     * the same machine. getline() grows its buffer to fit each line. */
    for (;;) {
        ssize_t got = getline(&line, &line_cap, file);
        size_t len;
        char *fields[5];
        size_t count = 0u;
        size_t pos = 0u;

        if (got < 0) {
            failed = ferror(file) != 0;
            break;
        }
        len = (size_t)got;
        /* id parent maj:min root mountpoint ... -- only the first five fields
         * matter, found by explicit length so an embedded NUL cannot end a line
         * early. */
        while (count < 5u) {
            while (pos < len && line[pos] == ' ') {
                pos++;
            }
            if (pos >= len || line[pos] == '\n') {
                break;
            }
            fields[count++] = line + pos;
            while (pos < len && line[pos] != ' ' && line[pos] != '\n') {
                pos++;
            }
            if (pos < len) {
                line[pos++] = '\0';
            }
        }
        if (count == 5u && strcmp(fields[4], "/") == 0) {
            size_t n = strlen(fields[2]);
            if (tamga_hw_devnum_is_valid(fields[2], n) && n < cap) {
                memcpy(devnum, fields[2], n + 1u);
                found = true;
            }
        }
    }
    free(line);
    (void)fclose(file);
    if (failed) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    return found ? TAMGA_HW_OK : TAMGA_HW_REASON_MISSING;
}

/* The bytewise-first entry of `dir`, or MISSING when it has none. */
static tamga_hw_reason tamga_hw_first_entry(const char *dir, char *name, size_t cap) {
    DIR *handle = opendir(dir);
    struct dirent *entry;
    bool have = false;

    if (handle == NULL) {
        return tamga_hw_errno_reason(errno);
    }
    while ((entry = readdir(handle)) != NULL) {
        if (tamga_hw_skip_dot_entry(entry->d_name) || strlen(entry->d_name) >= cap) {
            continue;
        }
        if (!have || strcmp(entry->d_name, name) < 0) {
            memcpy(name, entry->d_name, strlen(entry->d_name) + 1u);
            have = true;
        }
    }
    (void)closedir(handle);
    return have ? TAMGA_HW_OK : TAMGA_HW_REASON_MISSING;
}

/* Resolves symlinks. `resolved` must hold PATH_MAX bytes. */
static tamga_hw_reason tamga_hw_realpath(const char *path, char *resolved) {
    if (realpath(path, resolved) == NULL) {
        return tamga_hw_errno_reason(errno);
    }
    return TAMGA_HW_OK;
}

/*
 * One hop down the device chain, by marker and never by name: a directory with a
 * file `partition` is a partition (continue with its parent, the disk); one with
 * a subdirectory `dm` or `md` is stacked (continue with the first slave); anything
 * else is the physical disk. `devdir` holds the resolved sysfs directory of the
 * current device and is replaced by the next one. Sets `*physical` when `devdir`
 * is the disk.
 */
static tamga_hw_reason tamga_hw_chain_step(char *devdir, bool *physical) {
    char marker[PATH_MAX];
    char other[PATH_MAX];
    char name[256];
    char slave_real[PATH_MAX];
    tamga_hw_reason reason;

    *physical = false;
    if (!tamga_hw_join(marker, sizeof(marker), devdir, "/partition")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    if (tamga_hw_path_exists(marker)) {
        /* A partition's directory sits inside its disk's. */
        char *slash = strrchr(devdir, '/');
        if (slash == NULL || slash == devdir) {
            return TAMGA_HW_REASON_MISSING;
        }
        *slash = '\0';
        return TAMGA_HW_OK;
    }

    if (!tamga_hw_join(marker, sizeof(marker), devdir, "/dm") ||
        !tamga_hw_join(other, sizeof(other), devdir, "/md")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    if (!tamga_hw_path_is_dir(marker) && !tamga_hw_path_is_dir(other)) {
        *physical = true;
        return TAMGA_HW_OK;
    }

    if (!tamga_hw_join(marker, sizeof(marker), devdir, "/slaves")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    reason = tamga_hw_first_entry(marker, name, sizeof(name));
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    if (!tamga_hw_join3(other, sizeof(other), marker, "/", name)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    reason = tamga_hw_realpath(other, slave_real);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    memcpy(devdir, slave_real, strlen(slave_real) + 1u);
    return TAMGA_HW_OK;
}

static tamga_hw_reason tamga_hw_resolve_physical_disk(char *devdir) {
    int hops = 0;

    for (;;) {
        bool physical = false;
        tamga_hw_reason reason = tamga_hw_chain_step(devdir, &physical);

        if (reason != TAMGA_HW_OK) {
            return reason;
        }
        if (physical) {
            return TAMGA_HW_OK;
        }
        /* One hop per partition-to-disk or dm/md-to-slave step; finding the disk
         * is not a hop. More than the bound is a loop or an absurd stack. */
        if (++hops > TAMGA_HW_MAX_STACK_DEPTH) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
    }
}

/* "nvme<N>n<M>" (digits only) -> "nvme<N>". Multipath names such as nvme0c1n1
 * and every other name do not match. */
static bool tamga_hw_nvme_controller(const char *disk, char *ctrl, size_t cap) {
    size_t i = 4u;
    size_t controller_end;

    if (strncmp(disk, "nvme", 4u) != 0) {
        return false;
    }
    while (disk[i] >= '0' && disk[i] <= '9') {
        i++;
    }
    if (i == 4u || disk[i] != 'n' || i >= cap) {
        return false;
    }
    controller_end = i;
    i++;
    {
        size_t namespace_start = i;
        while (disk[i] >= '0' && disk[i] <= '9') {
            i++;
        }
        if (i == namespace_start || disk[i] != '\0') {
            return false;
        }
    }
    memcpy(ctrl, disk, controller_end);
    ctrl[controller_end] = '\0';
    return true;
}

static tamga_hw_reason tamga_hw_boot_disk_serial(const char *prefix, TamgaHwValue *out) {
    char devnum[TAMGA_HW_DEVNUM_MAX];
    char link[PATH_MAX];
    char devdir[PATH_MAX];
    char path[PATH_MAX];
    TamgaBuf text;
    char physical[TAMGA_HW_SMALL_FILE];
    size_t len = 0u;
    tamga_hw_reason reason;
    tamga_hw_reason first = TAMGA_HW_REASON_MISSING;
    bool seen = false;
    bool absent = false;
    int n;

    reason = tamga_hw_root_devnum(prefix, devnum, sizeof(devnum));
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    n = snprintf(link, sizeof(link), "%s/sys/dev/block/%s", prefix, devnum);
    if (n < 0 || (size_t)n >= sizeof(link)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    reason = tamga_hw_realpath(link, devdir);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    reason = tamga_hw_resolve_physical_disk(devdir);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }

    /* The physical disk's own number names its udev record. */
    if (!tamga_hw_join(path, sizeof(path), devdir, "/dev")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    reason = tamga_hw_read_file(path, physical, sizeof(physical), &len, NULL);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    tamga_hw_trim(physical, &len);
    if (!tamga_hw_devnum_is_valid(physical, len)) {
        return TAMGA_HW_REASON_MISSING;
    }

    /* Candidates, in order: the udev keys, then the NVMe serial file. A
     * candidate that does not exist is skipped; the first existing one decides
     * the reason when none is usable. */
    n = snprintf(path, sizeof(path), "%s/run/udev/data/b%s", prefix, physical);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    tamga_buf_init(&text);
    reason = tamga_hw_read_file_dyn(path, &text, &absent);
    if (reason == TAMGA_HW_OK) {
        bool any_key = false;

        reason = tamga_hw_udev_serial((const char *)text.data, text.len, out, &any_key);
        if (reason == TAMGA_HW_OK) {
            tamga_buf_free(&text);
            return TAMGA_HW_OK;
        }
        if (any_key) {
            seen = true;
            first = reason;
        }
    } else if (!absent) {
        seen = true;
        first = reason;
    }
    tamga_buf_free(&text);

    {
        char ctrl[32];
        const char *disk = tamga_hw_basename(devdir);

        if (tamga_hw_nvme_controller(disk, ctrl, sizeof(ctrl))) {
            n = snprintf(path, sizeof(path), "%s/sys/class/nvme/%s/serial", prefix, ctrl);
            if (n < 0 || (size_t)n >= sizeof(path)) {
                return TAMGA_HW_REASON_IO_ERROR;
            }
            reason = tamga_hw_read_normalised(path, TAMGA_HW_KIND_SERIAL, out, &absent);
            if (reason == TAMGA_HW_OK) {
                return TAMGA_HW_OK;
            }
            if (!absent && !seen) {
                seen = true;
                first = reason;
            }
        }
    }
    return seen ? first : TAMGA_HW_REASON_MISSING;
}

/* --- permanent-mac ------------------------------------------------------ */

static bool tamga_hw_is_symlink(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

/*
 * Is this interface eligible (contract 3.3): not `lo`; `addr_assign_type`
 * exists and is 0; `device` is a symlink and `device/subsystem` a symlink whose
 * target does not end in `usb`; `address` exists, is a valid MAC, and is neither
 * all-zero nor broadcast. Fills `mac` with the normalised address when it is.
 */
static bool tamga_hw_nic_eligible(const char *ifdir, TamgaHwValue *mac) {
    char path[PATH_MAX];
    char attr[TAMGA_HW_SMALL_FILE];
    char target[PATH_MAX];
    size_t len = 0u;
    ssize_t n;
    bool ok = false;

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/addr_assign_type") ||
        tamga_hw_read_file(path, attr, sizeof(attr), &len, NULL) != TAMGA_HW_OK) {
        goto done;
    }
    tamga_hw_trim(attr, &len);
    if (len != 1u || attr[0] != '0') {
        goto done;
    }

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/device") || !tamga_hw_is_symlink(path) ||
        !tamga_hw_join(path, sizeof(path), ifdir, "/device/subsystem")) {
        goto done;
    }
    n = readlink(path, target, sizeof(target) - 1u);
    if (n <= 0) {
        goto done;
    }
    target[n] = '\0';
    while (n > 1 && target[n - 1] == '/') {
        target[--n] = '\0';
    }
    if (strcmp(tamga_hw_basename(target), "usb") == 0) {
        goto done;
    }

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/address") ||
        tamga_hw_read_file(path, attr, sizeof(attr), &len, NULL) != TAMGA_HW_OK) {
        goto done;
    }
    ok = tamga_hw_normalise(TAMGA_HW_KIND_MAC_TEXT, (const unsigned char *)attr, len, mac) ==
         TAMGA_HW_OK;
    if (ok && (strcmp(mac->text, "00:00:00:00:00:00") == 0 ||
               strcmp(mac->text, "ff:ff:ff:ff:ff:ff") == 0)) {
        ok = false;
    }
    if (!ok) {
        tamga_hw_value_wipe(mac);
    }

done:
    /* The raw address (and a partial read of it) never outlives this call. */
    tamga_secure_zero(attr, sizeof(attr));
    return ok;
}

static tamga_hw_reason tamga_hw_permanent_mac(const char *prefix, TamgaHwValue *out) {
    char netdir[PATH_MAX];
    char best_name[256];
    TamgaHwValue candidate;
    bool have = false;
    DIR *handle;
    struct dirent *entry;
    int n;

    memset(&candidate, 0, sizeof(candidate));
    n = snprintf(netdir, sizeof(netdir), "%s/sys/class/net", prefix);
    if (n < 0 || (size_t)n >= sizeof(netdir)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    handle = opendir(netdir);
    if (handle == NULL) {
        return tamga_hw_errno_reason(errno);
    }
    while ((entry = readdir(handle)) != NULL) {
        char ifdir[PATH_MAX];
        const char *name = entry->d_name;

        if (tamga_hw_skip_dot_entry(name) || strcmp(name, "lo") == 0 ||
            strlen(name) >= sizeof(best_name)) {
            continue;
        }
        if (have && strcmp(name, best_name) >= 0) {
            continue; /* cannot beat the current best, skip the reads */
        }
        memset(&candidate, 0, sizeof(candidate));
        if (!tamga_hw_join3(ifdir, sizeof(ifdir), netdir, "/", name) ||
            !tamga_hw_nic_eligible(ifdir, &candidate)) {
            continue;
        }
        memcpy(best_name, name, strlen(name) + 1u);
        memcpy(out, &candidate, sizeof(*out));
        have = true;
    }
    (void)closedir(handle);
    tamga_hw_value_wipe(&candidate);
    return have ? TAMGA_HW_OK : TAMGA_HW_REASON_MISSING;
}

/* --- the single-file sources -------------------------------------------- */

/*
 * The ordered fallback of contract 3.3: candidates are tried in order, one that
 * does not exist is skipped, and the first that yields a usable value wins. When
 * none does the reason is the first EXISTING candidate's, or `missing` when none
 * exists.
 */
static tamga_hw_reason tamga_hw_first_usable(const char *const *paths, size_t count,
                                             TamgaHwValueKind kind, TamgaHwValue *out) {
    tamga_hw_reason first = TAMGA_HW_REASON_MISSING;
    bool seen = false;
    size_t i;

    for (i = 0u; i < count; i++) {
        bool absent = false;
        tamga_hw_reason reason = tamga_hw_read_normalised(paths[i], kind, out, &absent);

        if (reason == TAMGA_HW_OK) {
            return TAMGA_HW_OK;
        }
        if (!absent && !seen) {
            seen = true;
            first = reason;
        }
    }
    return first;
}

static tamga_hw_reason tamga_hw_read_two(const char *prefix, const char *rel_a, const char *rel_b,
                                         TamgaHwValueKind kind, TamgaHwValue *out) {
    char a[PATH_MAX];
    char b[PATH_MAX];
    const char *paths[2];

    if (!tamga_hw_join(a, sizeof(a), prefix, rel_a) ||
        !tamga_hw_join(b, sizeof(b), prefix, rel_b)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    paths[0] = a;
    paths[1] = b;
    return tamga_hw_first_usable(paths, 2u, kind, out);
}

tamga_hw_reason tamga_hw_linux_read(const char *root, tamga_hw_source source, TamgaHwValue *out) {
    char prefix[PATH_MAX];
    char path[PATH_MAX];
    size_t len = (root != NULL) ? strlen(root) : 0u;

    memset(out, 0, sizeof(*out));
    if (len >= sizeof(prefix)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    if (len > 0u) {
        memcpy(prefix, root, len);
    }
    /* The prefix joins paths that start with '/', so none is kept at its end
     * ("/" and "" both mean the real root). */
    while (len > 0u && prefix[len - 1u] == '/') {
        len--;
    }
    prefix[len] = '\0';

    switch (source) {
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
        return tamga_hw_boot_disk_serial(prefix, out);
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
        return tamga_hw_permanent_mac(prefix, out);
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
        /* Root-only on a stock kernel: EACCES is permission-denied, and the
         * default order never reaches this source. */
        if (!tamga_hw_join(path, sizeof(path), prefix, "/sys/class/dmi/id/product_uuid")) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        return tamga_hw_read_normalised(path, TAMGA_HW_KIND_UUID_TEXT, out, NULL);
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
        return tamga_hw_read_two(prefix, "/sys/class/dmi/id/product_serial",
                                 "/sys/class/dmi/id/board_serial", TAMGA_HW_KIND_SERIAL, out);
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
        return tamga_hw_read_two(prefix, "/etc/machine-id", "/var/lib/dbus/machine-id",
                                 TAMGA_HW_KIND_MACHINE_ID, out);
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
    default:
        return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
    }
}

#endif /* !_WIN32 */
