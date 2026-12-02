/*
 * hw_linux.c -- the Linux hardware-fingerprint reader: file reads only.
 *
 * Nothing here spawns a process or consults PATH. Every path is built under an
 * injectable root (TamgaHwLinuxRoots), so the whole reader runs against a fake
 * tree in tests. It also compiles on macOS and other POSIX systems for exactly
 * that reason; only the dispatch in hardware_fingerprint.c decides whether it
 * is used for real.
 *
 * What is read comes from the kernel and from udev, i.e. from the machine, so
 * no name, length or number in it is trusted: every path is built with a
 * checked snprintf, every directory walk is bounded, and a value that does not
 * fit is refused rather than truncated.
 */
/*
 * realpath (X/Open), readlink, fdopen and O_CLOEXEC (POSIX 2008) are hidden by
 * glibc under a strict -std=c11 unless a feature-test macro asks for them.
 * _XOPEN_SOURCE 700 is the one that covers all of them: realpath is XSI, so
 * _POSIX_C_SOURCE alone does not declare it. Apple's
 * headers expose them regardless, so a macOS-only build never notices. It has to
 * precede every include, because the macro only takes effect before the first
 * system header is pulled in. Kept in the source rather than passed from CMake
 * so the file is still correct when a test compiles it directly; the same
 * pattern, for the same reason, is at the top of src/http/client.c.
 */
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) */
#define _XOPEN_SOURCE 700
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

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Small sysfs attributes and ID files. */
#define TAMGA_HW_SMALL_FILE 4096u
/* A udev database record. Larger than any real one; a bigger file is refused
 * instead of being parsed half-way. */
#define TAMGA_HW_UDEV_FILE 16384u
/* One line of /proc/self/mountinfo. Longer lines are skipped whole. */
#define TAMGA_HW_MOUNTINFO_LINE 8192u
/* dm-on-dm-on-partition stacks are a handful deep; this only stops a cycle. */
#define TAMGA_HW_MAX_STACK_DEPTH 8
/* "maj:min" with generous room for the digits. */
#define TAMGA_HW_DEVNUM_MAX 32u

void tamga_hw_linux_default_roots(TamgaHwLinuxRoots *roots) {
    roots->proc = "/proc";
    roots->sys = "/sys";
    roots->run = "/run";
    roots->etc = "/etc";
    roots->var = "/var";
}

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
 * A file that does not fit is io-error, never a prefix.
 */
static tamga_hw_reason tamga_hw_read_file(const char *path, char *buf, size_t cap,
                                          size_t *out_len) {
    size_t used = 0u;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char probe = 0;
    ssize_t n;

    if (fd < 0) {
        return tamga_hw_errno_reason(errno);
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
                                                TamgaHwValue *out) {
    char raw[TAMGA_HW_SMALL_FILE];
    size_t len = 0u;
    tamga_hw_reason reason = tamga_hw_read_file(path, raw, sizeof(raw), &len);

    if (reason == TAMGA_HW_OK) {
        reason = tamga_hw_normalise(kind, (const unsigned char *)raw, len, out);
    }
    tamga_secure_zero(raw, sizeof(raw));
    return reason;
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
 * than one line claims "/" (a mount stacked over the root), the last one is the
 * one that is visible, so the last one wins.
 */
static tamga_hw_reason tamga_hw_root_devnum(const TamgaHwLinuxRoots *roots, char *devnum,
                                            size_t cap) {
    char path[PATH_MAX];
    char line[TAMGA_HW_MOUNTINFO_LINE];
    bool found = false;
    bool skipping = false;
    FILE *file;
    int fd;

    if (!tamga_hw_join(path, sizeof(path), roots->proc, "/self/mountinfo")) {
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

    while (fgets(line, (int)sizeof(line), file) != NULL) {
        size_t len = strlen(line);
        bool complete = len > 0u && line[len - 1u] == '\n';
        char *fields[5];
        size_t count = 0u;
        char *cursor = line;

        if (skipping) {
            skipping = !complete;
            continue;
        }
        if (!complete) {
            /* Longer than the buffer: not a line this reader can trust. */
            skipping = true;
            continue;
        }
        /* id parent maj:min root mountpoint ... -- the first five fields. */
        while (count < 5u) {
            while (*cursor == ' ') {
                cursor++;
            }
            if (*cursor == '\0' || *cursor == '\n') {
                break;
            }
            fields[count++] = cursor;
            while (*cursor != ' ' && *cursor != '\0' && *cursor != '\n') {
                cursor++;
            }
            if (*cursor != '\0') {
                *cursor++ = '\0';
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
    (void)fclose(file);
    return found ? TAMGA_HW_OK : TAMGA_HW_REASON_MISSING;
}

/* The lexicographically first entry of `dir`, or MISSING when it has none. */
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
 * Follows partitions to their disk and dm/md devices to their first slave until
 * a physical disk is reached. `devdir` holds the resolved sysfs directory of
 * the starting device on entry and of the physical disk on success.
 */
static tamga_hw_reason tamga_hw_resolve_physical_disk(char *devdir) {
    int depth;

    for (depth = 0; depth < TAMGA_HW_MAX_STACK_DEPTH; depth++) {
        char probe[PATH_MAX];
        char name[256];
        char slave[PATH_MAX];
        char slave_real[PATH_MAX];
        tamga_hw_reason reason;
        bool stacked;

        if (!tamga_hw_join(probe, sizeof(probe), devdir, "/partition")) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        if (tamga_hw_path_exists(probe)) {
            /* A partition's directory sits inside its disk's. */
            char *slash = strrchr(devdir, '/');
            if (slash == NULL || slash == devdir) {
                return TAMGA_HW_REASON_MISSING;
            }
            *slash = '\0';
            continue;
        }

        if (!tamga_hw_join(probe, sizeof(probe), devdir, "/dm") ||
            !tamga_hw_join(slave, sizeof(slave), devdir, "/md")) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        stacked = tamga_hw_path_is_dir(probe) || tamga_hw_path_is_dir(slave);
        if (!stacked) {
            return TAMGA_HW_OK;
        }

        if (!tamga_hw_join(probe, sizeof(probe), devdir, "/slaves")) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        reason = tamga_hw_first_entry(probe, name, sizeof(name));
        if (reason != TAMGA_HW_OK) {
            return reason;
        }
        if (!tamga_hw_join3(slave, sizeof(slave), probe, "/", name)) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        reason = tamga_hw_realpath(slave, slave_real);
        if (reason != TAMGA_HW_OK) {
            return reason;
        }
        memcpy(devdir, slave_real, strlen(slave_real) + 1u);
    }
    return TAMGA_HW_REASON_MISSING;
}

/* "nvme0n1" -> "nvme0". False for any other name. */
static bool tamga_hw_nvme_controller(const char *disk, char *ctrl, size_t cap) {
    size_t i = 4u;
    size_t digits;

    if (strncmp(disk, "nvme", 4u) != 0) {
        return false;
    }
    digits = i;
    while (disk[i] >= '0' && disk[i] <= '9') {
        i++;
    }
    if (i == digits || disk[i] != 'n' || i + 1u >= cap) {
        return false;
    }
    memcpy(ctrl, disk, i);
    ctrl[i] = '\0';
    return true;
}

static tamga_hw_reason tamga_hw_boot_disk_serial(const TamgaHwLinuxRoots *roots,
                                                 TamgaHwValue *out) {
    char devnum[TAMGA_HW_DEVNUM_MAX];
    char link[PATH_MAX];
    char devdir[PATH_MAX];
    char path[PATH_MAX];
    char text[TAMGA_HW_UDEV_FILE];
    char physical[TAMGA_HW_SMALL_FILE];
    size_t len = 0u;
    tamga_hw_reason reason;
    tamga_hw_reason result = TAMGA_HW_REASON_MISSING;

    reason = tamga_hw_root_devnum(roots, devnum, sizeof(devnum));
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    if (!tamga_hw_join3(link, sizeof(link), roots->sys, "/dev/block/", devnum)) {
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
    reason = tamga_hw_read_file(path, physical, sizeof(physical), &len);
    if (reason != TAMGA_HW_OK) {
        return reason;
    }
    tamga_hw_trim(physical, &len);
    if (!tamga_hw_devnum_is_valid(physical, len)) {
        return TAMGA_HW_REASON_MISSING;
    }

    if (!tamga_hw_join3(path, sizeof(path), roots->run, "/udev/data/b", physical)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    reason = tamga_hw_read_file(path, text, sizeof(text), &len);
    if (reason == TAMGA_HW_OK) {
        reason = tamga_hw_udev_serial(text, len, out);
        tamga_secure_zero(text, sizeof(text));
        if (reason == TAMGA_HW_OK) {
            return TAMGA_HW_OK;
        }
        result = reason;
    } else if (reason != TAMGA_HW_REASON_MISSING) {
        return reason;
    }

    {
        char ctrl[32];
        const char *disk = tamga_hw_basename(devdir);

        if (tamga_hw_nvme_controller(disk, ctrl, sizeof(ctrl))) {
            int n = snprintf(path, sizeof(path), "%s/class/nvme/%s/serial", roots->sys, ctrl);

            if (n < 0 || (size_t)n >= sizeof(path)) {
                return TAMGA_HW_REASON_IO_ERROR;
            }
            reason = tamga_hw_read_normalised(path, TAMGA_HW_KIND_SERIAL, out);
            if (reason == TAMGA_HW_OK) {
                return TAMGA_HW_OK;
            }
            if (reason != TAMGA_HW_REASON_MISSING || result == TAMGA_HW_REASON_MISSING) {
                result = reason;
            }
        }
    }
    return result;
}

/* --- permanent-mac ------------------------------------------------------ */

static bool tamga_hw_mac_is_all(const char *mac, char digit) {
    size_t i;

    if (strlen(mac) != 17u) {
        return false;
    }
    for (i = 0u; i < 17u; i++) {
        char c = mac[i];
        if ((i % 3u) == 2u) {
            if (c != ':') {
                return false;
            }
        } else if (c != digit && !(digit == 'f' && c == 'F')) {
            return false;
        }
    }
    return true;
}

/*
 * Does this interface qualify: a permanent address (addr_assign_type 0), a
 * backing `device` that is not USB. Fills `mac` with its trimmed address when
 * it does.
 */
static bool tamga_hw_nic_qualifies(const char *ifdir, char *mac, size_t cap) {
    char path[PATH_MAX];
    char attr[TAMGA_HW_SMALL_FILE];
    char target[PATH_MAX];
    size_t len = 0u;
    ssize_t n;

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/addr_assign_type") ||
        tamga_hw_read_file(path, attr, sizeof(attr), &len) != TAMGA_HW_OK) {
        return false;
    }
    tamga_hw_trim(attr, &len);
    if (len != 1u || attr[0] != '0') {
        return false;
    }

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/device") || !tamga_hw_path_exists(path)) {
        return false;
    }
    if (!tamga_hw_join(path, sizeof(path), ifdir, "/device/subsystem")) {
        return false;
    }
    n = readlink(path, target, sizeof(target) - 1u);
    if (n > 0) {
        target[n] = '\0';
        if (strcmp(tamga_hw_basename(target), "usb") == 0) {
            return false;
        }
    }

    if (!tamga_hw_join(path, sizeof(path), ifdir, "/address") ||
        tamga_hw_read_file(path, attr, sizeof(attr), &len) != TAMGA_HW_OK) {
        return false;
    }
    tamga_hw_trim(attr, &len);
    if (len == 0u || len >= cap || tamga_hw_mac_is_all(attr, '0') ||
        tamga_hw_mac_is_all(attr, 'f')) {
        tamga_secure_zero(attr, sizeof(attr));
        return false;
    }
    memcpy(mac, attr, len + 1u);
    tamga_secure_zero(attr, sizeof(attr));
    return true;
}

static tamga_hw_reason tamga_hw_permanent_mac(const TamgaHwLinuxRoots *roots, TamgaHwValue *out) {
    char netdir[PATH_MAX];
    char best_name[256];
    char best_mac[64];
    bool have = false;
    DIR *handle;
    struct dirent *entry;
    tamga_hw_reason reason;

    if (!tamga_hw_join(netdir, sizeof(netdir), roots->sys, "/class/net")) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    handle = opendir(netdir);
    if (handle == NULL) {
        return tamga_hw_errno_reason(errno);
    }
    while ((entry = readdir(handle)) != NULL) {
        char ifdir[PATH_MAX];
        char mac[64];
        const char *name = entry->d_name;

        if (tamga_hw_skip_dot_entry(name) || strcmp(name, "lo") == 0 ||
            strlen(name) >= sizeof(best_name)) {
            continue;
        }
        if (have && strcmp(name, best_name) >= 0) {
            continue; /* cannot beat the current best, skip the reads */
        }
        if (!tamga_hw_join3(ifdir, sizeof(ifdir), netdir, "/", name) ||
            !tamga_hw_nic_qualifies(ifdir, mac, sizeof(mac))) {
            continue;
        }
        memcpy(best_name, name, strlen(name) + 1u);
        memcpy(best_mac, mac, strlen(mac) + 1u);
        have = true;
    }
    (void)closedir(handle);
    if (!have) {
        return TAMGA_HW_REASON_MISSING;
    }
    reason = tamga_hw_normalise(TAMGA_HW_KIND_MAC_TEXT, (const unsigned char *)best_mac,
                                strlen(best_mac), out);
    tamga_secure_zero(best_mac, sizeof(best_mac));
    return reason;
}

/* --- the single-file sources -------------------------------------------- */

/* Tries each path in turn; the first that yields a value wins, and when none
 * does the reason is the last one's. */
static tamga_hw_reason tamga_hw_first_usable(const char *const *paths, size_t count,
                                             TamgaHwValueKind kind, TamgaHwValue *out) {
    tamga_hw_reason reason = TAMGA_HW_REASON_MISSING;
    size_t i;

    for (i = 0u; i < count; i++) {
        reason = tamga_hw_read_normalised(paths[i], kind, out);
        if (reason == TAMGA_HW_OK) {
            return TAMGA_HW_OK;
        }
    }
    return reason;
}

static tamga_hw_reason tamga_hw_read_two(const char *root_a, const char *rel_a, const char *root_b,
                                         const char *rel_b, TamgaHwValueKind kind,
                                         TamgaHwValue *out) {
    char a[PATH_MAX];
    char b[PATH_MAX];
    const char *paths[2];

    if (!tamga_hw_join(a, sizeof(a), root_a, rel_a) ||
        !tamga_hw_join(b, sizeof(b), root_b, rel_b)) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    paths[0] = a;
    paths[1] = b;
    return tamga_hw_first_usable(paths, 2u, kind, out);
}

tamga_hw_reason tamga_hw_linux_read(const TamgaHwLinuxRoots *roots, tamga_hw_source source,
                                    TamgaHwValue *out) {
    char path[PATH_MAX];

    memset(out, 0, sizeof(*out));
    switch (source) {
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
        return tamga_hw_boot_disk_serial(roots, out);
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
        return tamga_hw_permanent_mac(roots, out);
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
        /* Root-only on a stock kernel: EACCES is permission-denied, and the
         * default order never reaches this source. */
        if (!tamga_hw_join(path, sizeof(path), roots->sys, "/class/dmi/id/product_uuid")) {
            return TAMGA_HW_REASON_IO_ERROR;
        }
        return tamga_hw_read_normalised(path, TAMGA_HW_KIND_UUID_TEXT, out);
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
        return tamga_hw_read_two(roots->sys, "/class/dmi/id/product_serial", roots->sys,
                                 "/class/dmi/id/board_serial", TAMGA_HW_KIND_SERIAL, out);
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
        return tamga_hw_read_two(roots->etc, "/machine-id", roots->var, "/lib/dbus/machine-id",
                                 TAMGA_HW_KIND_MACHINE_ID, out);
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
    default:
        return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
    }
}

#endif /* !_WIN32 */
