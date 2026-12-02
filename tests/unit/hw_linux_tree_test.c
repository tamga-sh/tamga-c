/*
 * The Linux reader against the shared fake trees (the manifests in vectors/linux-tree/).
 *
 * Each manifest describes one fake machine root: directories, files, exact
 * bytes and relative symlinks. It is materialised into a fresh temporary
 * directory, the reader is pointed at it as the injectable root, and every
 * `expect` source and every `detect` entry is checked. The manifests are
 * enumerated from the directory, so a tree added to the vectors runs without an
 * edit here.
 *
 * POSIX only: the trees need symlinks and file names containing ':' (udev's
 * b8:0). A Windows runner skips them, and the Linux reader is not used there.
 */
#include "hw_vectors.h"

#include "tamga_error.h"
#include "tamga_mem.h"

#if defined(_WIN32)

int main(void) {
    (void)printf("hw_linux_tree_test: skipped on Windows (symlinks and ':' in names); "
                 "the Linux reader is not used there\n");
    return 0;
}

#else

#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>

#define TREE_DIR HWV_DIR "/linux-tree"
#define MAX_MANIFESTS 512

/* --- materialising a tree ----------------------------------------------- */

static bool make_dirs(const char *root, const char *relative_dir) {
    char path[2048];
    size_t i;

    if (snprintf(path, sizeof(path), "%s/%s", root, relative_dir) >= (int)sizeof(path)) {
        return false;
    }
    /* mkdir -p, one segment at a time, below the root. */
    for (i = strlen(root) + 1u; path[i] != '\0'; i++) {
        if (path[i] == '/') {
            path[i] = '\0';
            if (mkdir(path, 0700) != 0 && errno != EEXIST) {
                return false;
            }
            path[i] = '/';
        }
    }
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

/* Creates the parent directory of a relative path. */
static bool make_parent(const char *root, const char *relative) {
    char dir[2048];
    const char *slash = strrchr(relative, '/');
    size_t n;

    if (slash == NULL) {
        return true;
    }
    n = (size_t)(slash - relative);
    if (n >= sizeof(dir)) {
        return false;
    }
    memcpy(dir, relative, n);
    dir[n] = '\0';
    return make_dirs(root, dir);
}

static bool write_file(const char *root, const char *relative, const unsigned char *bytes,
                       size_t len) {
    char path[2048];
    FILE *file;
    bool ok;

    if (!make_parent(root, relative) ||
        snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path)) {
        return false;
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        return false;
    }
    ok = len == 0u || fwrite(bytes, 1u, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool materialise(const char *root, const TamgaJson *manifest) {
    const TamgaJson *dirs = tamga_json_object_get(manifest, "dirs");
    const TamgaJson *files = tamga_json_object_get(manifest, "files");
    const TamgaJson *files_hex = tamga_json_object_get(manifest, "files_hex");
    const TamgaJson *symlinks = tamga_json_object_get(manifest, "symlinks");
    size_t i;

    for (i = 0u; i < tamga_json_array_len(dirs); i++) {
        if (!make_dirs(root, tamga_json_as_string(tamga_json_array_at(dirs, i), NULL))) {
            return false;
        }
    }
    for (i = 0u; i < tamga_json_object_len(files); i++) {
        size_t len = 0u;
        const char *text = tamga_json_as_string(tamga_json_object_value_at(files, i), &len);

        if (text == NULL || !write_file(root, tamga_json_object_key_at(files, i),
                                        (const unsigned char *)text, len)) {
            return false;
        }
    }
    for (i = 0u; i < tamga_json_object_len(files_hex); i++) {
        const char *hex = tamga_json_as_string(tamga_json_object_value_at(files_hex, i), NULL);
        size_t hex_len = (hex != NULL) ? strlen(hex) : 0u;
        unsigned char *bytes = (unsigned char *)malloc((hex_len / 2u) + 1u);
        bool ok = bytes != NULL && hex != NULL && tamga_hex_decode(hex, hex_len, bytes) &&
                  write_file(root, tamga_json_object_key_at(files_hex, i), bytes, hex_len / 2u);

        free(bytes);
        if (!ok) {
            return false;
        }
    }
    for (i = 0u; i < tamga_json_object_len(symlinks); i++) {
        const char *relative = tamga_json_object_key_at(symlinks, i);
        const char *target = tamga_json_as_string(tamga_json_object_value_at(symlinks, i), NULL);
        char path[2048];

        if (target == NULL || !make_parent(root, relative) ||
            snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path) ||
            symlink(target, path) != 0) {
            return false;
        }
    }
    return true;
}

/* nftw callback: removes whatever it is handed (a file, a symlink as itself, or an
 * already-emptied directory, since the walk is depth-first). */
static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st;
    (void)flag;
    (void)ftw;
    return remove(path);
}

/* Removes a tree without following symlinks (FTW_PHYS), children before parents. */
static void remove_tree(const char *path) {
    (void)nftw(path, remove_entry, 32, FTW_DEPTH | FTW_PHYS);
}

/* --- running one manifest ------------------------------------------------ */

static const tamga_hw_source LINUX_ORDER[] = {
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_OS_MACHINE_ID};

/* The reader's context is the address of a `const char *` holding the root. */
static tamga_hw_reason linux_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    return tamga_hw_linux_read(*(const char *const *)ctx, source, out);
}

static void run_detect(const char *file, const char *root, const TamgaJson *entry) {
    const char *name = hwv_str(entry, "name");
    const char *ns = hwv_str(entry, "namespace");
    const TamgaJson *pin = tamga_json_object_get(entry, "sources");
    const TamgaJson *expect = tamga_json_object_get(entry, "expect");
    tamga_hw_source pinned[TAMGA_HW_MAX_SOURCES + 2u];
    size_t pinned_count = 0u;
    tamga_hw_options options;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    TamgaErrorCode status;
    size_t k;

    if (name == NULL || ns == NULL || expect == NULL) {
        hwv_fail(file, "?", "malformed detect entry");
        return;
    }
    tamga_hw_options_init(&options);
    options.allow_os_install_ids =
        tamga_json_bool_or(tamga_json_object_get(entry, "allow_os_install_ids"), false);
    if (pin != NULL && !tamga_json_is_null(pin)) {
        for (k = 0u; k < tamga_json_array_len(pin); k++) {
            tamga_hw_source source;

            if (!hwv_source(tamga_json_as_string(tamga_json_array_at(pin, k), NULL), &source)) {
                (void)printf("%s/%s: skipped (a pin label the enum cannot express)\n", file, name);
                return;
            }
            if (pinned_count < sizeof(pinned) / sizeof(pinned[0])) {
                pinned[pinned_count++] = source;
            }
        }
        options.sources = pinned;
        options.source_count = pinned_count;
    }
    status = tamga_hw_detect_with(linux_reader, &root, LINUX_ORDER,
                                  sizeof(LINUX_ORDER) / sizeof(LINUX_ORDER[0]), ns, &options, &fp,
                                  &report);

    if (hwv_has(expect, "fingerprint")) {
        if (status != TAMGA_OK) {
            hwv_fail(file, name, "expected a fingerprint, got %s (%s)", tamga_error_name(status),
                     tamga_last_error_message());
        } else if (strcmp(fp.value, hwv_str(expect, "fingerprint")) != 0 ||
                   strcmp(tamga_hw_source_label(fp.source), hwv_str(expect, "source")) != 0 ||
                   strcmp(tamga_hw_strength_label(fp.strength), hwv_str(expect, "strength")) != 0) {
            hwv_fail(file, name, "got %s via %s, want %s via %s", fp.value,
                     tamga_hw_source_label(fp.source), hwv_str(expect, "fingerprint"),
                     hwv_str(expect, "source"));
        }
        return;
    }
    if (strcmp(hwv_str(expect, "error"), "invalid-namespace") == 0) {
        if (status != TAMGA_ERR_HW_INVALID_NAMESPACE) {
            hwv_fail(file, name, "expected invalid-namespace, got %s", tamga_error_name(status));
        }
    } else if (strcmp(hwv_str(expect, "error"), "invalid-options") == 0) {
        if (status != TAMGA_ERR_HW_INVALID_OPTIONS) {
            hwv_fail(file, name, "expected invalid-options, got %s", tamga_error_name(status));
        }
    } else {
        const TamgaJson *reasons = tamga_json_object_get(expect, "reasons");

        if (status != TAMGA_ERR_HW_NO_USABLE_SOURCE ||
            report.count != tamga_json_array_len(reasons)) {
            hwv_fail(file, name, "expected no-usable-source with %zu attempts, got %s with %zu",
                     tamga_json_array_len(reasons), tamga_error_name(status), report.count);
            return;
        }
        for (k = 0u; k < report.count; k++) {
            const TamgaJson *want = tamga_json_array_at(reasons, k);

            if (strcmp(tamga_hw_source_label(report.attempts[k].source), hwv_str(want, "source")) !=
                    0 ||
                strcmp(tamga_hw_reason_label(report.attempts[k].reason), hwv_str(want, "reason")) !=
                    0) {
                hwv_fail(file, name, "attempt %zu is %s/%s, want %s/%s", k,
                         tamga_hw_source_label(report.attempts[k].source),
                         tamga_hw_reason_label(report.attempts[k].reason), hwv_str(want, "source"),
                         hwv_str(want, "reason"));
            }
        }
    }
}

static int compare_names(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

TT_TEST(every_fake_tree_reads_as_the_vector_says) {
    DIR *dir = opendir(TREE_DIR);
    char *names[MAX_MANIFESTS];
    size_t count = 0u;
    size_t i;
    size_t sources_checked = 0u;
    size_t detects_checked = 0u;
    struct dirent *entry;
    char template_path[1024];
    const char *tmp = getenv("TMPDIR");

    TT_ASSERT_NOT_NULL(dir);
    while ((entry = readdir(dir)) != NULL && count < MAX_MANIFESTS) {
        size_t n = strlen(entry->d_name);

        if (n > 5u && strcmp(entry->d_name + n - 5u, ".json") == 0) {
            names[count] = (char *)malloc(n + 1u);
            TT_ASSERT_NOT_NULL(names[count]);
            memcpy(names[count], entry->d_name, n + 1u);
            count++;
        }
    }
    (void)closedir(dir);
    TT_ASSERT(count > 0u);
    qsort(names, count, sizeof(names[0]), compare_names);

    (void)snprintf(template_path, sizeof(template_path), "%s/tamga-hwtree-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    for (i = 0u; i < count; i++) {
        char path[1024];
        char root_template[1100];
        TamgaJson *manifest;
        const TamgaJson *expect;
        const TamgaJson *detect;
        size_t k;

        (void)snprintf(path, sizeof(path), "%s/%s", TREE_DIR, names[i]);
        manifest = hwv_load_json_path(path);
        if (manifest == NULL) {
            hwv_fail(names[i], "?", "not readable");
            free(names[i]);
            continue;
        }
        (void)snprintf(root_template, sizeof(root_template), "%s", template_path);
        if (mkdtemp(root_template) == NULL || !materialise(root_template, manifest)) {
            hwv_fail(names[i], "?", "could not materialise the tree");
            remove_tree(root_template);
            tamga_json_free(manifest);
            free(names[i]);
            continue;
        }

        expect = tamga_json_object_get(manifest, "expect");
        for (k = 0u; k < tamga_json_object_len(expect); k++) {
            const char *label = tamga_json_object_key_at(expect, k);
            tamga_hw_source source;
            TamgaHwValue value;
            tamga_hw_reason reason;

            if (!hwv_source(label, &source)) {
                hwv_fail(names[i], label, "unknown source label");
                continue;
            }
            memset(&value, 0xA5, sizeof(value));
            reason = tamga_hw_linux_read(root_template, source, &value);
            hwv_check_result(names[i], label, "reader", reason, &value,
                             tamga_json_object_value_at(expect, k));
            sources_checked++;
        }
        detect = tamga_json_object_get(manifest, "detect");
        for (k = 0u; k < tamga_json_array_len(detect); k++) {
            run_detect(names[i], root_template, tamga_json_array_at(detect, k));
            detects_checked++;
        }
        remove_tree(root_template);
        tamga_json_free(manifest);
        free(names[i]);
    }
    (void)printf("linux-tree: %zu manifests, %zu source checks, %zu detect checks\n", count,
                 sources_checked, detects_checked);
}

/* --- failures the manifests cannot materialise -------------------------- */

static bool put(const char *root, const char *relative, const char *text) {
    return write_file(root, relative, (const unsigned char *)text, strlen(text));
}

/*
 * EACCES and generic I/O errors are not in the shared vectors (a test may run as
 * root, and a manifest cannot express them). They are built here instead:
 * a mode-000 file, a directory where a file should be, and a file too big to
 * be an identifier.
 */
TT_TEST(unreadable_and_broken_files_map_to_their_reasons) {
    char root[1024];
    char root_again[1024];
    char path[1100];
    TamgaHwValue value;
    const char *tmp = getenv("TMPDIR");
    bool is_root = geteuid() == 0;
    char *big;
    size_t i;

    (void)snprintf(root, sizeof(root), "%s/tamga-hwfail-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));

    /* A directory where /etc/machine-id should be: the read fails with EISDIR. */
    TT_ASSERT(make_dirs(root, "etc/machine-id"));
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_OS_MACHINE_ID, &value),
                     TAMGA_HW_REASON_IO_ERROR);

    /* ... and the dbus copy still wins when it is usable (ordered fallback). */
    TT_ASSERT(put(root, "var/lib/dbus/machine-id", "0123456789ABCDEF\n"));
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_OS_MACHINE_ID, &value), TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "0123456789abcdef");
    tamga_hw_value_wipe(&value);

    /* A single file over 64 KiB is io-error, never a prefix; the failure carries no
     * OS code (nothing failed in the OS). */
    big = (char *)malloc(65538u);
    TT_ASSERT_NOT_NULL(big);
    memset(big, 'a', 65537u);
    big[65537] = '\0';
    TT_ASSERT(put(root, "sys/class/dmi/id/product_serial", big));
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_SMBIOS_SERIAL, &value),
                     TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(value.os_error, 0);

    /* ... but exactly 64 KiB is within the bound, and nothing caps the VALUE: a
     * serial of that length is read whole (as a sibling SDK reads it). */
    for (i = 0u; i < 65536u; i += 2u) {
        memcpy(big + i, "ab", 2u);
    }
    big[65536] = '\0';
    TT_ASSERT(put(root, "sys/class/dmi/id/product_serial", big));
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_SMBIOS_SERIAL, &value), TAMGA_HW_OK);
    TT_ASSERT_EQ_SIZE(value.len, 65536u);
    TT_ASSERT_EQ_INT(memcmp(value.text, big, 65536u), 0);
    tamga_hw_value_wipe(&value);
    free(big);

    /* Over the cap again, so the board serial below is what answers. */
    big = (char *)malloc(65538u);
    TT_ASSERT_NOT_NULL(big);
    memset(big, 'a', 65537u);
    big[65537] = '\0';
    TT_ASSERT(put(root, "sys/class/dmi/id/product_serial", big));
    free(big);
    TT_ASSERT(put(root, "sys/class/dmi/id/board_serial", "BOARD-1\n"));
    /* The first EXISTING candidate decides the reason only when none is usable;
     * here the second is, so it wins. */
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_SMBIOS_SERIAL, &value), TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "BOARD-1");
    tamga_hw_value_wipe(&value);

    if (!is_root) {
        /* A refused read is permission-denied, whether it is the whole answer ... */
        TT_ASSERT(
            put(root, "sys/class/dmi/id/product_uuid", "4c4c4544-0042-3510-8039-b7c04f594d32\n"));
        (void)snprintf(path, sizeof(path), "%s/sys/class/dmi/id/product_uuid", root);
        TT_ASSERT_EQ_INT(chmod(path, 0), 0);
        TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, &value),
                         TAMGA_HW_REASON_PERMISSION_DENIED);
        TT_ASSERT_EQ_INT(value.len, 0);
        TT_ASSERT_EQ_INT(value.os_error, EACCES);

        /* ... or the first existing candidate's reason when no candidate is usable.
         * A fresh tree, so each file is created once with its final mode. */
        remove_tree(root);
        (void)snprintf(root_again, sizeof(root_again), "%s/tamga-hwfail2-XXXXXX",
                       (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
        TT_ASSERT_NOT_NULL(mkdtemp(root_again));
        TT_ASSERT(put(root_again, "sys/class/dmi/id/product_serial", "x\n"));
        (void)snprintf(path, sizeof(path), "%s/sys/class/dmi/id/product_serial", root_again);
        TT_ASSERT_EQ_INT(chmod(path, 0), 0);
        TT_ASSERT(put(root_again, "sys/class/dmi/id/board_serial", "None\n"));
        TT_ASSERT_EQ_INT(tamga_hw_linux_read(root_again, TAMGA_HW_SOURCE_SMBIOS_SERIAL, &value),
                         TAMGA_HW_REASON_PERMISSION_DENIED);
        remove_tree(root_again);
        return;
    } else {
        (void)printf("running as root: the permission-denied cases are skipped\n");
    }
    remove_tree(root);
}

/* --- the errno mapping and the OS code that rides along -------------------- */

/*
 * Contract 3.3 and 3.8, literally: ENOENT is missing, EACCES is permission-denied,
 * every other errno is io-error -- EPERM and ENOTDIR too. The reason also reports the code for the
 * failures that have one.
 */
TT_TEST(the_errno_mapping_follows_the_contract) {
    TamgaHwValue value;
    char root[1024];
    const char *tmp = getenv("TMPDIR");

    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(ENOENT), TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(ENOTDIR), TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(EACCES), TAMGA_HW_REASON_PERMISSION_DENIED);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(EPERM), TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(EIO), TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(EISDIR), TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(tamga_hw_linux_errno_reason(ELOOP), TAMGA_HW_REASON_IO_ERROR);

    /* A directory where a file should be: io-error, carrying EISDIR. */
    (void)snprintf(root, sizeof(root), "%s/tamga-hwerrno-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));
    TT_ASSERT(make_dirs(root, "etc/machine-id"));
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_OS_MACHINE_ID, &value),
                     TAMGA_HW_REASON_IO_ERROR);
    TT_ASSERT_EQ_INT(value.os_error, EISDIR);

    /* A genuinely missing file: missing, and no code (there is nothing to carry). */
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, &value),
                     TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(value.os_error, 0);
    remove_tree(root);
}

/* --- no size limit on the files the disk walk reads ---------------------- */

/*
 * A disk called `disk` (devices/pci0/block/<disk>, number 8:0) with the mountinfo
 * and the udev record supplied by the caller. `dev_text` is the content of the
 * disk's own `dev` file. A NULL udev record means none.
 */
static bool build_disk(const char *root, const char *disk, const char *dev_text,
                       const char *mountinfo, size_t mountinfo_len, const char *udev,
                       size_t udev_len) {
    char path[2048];
    char rel[512];

    (void)snprintf(rel, sizeof(rel), "sys/devices/pci0/block/%s", disk);
    if (!make_dirs(root, rel) || !make_dirs(root, "sys/dev/block")) {
        return false;
    }
    (void)snprintf(rel, sizeof(rel), "sys/devices/pci0/block/%s/dev", disk);
    if (!put(root, rel, dev_text) ||
        !write_file(root, "proc/self/mountinfo", (const unsigned char *)mountinfo, mountinfo_len)) {
        return false;
    }
    if (udev != NULL &&
        !write_file(root, "run/udev/data/b8:0", (const unsigned char *)udev, udev_len)) {
        return false;
    }
    (void)snprintf(path, sizeof(path), "%s/sys/dev/block/8:0", root);
    (void)snprintf(rel, sizeof(rel), "../../devices/pci0/block/%s", disk);
    return symlink(rel, path) == 0;
}

static bool build_plain_disk(const char *root, const char *mountinfo, size_t mountinfo_len,
                             const char *udev, size_t udev_len) {
    return build_disk(root, "sda", "8:0\n", mountinfo, mountinfo_len, udev, udev_len);
}

/* printf into buf[*used..cap): false, and nothing advanced, if it would not fit. */
static bool append_text(char *buf, size_t cap, size_t *used, const char *fmt, ...)
    TAMGA_PRINTF(4, 5);

static bool append_text(char *buf, size_t cap, size_t *used, const char *fmt, ...) {
    va_list args;
    int n;

    va_start(args, fmt);
    n = vsnprintf(buf + *used, cap - *used, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= cap - *used) {
        return false;
    }
    *used += (size_t)n;
    return true;
}

/* Appends `count` ordinary mount lines (none of them the root) to a malloc'd text. */
static char *many_mounts(size_t count, size_t extra_per_line, size_t *len) {
    size_t cap = count * (extra_per_line + 96u) + 4096u;
    char *text = (char *)malloc(cap);
    size_t used = 0u;
    size_t i;

    if (text == NULL) {
        return NULL;
    }
    for (i = 0u; i < count; i++) {
        if (!append_text(text, cap, &used, "%zu 1 0:%zu / /mnt/volume%zu rw,noatime ", 100u + i,
                         i % 4000u, i) ||
            extra_per_line >= cap - used) {
            free(text);
            return NULL;
        }
        memset(text + used, 'o', extra_per_line);
        used += extra_per_line;
        if (!append_text(text, cap, &used, " - tmpfs tmpfs rw\n")) {
            free(text);
            return NULL;
        }
    }
    *len = used;
    return text;
}

/*
 * A host with hundreds of mounts has a mountinfo of hundreds of kilobytes, and one
 * mount can carry a very long option string. A reader that capped the file or a
 * line would lose the `/` line and silently fall through to a weaker source,
 * which is a different fingerprint for the same machine. The `/` line is placed
 * after 100 KB of other mounts, before another 100 KB, with a line of 200 KB on
 * either side of it, and with a 200 KB option string on the root line itself.
 */
TT_TEST(a_mountinfo_of_hundreds_of_kilobytes_still_finds_the_root) {
    char root[1024];
    const char *tmp = getenv("TMPDIR");
    size_t before_len = 0u;
    size_t after_len = 0u;
    size_t huge = 200000u;
    char *before = many_mounts(3000u, 0u, &before_len);
    char *after = many_mounts(3000u, 0u, &after_len);
    char *long_line = (char *)malloc(huge + 256u);
    char *mountinfo;
    size_t total;
    size_t used = 0u;
    TamgaHwValue value;

    TT_ASSERT_NOT_NULL(before);
    TT_ASSERT_NOT_NULL(after);
    TT_ASSERT_NOT_NULL(long_line);
    TT_ASSERT(before_len > 100000u);
    memset(long_line, 'x', huge);
    long_line[huge] = '\0';

    total = before_len + after_len + (3u * huge) + 1024u;
    mountinfo = (char *)malloc(total);
    TT_ASSERT_NOT_NULL(mountinfo);
    memcpy(mountinfo + used, before, before_len);
    used += before_len;
    TT_ASSERT(append_text(mountinfo, total, &used, "5 1 0:5 / /proc/odd rw %s - proc proc rw\n",
                          long_line));
    /* The real root, its own option string 200 KB long. */
    TT_ASSERT(
        append_text(mountinfo, total, &used, "36 1 8:0 / / rw,%s - ext4 /dev/sda rw\n", long_line));
    TT_ASSERT(append_text(mountinfo, total, &used, "6 1 0:6 / /sys/odd rw %s - sysfs sysfs rw\n",
                          long_line));
    memcpy(mountinfo + used, after, after_len);
    used += after_len;
    free(before);
    free(after);
    free(long_line);

    (void)snprintf(root, sizeof(root), "%s/tamga-hwbig-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));
    TT_ASSERT(build_plain_disk(root, mountinfo, used, "E:ID_SERIAL_SHORT=SN-FROM-BIG-MOUNTINFO\n",
                               strlen("E:ID_SERIAL_SHORT=SN-FROM-BIG-MOUNTINFO\n")));
    free(mountinfo);

    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                     TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "SN-FROM-BIG-MOUNTINFO");
    tamga_hw_value_wipe(&value);
    remove_tree(root);
}

/* The same for the udev record: a disk with very many by-id links. */
TT_TEST(a_udev_record_of_hundreds_of_kilobytes_still_yields_its_serial) {
    char root[1024];
    const char *tmp = getenv("TMPDIR");
    const char *line =
        "S:disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0-0-0-0-part-with-a-long-name\n";
    size_t line_len = strlen(line);
    size_t lines = 4000u;
    size_t total = (lines * line_len) + 256u;
    char *udev = (char *)malloc(total);
    size_t used = 0u;
    size_t i;
    TamgaHwValue value;

    TT_ASSERT_NOT_NULL(udev);
    for (i = 0u; i < lines; i++) {
        memcpy(udev + used, line, line_len);
        used += line_len;
    }
    TT_ASSERT(used > 100000u);
    TT_ASSERT(append_text(udev, total, &used, "E:ID_SERIAL_SHORT=SN-AFTER-300KB\n"));

    (void)snprintf(root, sizeof(root), "%s/tamga-hwbigudev-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));
    TT_ASSERT(build_plain_disk(root, "36 1 8:0 / / rw - ext4 /dev/sda rw\n",
                               strlen("36 1 8:0 / / rw - ext4 /dev/sda rw\n"), udev, used));
    free(udev);
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                     TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "SN-AFTER-300KB");
    tamga_hw_value_wipe(&value);
    remove_tree(root);
}

static tamga_hw_reason linux_reader_for_ro(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    return tamga_hw_linux_read(*(const char *const *)ctx, source, out);
}

/* --- mountinfo fields are split on the ASCII space byte and nothing else ---- */

/*
 * mountinfo escapes only space, tab, newline and backslash, so any other byte
 * -- a non-breaking space (U+00A0), a Unicode line or paragraph separator, a NEL
 * -- is part of a path and must not split a field. A reader that split on
 * "whitespace" in the Unicode or locale sense would miscount the fields of such a
 * line, miss the root mount, and silently fall through to a weaker source.
 */
TT_TEST(mountinfo_fields_split_on_the_ascii_space_byte_only) {
    static const char *const paths[] = {
        "/a\xC2\xA0"
        "b", /* U+00A0 NO-BREAK SPACE */
        "/a\xE2\x80\xA8"
        "b", /* U+2028 LINE SEPARATOR */
        "/a\xE2\x80\xA9"
        "b", /* U+2029 PARAGRAPH SEPARATOR */
        "/a\xC2\x85"
        "b", /* U+0085 NEL */
        "/a\xE3\x80\x80"
        "b", /* U+3000 IDEOGRAPHIC SPACE */
        "/a\x0b"
        "b", /* VT, which isspace() accepts */
        "/a\x0c"
        "b", /* FF */
        "/a\r"
        "b",        /* a lone CR */
        "/a\\040b", /* an escaped space, as the kernel writes it */
    };
    size_t i;

    for (i = 0u; i < sizeof(paths) / sizeof(paths[0]); i++) {
        char root[1024];
        char line[256];
        const char *tmp = getenv("TMPDIR");
        TamgaHwValue value;
        int n = snprintf(line, sizeof(line), "36 35 8:0 %s / rw - ext4 /dev/sda1 rw\n", paths[i]);

        TT_ASSERT(n > 0 && (size_t)n < sizeof(line));

        (void)snprintf(root, sizeof(root), "%s/tamga-hwsplit-XXXXXX",
                       (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
        TT_ASSERT_NOT_NULL(mkdtemp(root));
        TT_ASSERT(build_plain_disk(root, line, (size_t)n, "E:ID_SERIAL_SHORT=SN-SPLIT\n",
                                   strlen("E:ID_SERIAL_SHORT=SN-SPLIT\n")));
        TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                         TAMGA_HW_OK);
        TT_ASSERT_EQ_STR(value.text, "SN-SPLIT");
        tamga_hw_value_wipe(&value);
        remove_tree(root);
    }
}

/* --- the maj:min guards ----------------------------------------------------- */

/*
 * A maj:min read from the machine is used to build a path (`sys/dev/block/<maj:min>`,
 * `run/udev/data/b<maj:min>`), so it is checked before it is: digits, one colon,
 * digits, a bounded length. Each bad shape below is offered once as the mountinfo
 * device number and once as the disk's `dev` file, and must give `missing` -- and
 * for the traversal shapes a decoy placed where an unchecked path would land must
 * stay unread (`outside:0` is a symlink to a valid disk whose udev record has a
 * serial, so a reader that followed `../../outside:0` would return it).
 */
TT_TEST(a_malformed_device_number_is_missing_and_never_becomes_a_path) {
    static const char *const bad[] = {
        "",
        "8",
        "8:",
        ":0",
        "8:0:1",
        "8::0",
        "a:b",
        "-1:0",
        "../../outside:0",
        "../outside:0",
        "8:0/../../outside:0",
        "8/../../x:0",
        "0x8:0",
        "8:0\x01",
        "1234567890123456789012345678901:1",
        "12345678901234567890123456789012345:1",
    };
    size_t i;
    size_t where;

    for (where = 0u; where < 2u; where++) {
        for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
            char root[1024];
            char link[2048];
            char line[256];
            char devfile[128];
            const char *tmp = getenv("TMPDIR");
            TamgaHwValue value;
            int n;

            /* where 0: bad number in mountinfo; where 1: bad number in the dev file. */
            n = snprintf(line, sizeof(line), "36 35 %s %s / rw - ext4 /dev/sda1 rw\n",
                         (where == 0u) ? bad[i] : "8:0", "/");
            TT_ASSERT(n > 0 && (size_t)n < sizeof(line));
            (void)snprintf(devfile, sizeof(devfile), "%s\n", (where == 1u) ? bad[i] : "8:0");
            (void)snprintf(root, sizeof(root), "%s/tamga-hwdev-XXXXXX",
                           (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
            TT_ASSERT_NOT_NULL(mkdtemp(root));
            TT_ASSERT(build_disk(root, "sda", devfile, line, (size_t)n,
                                 "E:ID_SERIAL_SHORT=SN-MUST-NOT-BE-READ\n",
                                 strlen("E:ID_SERIAL_SHORT=SN-MUST-NOT-BE-READ\n")));
            /* The decoy: what an unchecked "../../outside:0" would resolve to. */
            (void)snprintf(link, sizeof(link), "%s/outside:0", root);
            TT_ASSERT_EQ_INT(symlink("sys/devices/pci0/block/sda", link), 0);
            memset(&value, 0xA5, sizeof(value));
            if (tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value) !=
                TAMGA_HW_REASON_MISSING) {
                hwv_fail("devnum-guard", bad[i], "%s: not missing",
                         (where == 0u) ? "mountinfo" : "dev file");
            }
            TT_ASSERT(value.text == NULL || strstr(value.text, "MUST-NOT") == NULL);
            remove_tree(root);
        }
    }
}

/* --- a refused udev file falls through to the NVMe serial ------------------- */

TT_TEST(an_unreadable_udev_record_falls_through_to_the_nvme_serial) {
    char root[1024];
    char path[2048];
    const char *tmp = getenv("TMPDIR");
    TamgaHwValue value;

    if (geteuid() == 0) {
        (void)printf("running as root: the unreadable-udev case is skipped\n");
        return;
    }
    (void)snprintf(root, sizeof(root), "%s/tamga-hwnvme-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));
    TT_ASSERT(build_disk(root, "nvme0n1", "8:0\n", "36 35 8:0 / / rw - ext4 /dev/nvme0n1p1 rw\n",
                         strlen("36 35 8:0 / / rw - ext4 /dev/nvme0n1p1 rw\n"),
                         "E:ID_SERIAL_SHORT=SN-FROM-UDEV\n",
                         strlen("E:ID_SERIAL_SHORT=SN-FROM-UDEV\n")));
    TT_ASSERT(put(root, "sys/class/nvme/nvme0/serial", "NVME-SN-1\n"));

    /* Readable: udev wins, being first. */
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                     TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "SN-FROM-UDEV");
    tamga_hw_value_wipe(&value);

    /* Refused: the record cannot be read, so the next candidate answers. */
    (void)snprintf(path, sizeof(path), "%s/run/udev/data/b8:0", root);
    TT_ASSERT_EQ_INT(chmod(path, 0), 0);
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                     TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "NVME-SN-1");
    tamga_hw_value_wipe(&value);

    /* Refused, and no NVMe serial either: the first existing candidate's reason. */
    (void)snprintf(path, sizeof(path), "%s/sys/class/nvme/nvme0/serial", root);
    TT_ASSERT_EQ_INT(unlink(path), 0);
    TT_ASSERT_EQ_INT(tamga_hw_linux_read(root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, &value),
                     TAMGA_HW_REASON_PERMISSION_DENIED);
    remove_tree(root);
}

/* --- the reader never modifies what it is given ----------------------------- */

TT_TEST(detection_leaves_the_callers_inputs_untouched) {
    char ns[] = "01926b3e-0000-7000-8000-0000000000aa";
    char ns_copy[sizeof(ns)];
    tamga_hw_source pin[2] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC};
    tamga_hw_source pin_copy[2];
    tamga_hw_options options;
    tamga_hw_options options_copy;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    char root[1024];
    const char *tmp = getenv("TMPDIR");

    memcpy(ns_copy, ns, sizeof(ns));
    memcpy(pin_copy, pin, sizeof(pin));
    tamga_hw_options_init(&options);
    options.sources = pin;
    options.source_count = 2u;
    memcpy(&options_copy, &options, sizeof(options));

    (void)snprintf(root, sizeof(root), "%s/tamga-hwro-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    TT_ASSERT_NOT_NULL(mkdtemp(root));
    TT_ASSERT(build_plain_disk(root, "36 35 8:0 / / rw - ext4 /dev/sda1 rw\n",
                               strlen("36 35 8:0 / / rw - ext4 /dev/sda1 rw\n"),
                               "E:ID_SERIAL_SHORT=SN-RO\n", strlen("E:ID_SERIAL_SHORT=SN-RO\n")));
    TT_ASSERT_EQ_INT(tamga_hw_detect_with(linux_reader_for_ro, &(const char *){root}, NULL, 0u, ns,
                                          &options, &fp, &report),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(ns, ns_copy);
    TT_ASSERT_EQ_MEM(pin, pin_copy, sizeof(pin));
    TT_ASSERT_EQ_MEM(&options, &options_copy, sizeof(options));
    remove_tree(root);
}

int main(void) {
    TT_RUN(every_fake_tree_reads_as_the_vector_says);
    TT_RUN(unreadable_and_broken_files_map_to_their_reasons);
    TT_RUN(the_errno_mapping_follows_the_contract);
    TT_RUN(a_mountinfo_of_hundreds_of_kilobytes_still_finds_the_root);
    TT_RUN(a_udev_record_of_hundreds_of_kilobytes_still_yields_its_serial);
    TT_RUN(mountinfo_fields_split_on_the_ascii_space_byte_only);
    TT_RUN(a_malformed_device_number_is_missing_and_never_becomes_a_path);
    TT_RUN(an_unreadable_udev_record_falls_through_to_the_nvme_serial);
    TT_RUN(detection_leaves_the_callers_inputs_untouched);
    return TT_SUMMARY();
}

#endif /* _WIN32 */
