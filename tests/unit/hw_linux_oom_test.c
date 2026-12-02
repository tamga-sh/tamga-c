/*
 * The Linux reader with every allocation failed in turn.
 *
 * A value read from the machine is heap-allocated, so a failed allocation looks like
 * a failed read -- and a reader that took it for one would go on to the NEXT
 * candidate or interface and succeed with it: the same machine, a different value,
 * from a transient shortage of memory. Each walk below builds a tree where the
 * first choice and a fallback both have a value, runs the reader once to get the
 * answer, then once per allocation with that one failing. A perturbed run must
 * either give exactly the same value or fail with io-error AND the `oom` mark that
 * stops the detector -- never the fallback's value and never `missing`.
 *
 * Whitebox (see tamga_add_whitebox_test): it compiles the reader against the
 * allocator double, so it needs the failing allocator's counters.
 */
#include "tamga_test.h"

#include "support/failing_alloc.h"
#include "tamga_mem.h"
#include "util/hw_internal.h"

#if defined(_WIN32)

int main(void) {
    (void)printf("hw_linux_oom_test: skipped on Windows (the Linux reader is not built there)\n");
    return TT_SUMMARY();
}

#else

#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool make_dirs(const char *root, const char *relative_dir) {
    char path[1024];
    size_t i;

    if (snprintf(path, sizeof(path), "%s/%s", root, relative_dir) >= (int)sizeof(path)) {
        return false;
    }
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

static bool put(const char *root, const char *relative, const char *text) {
    char path[1024];
    char dir[1024];
    const char *slash = strrchr(relative, '/');
    FILE *file;
    bool ok;

    if (slash != NULL) {
        size_t n = (size_t)(slash - relative);

        if (n >= sizeof(dir)) {
            return false;
        }
        memcpy(dir, relative, n);
        dir[n] = '\0';
        if (!make_dirs(root, dir)) {
            return false;
        }
    }
    if (snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path)) {
        return false;
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        return false;
    }
    ok = fwrite(text, 1u, strlen(text), file) == strlen(text);
    return fclose(file) == 0 && ok;
}

static bool link_to(const char *root, const char *relative, const char *target) {
    char path[1024];

    return snprintf(path, sizeof(path), "%s/%s", root, relative) < (int)sizeof(path) &&
           symlink(target, path) == 0;
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st;
    (void)flag;
    (void)ftw;
    return remove(path);
}

static void remove_tree(const char *path) {
    (void)nftw(path, remove_entry, 32, FTW_DEPTH | FTW_PHYS);
}

/*
 * Runs `source` against `root`, unperturbed and then with each allocation failed.
 * `expect` is the value of the unperturbed run.
 */
static void walk(const char *label, const char *root, tamga_hw_source source, const char *expect) {
    TamgaHwValue value;
    unsigned long total;
    unsigned long n;

    tamga_test_alloc_reset();
    memset(&value, 0, sizeof(value));
    if (tamga_hw_linux_read(root, source, &value) != TAMGA_HW_OK || value.text == NULL ||
        strcmp(value.text, expect) != 0) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: %s did not give \"%s\" before any injection\n", tt_current_,
                      label, expect);
        tamga_hw_value_wipe(&value);
        return;
    }
    tamga_hw_value_wipe(&value);
    total = tamga_test_alloc_calls;
    if (total == 0uL || tamga_test_alloc_live != 0uL) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: %s made %lu allocations and left %lu live\n", tt_current_,
                      label, total, tamga_test_alloc_live);
        return;
    }

    for (n = 1uL; n <= total; n++) {
        tamga_hw_reason reason;

        tamga_test_alloc_reset();
        tamga_test_alloc_fail_at = n;
        memset(&value, 0, sizeof(value));
        reason = tamga_hw_linux_read(root, source, &value);
        if (reason == TAMGA_HW_OK) {
            if (value.text == NULL || strcmp(value.text, expect) != 0) {
                tt_failures_++;
                (void)fprintf(stderr,
                              "FAIL %s: %s gave a different value when allocation %lu of %lu "
                              "failed\n",
                              tt_current_, label, n, total);
            }
        } else if (reason != TAMGA_HW_REASON_IO_ERROR || !value.oom || value.os_error != 0) {
            /* `missing`, `placeholder` or an io-error without the oom mark would let the
             * detector go on to a weaker source. */
            tt_failures_++;
            (void)fprintf(stderr,
                          "FAIL %s: %s returned reason %d (oom=%d) when allocation %lu of %lu "
                          "failed\n",
                          tt_current_, label, (int)reason, value.oom ? 1 : 0, n, total);
        }
        tamga_hw_value_wipe(&value);
        if (tamga_test_alloc_live != 0uL) {
            tt_failures_++;
            (void)fprintf(stderr, "FAIL %s: %s leaked %lu block(s) when allocation %lu failed\n",
                          tt_current_, label, tamga_test_alloc_live, n);
            tamga_test_alloc_reset();
            return;
        }
    }
    tamga_test_alloc_reset();
}

static bool make_root(char *root, size_t cap) {
    const char *tmp = getenv("TMPDIR");

    (void)snprintf(root, cap, "%s/tamga-hwoom-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    return mkdtemp(root) != NULL;
}

TT_TEST(the_machine_id_never_falls_to_its_fallback_when_an_allocation_fails) {
    char root[1024];

    TT_ASSERT(make_root(root, sizeof(root)));
    TT_ASSERT(put(root, "etc/machine-id", "0123456789abcdef0123456789abcdef\n"));
    TT_ASSERT(put(root, "var/lib/dbus/machine-id", "fedcba9876543210fedcba9876543210\n"));
    walk("os-machine-id", root, TAMGA_HW_SOURCE_OS_MACHINE_ID, "0123456789abcdef0123456789abcdef");
    remove_tree(root);
}

TT_TEST(the_smbios_serial_never_falls_to_the_board_serial_when_an_allocation_fails) {
    char root[1024];

    TT_ASSERT(make_root(root, sizeof(root)));
    TT_ASSERT(put(root, "sys/class/dmi/id/product_serial", "SYSTEM-SERIAL-1\n"));
    TT_ASSERT(put(root, "sys/class/dmi/id/board_serial", "BOARD-SERIAL-1\n"));
    walk("smbios-serial", root, TAMGA_HW_SOURCE_SMBIOS_SERIAL, "SYSTEM-SERIAL-1");
    remove_tree(root);
}

TT_TEST(the_boot_disk_never_falls_to_the_nvme_serial_when_an_allocation_fails) {
    char root[1024];

    TT_ASSERT(make_root(root, sizeof(root)));
    TT_ASSERT(put(root, "proc/self/mountinfo", "36 35 8:0 / / rw - ext4 /dev/nvme0n1p1 rw\n"));
    TT_ASSERT(make_dirs(root, "sys/devices/pci0/block/nvme0n1"));
    TT_ASSERT(make_dirs(root, "sys/dev/block"));
    TT_ASSERT(put(root, "sys/devices/pci0/block/nvme0n1/dev", "8:0\n"));
    TT_ASSERT(link_to(root, "sys/dev/block/8:0", "../../devices/pci0/block/nvme0n1"));
    TT_ASSERT(put(root, "run/udev/data/b8:0", "E:ID_SERIAL_SHORT=UDEV-SERIAL-1\n"));
    TT_ASSERT(put(root, "sys/class/nvme/nvme0/serial", "NVME-SERIAL-1\n"));
    walk("boot-disk-serial", root, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "UDEV-SERIAL-1");
    remove_tree(root);
}

TT_TEST(the_mac_never_falls_to_another_interface_when_an_allocation_fails) {
    char root[1024];
    static const char *const NICS[2] = {"eth0", "eth1"};
    static const char *const MACS[2] = {"52:54:00:aa:00:01\n", "52:54:00:bb:00:02\n"};
    size_t i;

    TT_ASSERT(make_root(root, sizeof(root)));
    TT_ASSERT(make_dirs(root, "sys/bus/pci"));
    for (i = 0u; i < 2u; i++) {
        char path[256];

        (void)snprintf(path, sizeof(path), "sys/class/net/%s/addr_assign_type", NICS[i]);
        TT_ASSERT(put(root, path, "0\n"));
        (void)snprintf(path, sizeof(path), "sys/class/net/%s/address", NICS[i]);
        TT_ASSERT(put(root, path, MACS[i]));
        (void)snprintf(path, sizeof(path), "sys/class/net/%s/device", NICS[i]);
        TT_ASSERT(link_to(root, path, "../../../bus/pci"));
    }
    TT_ASSERT(link_to(root, "sys/bus/pci/subsystem", "../../bus/pci"));
    walk("permanent-mac", root, TAMGA_HW_SOURCE_PERMANENT_MAC, "52:54:00:aa:00:01");
    remove_tree(root);
}

int main(void) {
    TT_RUN(the_machine_id_never_falls_to_its_fallback_when_an_allocation_fails);
    TT_RUN(the_smbios_serial_never_falls_to_the_board_serial_when_an_allocation_fails);
    TT_RUN(the_boot_disk_never_falls_to_the_nvme_serial_when_an_allocation_fails);
    TT_RUN(the_mac_never_falls_to_another_interface_when_an_allocation_fails);
    return TT_SUMMARY();
}

#endif
