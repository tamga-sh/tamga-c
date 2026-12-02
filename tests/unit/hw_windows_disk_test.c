/*
 * boot-disk-serial on a real Windows machine: a value, or `missing` proven by the
 * structure of what the OS returned.
 *
 * Hosted Windows runners vary: some VMs expose a disk descriptor with a serial,
 * some with NONE (SerialNumberOffset 0). A test that demanded a value would fail
 * on the second kind for no fault of the reader, and one that accepted `missing`
 * unconditionally would never notice a reader that failed to read a serial that
 * was there. So this makes the same two native calls itself and decides:
 *
 *   - the descriptor holds a usable serial: detection pinned to the source must
 *     succeed, and its fingerprint must equal one recomputed here from the
 *     serial's own bytes (through the public compute call, a different path from
 *     the reader's);
 *   - it does not (offset 0, an unterminated or unusable string): detection must
 *     report exactly the reason those bytes call for, with no OS error;
 *   - a native call failed: detection must report that same failure.
 *
 * Only numbers and result words are printed; no serial and no hash.
 */
#include "tamga_test.h"

#include "tamga.h"
#include "util/hw_internal.h"

#if defined(TAMGA_TEST_WINDOWS_DISK)

#include <stdio.h>
#include <string.h>

#include "tamga_mem.h"

static const char NS[] = "01926b3e-0000-7000-8000-0000000000aa";

/*
 * The structural facts behind boot-disk-serial, gathered here from the two native
 * steps the reader itself uses (tamga_hw_win_system_disk and tamga_hw_win_descriptor,
 * so both look at the very same bytes). That is the limit of what this proves: it
 * is independent of the reader's OFFSET PARSE and of its HASHING (the descriptor
 * fields are read below by their documented byte positions, the expected
 * fingerprint through the public compute call), not of the calls that fetch the
 * bytes. Every field but `serial` is a number; `serial` is the raw string for this
 * test to hash and wipe, never to print.
 */
typedef struct DiskProbe {
    bool descriptor_ok;
    tamga_hw_reason failed;
    unsigned long disk_number;
    unsigned long returned;
    unsigned long descriptor_size;
    unsigned long serial_offset;
    unsigned long bus_type;
    unsigned char *serial;
    size_t serial_len;
} DiskProbe;

static unsigned long le32(const unsigned char *p) {
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) | ((unsigned long)p[2] << 16) |
           ((unsigned long)p[3] << 24);
}

static void probe_disk(DiskProbe *probe) {
    unsigned char storage[4096];
    unsigned long returned = 0;

    memset(probe, 0, sizeof(*probe));
    probe->failed = tamga_hw_win_system_disk(&probe->disk_number);
    if (probe->failed != TAMGA_HW_OK) {
        return;
    }
    probe->failed =
        tamga_hw_win_descriptor(probe->disk_number, storage, sizeof(storage), &returned);
    if (probe->failed != TAMGA_HW_OK) {
        return;
    }
    probe->descriptor_ok = true;
    probe->returned = returned;
    if (returned >= 36u && returned <= sizeof(storage)) {
        probe->descriptor_size = le32(storage + 4);
        probe->serial_offset = le32(storage + 24);
        probe->bus_type = le32(storage + 28);
        if (probe->serial_offset >= 36u && probe->serial_offset < returned) {
            size_t end = probe->serial_offset;

            while (end < returned && storage[end] != 0u) {
                end++;
            }
            if (end < returned) {
                probe->serial_len = end - probe->serial_offset;
                probe->serial = (unsigned char *)tamga_malloc(probe->serial_len + 1u);
                if (probe->serial != NULL) {
                    memcpy(probe->serial, storage + probe->serial_offset, probe->serial_len);
                    probe->serial[probe->serial_len] = 0u;
                }
            }
        }
    }
    tamga_secure_zero(storage, sizeof(storage));
}

TT_TEST(boot_disk_serial_is_a_value_or_missing_proven_by_structure) {
    DiskProbe probe;
    tamga_hw_options options;
    tamga_hw_fingerprint fp;
    tamga_hw_report report;
    tamga_hw_source pin[1] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL};
    TamgaErrorCode status;

    probe_disk(&probe);
    (void)printf("disk probe: descriptor_ok=%d failed=%s disk=%lu returned=%lu descriptor_size=%lu "
                 "serial_offset=%lu bus_type=%lu serial_bytes=%lu\n",
                 probe.descriptor_ok ? 1 : 0,
                 (probe.failed == TAMGA_HW_OK) ? "none" : tamga_hw_reason_label(probe.failed),
                 probe.disk_number, probe.returned, probe.descriptor_size, probe.serial_offset,
                 probe.bus_type, (unsigned long)probe.serial_len);

    tamga_hw_options_init(&options);
    options.sources = pin;
    options.source_count = 1u;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report_init(&report);
    status = tamga_hw_fingerprint_detect(NS, &options, &fp, &report);

    if (!probe.descriptor_ok) {
        /* A native call failed here: detection has to say the same. */
        TT_ASSERT_EQ_INT(status, TAMGA_ERR_HW_NO_USABLE_SOURCE);
        TT_ASSERT_EQ_SIZE(report.count, 1u);
        TT_ASSERT_EQ_INT(report.attempts[0].reason, probe.failed);
        (void)printf("boot-disk-serial: not read, a native call failed (%s)\n",
                     tamga_hw_reason_label(probe.failed));
    } else {
        TamgaHwValue serial;
        tamga_hw_reason reason = TAMGA_HW_REASON_MISSING;

        memset(&serial, 0, sizeof(serial));
        if (probe.serial != NULL) {
            reason =
                tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, probe.serial, probe.serial_len, &serial);
        }
        if (reason == TAMGA_HW_OK) {
            const char *labels[] = {"scheme", "ns", "source", "value"};
            const char *values[4];
            char *expected = NULL;

            values[0] = "tamga-hw-v1";
            values[1] = NS;
            values[2] = "boot-disk-serial";
            values[3] = serial.text;
            TT_ASSERT_EQ_INT(tamga_fingerprint_compute(labels, values, 4u, &expected), TAMGA_OK);
            TT_ASSERT_EQ_INT(status, TAMGA_OK);
            TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
            TT_ASSERT_EQ_STR(fp.value, expected);
            tamga_string_free(expected);
            (void)printf("boot-disk-serial: read, and equal to the fingerprint recomputed from the "
                         "descriptor's own bytes\n");
        } else {
            /* No usable serial in the descriptor: the reader must say exactly that. */
            TT_ASSERT_EQ_INT(status, TAMGA_ERR_HW_NO_USABLE_SOURCE);
            TT_ASSERT_EQ_SIZE(report.count, 1u);
            TT_ASSERT_EQ_INT(report.attempts[0].reason, reason);
            TT_ASSERT_EQ_INT(report.attempts[0].os_error, 0);
            (void)printf("boot-disk-serial: %s, proven by the descriptor (serial_offset=%lu)\n",
                         tamga_hw_reason_label(reason), probe.serial_offset);
        }
        tamga_hw_value_wipe(&serial);
    }
    if (probe.serial != NULL) {
        tamga_secure_free(probe.serial, probe.serial_len + 1u);
    }
}

int main(void) {
    TT_RUN(boot_disk_serial_is_a_value_or_missing_proven_by_structure);
    return TT_SUMMARY();
}

#else

int main(void) {
    (void)printf("hw_windows_disk_test: skipped (needs a Windows build with the feature on)\n");
    return TT_SUMMARY();
}

#endif
