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

static const char NS[] = "01926b3e-0000-7000-8000-0000000000aa";

TT_TEST(boot_disk_serial_is_a_value_or_missing_proven_by_structure) {
    TamgaHwDiskProbe probe;
    tamga_hw_options options;
    tamga_hw_fingerprint fp;
    tamga_hw_report report;
    tamga_hw_source pin[1] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL};
    TamgaErrorCode status;

    (void)tamga_hw_disk_probe(&probe);
    (void)printf(
        "disk probe: volume_ok=%d descriptor_ok=%d failed=%s os_error=%d disk=%lu returned=%lu "
        "descriptor_size=%lu serial_offset=%lu bus_type=%lu serial_bytes=%lu\n",
        probe.volume_ok ? 1 : 0, probe.descriptor_ok ? 1 : 0,
        (probe.failed == TAMGA_HW_OK) ? "none" : tamga_hw_reason_label(probe.failed),
        probe.os_error, (unsigned long)probe.disk_number, (unsigned long)probe.returned,
        (unsigned long)probe.descriptor_size, (unsigned long)probe.serial_offset,
        (unsigned long)probe.bus_type, (unsigned long)probe.serial_len);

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
                         tamga_hw_reason_label(reason), (unsigned long)probe.serial_offset);
        }
        tamga_hw_value_wipe(&serial);
    }
    tamga_hw_disk_probe_wipe(&probe);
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
