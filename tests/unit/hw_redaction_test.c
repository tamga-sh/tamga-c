/*
 * What a failing parser leaves behind, and the registry-GUID conversion.
 *
 * The Windows and macOS readers cannot be driven with a fake OS here, but
 * everything they do with a value after the OS call is portable code, and this
 * file feeds that code raw values carrying a recognisable secret on every
 * failure path: normalisation, the placeholder gate, the udev, SMBIOS,
 * storage-descriptor and GUID parsers. After a failure the output must hold
 * neither the secret nor anything else -- all zero -- and no message the
 * orchestrator builds may contain it. The wipe of the readers' own buffers is
 * the secure-zero call at the end of each, reviewed with the readers.
 */
#include "tamga_test.h"

#include "tamga.h"
#include "tamga_error.h"
#include "util/hw_internal.h"

#include <string.h>

#define SECRET "SECRET-9f3a-do-not-leak"

static bool contains(const void *haystack, size_t size, const char *needle) {
    const unsigned char *h = (const unsigned char *)haystack;
    size_t n = strlen(needle);
    size_t i;

    for (i = 0u; i + n <= size; i++) {
        if (memcmp(h + i, needle, n) == 0) {
            return true;
        }
    }
    return false;
}

static bool all_zero(const void *data, size_t size) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i;

    for (i = 0u; i < size; i++) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

/* Asserts a failed result left nothing in `value`. */
#define ASSERT_WIPED(value)                                                                        \
    do {                                                                                           \
        TT_ASSERT_FALSE(contains(&(value), sizeof(value), SECRET));                                \
        TT_ASSERT(all_zero(&(value), sizeof(value)));                                              \
    } while (0)

TT_TEST(a_failed_normalisation_leaves_no_residue) {
    TamgaHwValue value;
    static const TamgaHwValueKind kinds[] = {TAMGA_HW_KIND_SERIAL, TAMGA_HW_KIND_MACHINE_ID,
                                             TAMGA_HW_KIND_UUID_TEXT, TAMGA_HW_KIND_MAC_TEXT};
    size_t k;
    /* A secret followed by a control byte: invalid for every kind. */
    const unsigned char raw[] = SECRET "\x01";

    for (k = 0u; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        memset(&value, 0xA5, sizeof(value));
        TT_ASSERT_EQ_INT(tamga_hw_normalise_only(kinds[k], raw, sizeof(raw) - 1u, &value),
                         TAMGA_HW_REASON_MISSING);
        ASSERT_WIPED(value);
        memset(&value, 0xA5, sizeof(value));
        TT_ASSERT_EQ_INT(tamga_hw_normalise(kinds[k], raw, sizeof(raw) - 1u, &value),
                         TAMGA_HW_REASON_MISSING);
        ASSERT_WIPED(value);
    }
    memset(&value, 0xA5, sizeof(value));
    TT_ASSERT_EQ_INT(tamga_hw_normalise(TAMGA_HW_KIND_MAC_BYTES, raw, 5u, &value),
                     TAMGA_HW_REASON_MISSING);
    ASSERT_WIPED(value);
}

TT_TEST(a_placeholder_verdict_leaves_no_residue) {
    TamgaHwValue value;
    const unsigned char listed[] = "To be filled by O.E.M.";

    memset(&value, 0xA5, sizeof(value));
    TT_ASSERT_EQ_INT(tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, listed, sizeof(listed) - 1u, &value),
                     TAMGA_HW_REASON_PLACEHOLDER);
    TT_ASSERT(all_zero(&value, sizeof(value)));
}

TT_TEST(the_udev_parser_leaves_no_residue_when_the_serial_is_unusable) {
    TamgaHwValue value;
    bool any = false;
    const char text[] = "E:ID_SERIAL_SHORT=" SECRET "\x01\nE:ID_SCSI_SERIAL=" SECRET "\x02\n";

    memset(&value, 0xA5, sizeof(value));
    TT_ASSERT_EQ_INT(tamga_hw_udev_serial(text, sizeof(text) - 1u, &value, &any),
                     TAMGA_HW_REASON_MISSING);
    TT_ASSERT(any);
    ASSERT_WIPED(value);
}

TT_TEST(the_smbios_walker_leaves_no_residue_when_a_serial_is_unusable) {
    /* One type-1 structure (0x1B bytes formatted, serial index 1) whose only
     * string is the secret plus a control byte. */
    unsigned char table[64];
    size_t n = 0u;
    TamgaHwSmbiosResult result;
    size_t i;

    memset(table, 0, sizeof(table));
    table[0] = 1u;
    table[1] = 0x1Bu;
    table[7] = 1u;
    n = 0x1Bu;
    memcpy(table + n, SECRET "\x01", sizeof(SECRET));
    n += sizeof(SECRET) + 1u; /* string, then the double NUL */
    tamga_hw_smbios_extract(2u, 6u, table, n + 1u, &result);
    TT_ASSERT_EQ_INT(result.system_serial.reason, TAMGA_HW_REASON_MISSING);
    ASSERT_WIPED(result.system_serial.value);
    TT_ASSERT_EQ_INT(result.system_uuid.reason, TAMGA_HW_REASON_PLACEHOLDER);
    TT_ASSERT(all_zero(&result.system_uuid.value, sizeof(result.system_uuid.value)));
    for (i = 0u; i < sizeof(result); i++) {
        TT_ASSERT_FALSE(contains(&result, sizeof(result), SECRET));
    }
}

TT_TEST(the_storage_descriptor_parser_leaves_no_residue_when_the_serial_is_unusable) {
    unsigned char buffer[96];
    TamgaHwValue value;

    memset(buffer, 0, sizeof(buffer));
    buffer[24] = 40u; /* SerialNumberOffset */
    memcpy(buffer + 40, SECRET "\x01", sizeof(SECRET) + 1u);
    memset(&value, 0xA5, sizeof(value));
    TT_ASSERT_EQ_INT(tamga_hw_storage_descriptor_serial(buffer, sizeof(buffer), &value),
                     TAMGA_HW_REASON_MISSING);
    ASSERT_WIPED(value);
}

/* --- the registry GUID --------------------------------------------------- */

static size_t widen(const char *text, uint16_t *out) {
    size_t n = strlen(text);
    size_t i;

    for (i = 0u; i < n; i++) {
        out[i] = (uint16_t)(unsigned char)text[i];
    }
    return n;
}

TT_TEST(a_machine_guid_is_lowercased_and_its_terminators_dropped) {
    uint16_t wide[64];
    TamgaHwValue value;
    size_t n = widen("A1B2C3D4-0000-4000-8000-0123456789AB", wide);

    wide[n] = 0u;
    wide[n + 1u] = 0u; /* more than one terminator is still just a terminator */
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n + 2u, &value), TAMGA_HW_OK);
    TT_ASSERT_EQ_STR(value.text, "a1b2c3d4-0000-4000-8000-0123456789ab");
    tamga_hw_value_wipe(&value);
}

TT_TEST(a_machine_guid_with_an_interior_nul_is_missing_never_truncated) {
    uint16_t wide[64];
    TamgaHwValue value;
    size_t n = widen("0123456789abcdef", wide);

    /* "0123456789abcdef" NUL "tail": read as a C string it would be the shorter,
     * perfectly plausible id. It must be refused instead. */
    wide[n++] = 0u;
    n += widen("tail", wide + n);
    memset(&value, 0xA5, sizeof(value));
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n, &value), TAMGA_HW_REASON_MISSING);
    TT_ASSERT(all_zero(&value, sizeof(value)));
}

TT_TEST(a_machine_guid_outside_ascii_or_empty_is_missing_and_a_long_one_is_read_whole) {
    uint16_t wide[512];
    TamgaHwValue value;
    size_t n = widen("0123456789abcdef", wide);
    size_t i;

    wide[5] = 0x00E9u; /* e with acute */
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n, &value), TAMGA_HW_REASON_MISSING);
    wide[5] = 0x0130u; /* the Turkish capital dotted I: never folded to anything */
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n, &value), TAMGA_HW_REASON_MISSING);
    wide[5] = 0xD800u; /* a lone surrogate: invalid text */
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n, &value), TAMGA_HW_REASON_MISSING);

    memset(wide, 0, sizeof(wide));
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, 8u, &value), TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, 0u, &value), TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(NULL, 4u, &value), TAMGA_HW_REASON_MISSING);

    /* No length ceiling of its own: a long value is read whole, like any other. */
    for (i = 0u; i < 300u; i++) {
        wide[i] = (uint16_t)((i % 2u == 0u) ? 'a' : 'b');
    }
    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, 300u, &value), TAMGA_HW_OK);
    TT_ASSERT_EQ_SIZE(value.len, 300u);
    tamga_hw_value_wipe(&value);
}

TT_TEST(a_placeholder_machine_guid_is_a_placeholder) {
    uint16_t wide[64];
    TamgaHwValue value;
    size_t n = widen("00000000000000000000000000000000", wide);

    TT_ASSERT_EQ_INT(tamga_hw_machine_guid_from_wide(wide, n, &value), TAMGA_HW_REASON_PLACEHOLDER);
    TT_ASSERT(all_zero(&value, sizeof(value)));
}

/* --- the orchestrator over readers that fail with a secret in hand --------- */

typedef struct Fail {
    tamga_hw_reason reason;
} Fail;

static tamga_hw_reason failing_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    (void)source;
    /* Fails with the secret still in hand; the orchestrator must wipe it. */
    if (!tamga_hw_value_set(out, SECRET, strlen(SECRET))) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    return ((Fail *)ctx)->reason;
}

TT_TEST(no_failure_reason_lets_a_secret_into_a_message_or_report) {
    static const tamga_hw_reason reasons[] = {
        TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM, TAMGA_HW_REASON_PERMISSION_DENIED,
        TAMGA_HW_REASON_MISSING, TAMGA_HW_REASON_PLACEHOLDER, TAMGA_HW_REASON_IO_ERROR};
    static const tamga_hw_source order[] = {
        TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, TAMGA_HW_SOURCE_SMBIOS_SERIAL,
        TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC};
    size_t r;

    for (r = 0u; r < sizeof(reasons) / sizeof(reasons[0]); r++) {
        Fail fail;
        tamga_hw_fingerprint fp;
        tamga_hw_fingerprint_init(&fp);
        tamga_hw_report report;
        tamga_hw_report_init(&report);
        char text[512];

        fail.reason = reasons[r];
        TT_ASSERT_EQ_INT(
            tamga_hw_detect_with(failing_reader, &fail, order, sizeof(order) / sizeof(order[0]),
                                 "01926b3e-0000-7000-8000-0000000000aa", NULL, &fp, &report),
            TAMGA_ERR_HW_NO_USABLE_SOURCE);
        TT_ASSERT_FALSE(
            contains(tamga_last_error_message(), strlen(tamga_last_error_message()), SECRET));
        TT_ASSERT_FALSE(contains(&report, sizeof(report), SECRET));
        (void)tamga_hw_report_describe(&report, text, sizeof(text));
        TT_ASSERT_FALSE(contains(text, strlen(text), SECRET));
    }
}

int main(void) {
    TT_RUN(a_failed_normalisation_leaves_no_residue);
    TT_RUN(a_placeholder_verdict_leaves_no_residue);
    TT_RUN(the_udev_parser_leaves_no_residue_when_the_serial_is_unusable);
    TT_RUN(the_smbios_walker_leaves_no_residue_when_a_serial_is_unusable);
    TT_RUN(the_storage_descriptor_parser_leaves_no_residue_when_the_serial_is_unusable);
    TT_RUN(a_machine_guid_is_lowercased_and_its_terminators_dropped);
    TT_RUN(a_machine_guid_with_an_interior_nul_is_missing_never_truncated);
    TT_RUN(a_machine_guid_outside_ascii_or_empty_is_missing_and_a_long_one_is_read_whole);
    TT_RUN(a_placeholder_machine_guid_is_a_placeholder);
    TT_RUN(no_failure_reason_lets_a_secret_into_a_message_or_report);
    return TT_SUMMARY();
}
