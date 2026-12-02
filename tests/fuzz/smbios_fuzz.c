/*
 * The SMBIOS walker runs on firmware-supplied bytes that no user controls and
 * no review has seen, so every offset and length in it is attacker-grade input.
 * Two entry points are driven: the walker itself, with the first two bytes
 * choosing the SMBIOS version, and the Windows RawSMBIOSData splitter, whose
 * `Length` field is the firmware's own claim about the buffer.
 *
 * Beyond "does not crash" (which AddressSanitizer and UBSan make meaningful
 * here), the harness asserts what the walker promises: every field either
 * carries a usable value of a bounded length or carries a reason, never both
 * and never neither.
 */
/* strnlen is POSIX; glibc hides it under a strict -std=c11 (see hw_linux.c). */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "util/hw_internal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void check_field(const TamgaHwSmbiosField *field) {
    if (field->reason == TAMGA_HW_OK) {
        size_t len = strnlen(field->value.text, sizeof(field->value.text));

        if (len == sizeof(field->value.text) || len != field->value.len || len == 0u) {
            abort();
        }
    } else if (field->value.len != 0u || field->value.text[0] != '\0') {
        /* A failed field must not leave a partial value behind. */
        abort();
    }
}

static void walk(uint8_t major, uint8_t minor, const unsigned char *table, size_t table_len) {
    TamgaHwSmbiosResult result;

    memset(&result, 0xA5, sizeof(result)); /* the walker must set every field */
    tamga_hw_smbios_extract(major, minor, table, table_len, &result);
    check_field(&result.system_uuid);
    check_field(&result.system_serial);
    check_field(&result.board_serial);
    tamga_hw_smbios_result_wipe(&result);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;

    if (size >= 2u) {
        walk(data[0], data[1], data + 2, size - 2u);
    }
    if (tamga_hw_smbios_split_raw(data, size, &major, &minor, &table, &table_len)) {
        if (table_len > size) {
            abort();
        }
        walk(major, minor, table, table_len);
    }
    return 0;
}
