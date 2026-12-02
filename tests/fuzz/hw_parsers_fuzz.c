/*
 * The other parsers that read bytes the machine or a driver hands over: the udev
 * record, the Windows storage descriptor and volume extents, the registry GUID's
 * UTF-16, the normalisers for every kind of value, and the raw SMBIOS UUID. The
 * first input byte picks the parser (smbios_fuzz.c covers the SMBIOS walker).
 *
 * As there, "does not crash" is meaningful under the sanitizers, and the harness
 * also asserts the promise every one of them makes: a value that was produced is
 * a non-empty string of exactly its recorded length, and a failure leaves the
 * value EMPTY -- no partial copy of what was read.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "util/hw_internal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define MAX_UNITS 4096u

static void finish(tamga_hw_reason reason, TamgaHwValue *value) {
    if (reason == TAMGA_HW_OK) {
        if (value->text == NULL || value->len == 0u || strlen(value->text) != value->len) {
            abort();
        }
    } else if (value->text != NULL || value->len != 0u) {
        abort();
    }
    tamga_hw_value_wipe(value);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TamgaHwValue value;
    const uint8_t *rest;
    size_t rest_len;
    tamga_hw_reason reason;

    if (size == 0u) {
        return 0;
    }
    rest = data + 1;
    rest_len = size - 1u;
    memset(&value, 0xA5, sizeof(value));

    switch (data[0] % 6u) {
    case 0: {
        bool any = false;

        reason = tamga_hw_udev_serial((const char *)rest, rest_len, &value, &any);
        if (reason == TAMGA_HW_OK && !any) {
            abort();
        }
        finish(reason, &value);
        break;
    }
    case 1:
        finish(tamga_hw_storage_descriptor_serial(rest, rest_len, &value), &value);
        break;
    case 2: {
        uint32_t disk = 0u;

        reason = tamga_hw_disk_extents_lowest(rest, rest_len, &disk);
        if (reason != TAMGA_HW_OK && reason != TAMGA_HW_REASON_MISSING) {
            abort();
        }
        break;
    }
    case 3: {
        uint16_t units[MAX_UNITS];
        size_t n = rest_len / 2u;
        size_t i;

        if (n > MAX_UNITS) {
            n = MAX_UNITS;
        }
        for (i = 0u; i < n; i++) {
            units[i] = (uint16_t)(rest[2u * i] | ((unsigned)rest[(2u * i) + 1u] << 8));
        }
        finish(tamga_hw_machine_guid_from_wide(units, n, &value), &value);
        break;
    }
    case 4: {
        static const TamgaHwValueKind KINDS[] = {TAMGA_HW_KIND_UUID_TEXT, TAMGA_HW_KIND_SERIAL,
                                                 TAMGA_HW_KIND_MAC_TEXT, TAMGA_HW_KIND_MAC_BYTES,
                                                 TAMGA_HW_KIND_MACHINE_ID};
        size_t k;

        for (k = 0u; k < sizeof(KINDS) / sizeof(KINDS[0]); k++) {
            memset(&value, 0xA5, sizeof(value));
            finish(tamga_hw_normalise(KINDS[k], rest, rest_len, &value), &value);
        }
        break;
    }
    default:
        if (rest_len >= 2u) {
            finish(
                tamga_hw_uuid_from_smbios_bytes(rest + 2, rest_len - 2u, rest[0], rest[1], &value),
                &value);
        }
        break;
    }
    return 0;
}
