#include <string.h>

#include "tamga_mem.h"
#include "util/hw_internal.h"

bool tamga_hw_smbios_split_raw(const unsigned char *blob, size_t blob_len, uint8_t *major,
                               uint8_t *minor, const unsigned char **table, size_t *table_len) {
    uint32_t declared;
    size_t available;

    if (blob == NULL || major == NULL || minor == NULL || table == NULL || table_len == NULL ||
        blob_len < TAMGA_HW_RAW_SMBIOS_HEADER_LEN) {
        return false;
    }
    /* Bytes 0 and 3 (Used20CallingMethod, DmiRevision) are not needed. `Length`
     * is a little-endian u32 and is the firmware's claim about the table that
     * follows. The table is BOUNDED by it -- bytes past `Length` are never read
     * -- and a `Length` larger than the bytes present is clamped to what is
     * present rather than believed. */
    declared = (uint32_t)blob[4] | ((uint32_t)blob[5] << 8) | ((uint32_t)blob[6] << 16) |
               ((uint32_t)blob[7] << 24);
    available = blob_len - TAMGA_HW_RAW_SMBIOS_HEADER_LEN;
    *major = blob[1];
    *minor = blob[2];
    *table = blob + TAMGA_HW_RAW_SMBIOS_HEADER_LEN;
    *table_len = ((size_t)declared < available) ? (size_t)declared : available;
    return true;
}

void tamga_hw_smbios_result_wipe(TamgaHwSmbiosResult *result) {
    tamga_hw_value_wipe(&result->system_uuid.value);
    tamga_hw_value_wipe(&result->system_serial.value);
    tamga_hw_value_wipe(&result->board_serial.value);
    memset(result, 0, sizeof(*result));
}

/* --- the structure walk (contract 3.3, Windows 1) ------------------------- */

#define TAMGA_SMBIOS_TYPE_SYSTEM 1u
#define TAMGA_SMBIOS_TYPE_BASEBOARD 2u
#define TAMGA_SMBIOS_TYPE_END 127u
#define TAMGA_SMBIOS_HEADER_LEN 4u
#define TAMGA_SMBIOS_SERIAL_INDEX_AT 0x07u
#define TAMGA_SMBIOS_SERIAL_MIN_LEN 0x08u
#define TAMGA_SMBIOS_UUID_AT 0x08u
#define TAMGA_SMBIOS_UUID_MIN_LEN 0x18u

static void tamga_hw_smbios_set_missing(TamgaHwSmbiosField *field) {
    memset(field, 0, sizeof(*field));
    field->reason = TAMGA_HW_REASON_MISSING;
}

/*
 * Finds the end of the string set that starts at `start`: the offset just past
 * its terminating double NUL. An empty set is two NULs. False when the double
 * NUL is not inside the table -- the structure is truncated.
 */
static bool tamga_hw_smbios_string_set_end(const unsigned char *table, size_t table_len,
                                           size_t start, size_t *end) {
    size_t i = start;

    while (i + 1u < table_len) {
        if (table[i] == 0u && table[i + 1u] == 0u) {
            *end = i + 2u;
            return true;
        }
        i++;
    }
    return false;
}

/* The `index`-th (1-based) string of the set at [start, end), judged and gated. */
static void tamga_hw_smbios_string_field(const unsigned char *table, size_t start, size_t end,
                                         unsigned char index, TamgaHwSmbiosField *field) {
    size_t pos = start;
    unsigned char current = 1u;

    tamga_hw_smbios_set_missing(field);
    if (index == 0u) {
        return;
    }
    /* `end` is past the final NUL pair, so the strings sit before end - 1. */
    while (pos + 1u < end) {
        size_t n = 0u;

        while (pos + n < end && table[pos + n] != 0u) {
            n++;
        }
        if (n == 0u) {
            return; /* the terminating NUL: no more strings */
        }
        if (current == index) {
            field->reason = tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, table + pos, n, &field->value);
            return;
        }
        pos += n + 1u;
        current++;
    }
}

static void tamga_hw_smbios_uuid_field(const unsigned char *formatted, uint8_t major, uint8_t minor,
                                       TamgaHwSmbiosField *field) {
    tamga_hw_smbios_set_missing(field);
    field->reason = tamga_hw_uuid_from_smbios_bytes(formatted + TAMGA_SMBIOS_UUID_AT, 16u, major,
                                                    minor, &field->value);
    if (field->reason == TAMGA_HW_OK && tamga_hw_is_placeholder_uuid(field->value.text)) {
        tamga_hw_value_wipe(&field->value);
        field->reason = TAMGA_HW_REASON_PLACEHOLDER;
    }
}

void tamga_hw_smbios_extract(uint8_t major, uint8_t minor, const unsigned char *table,
                             size_t table_len, TamgaHwSmbiosResult *out) {
    size_t pos = 0u;
    bool seen_system = false;
    bool seen_baseboard = false;

    tamga_hw_smbios_set_missing(&out->system_uuid);
    tamga_hw_smbios_set_missing(&out->system_serial);
    tamga_hw_smbios_set_missing(&out->board_serial);
    if (table == NULL) {
        return;
    }

    /* Every offset below is checked against table_len before it is used: the
     * length bytes are the firmware's, and none is believed past the buffer. */
    while (pos + TAMGA_SMBIOS_HEADER_LEN <= table_len && !(seen_system && seen_baseboard)) {
        unsigned char type = table[pos];
        size_t formatted_len = table[pos + 1u];
        size_t strings_start;
        size_t strings_end;

        if (type == TAMGA_SMBIOS_TYPE_END || formatted_len < TAMGA_SMBIOS_HEADER_LEN ||
            formatted_len > table_len - pos) {
            return;
        }
        strings_start = pos + formatted_len;
        if (!tamga_hw_smbios_string_set_end(table, table_len, strings_start, &strings_end)) {
            return; /* a string set that never terminates inside the table */
        }

        if (type == TAMGA_SMBIOS_TYPE_SYSTEM && !seen_system) {
            seen_system = true;
            if (formatted_len >= TAMGA_SMBIOS_UUID_MIN_LEN) {
                tamga_hw_smbios_uuid_field(table + pos, major, minor, &out->system_uuid);
            }
            if (formatted_len >= TAMGA_SMBIOS_SERIAL_MIN_LEN) {
                tamga_hw_smbios_string_field(table, strings_start, strings_end,
                                             table[pos + TAMGA_SMBIOS_SERIAL_INDEX_AT],
                                             &out->system_serial);
            }
        } else if (type == TAMGA_SMBIOS_TYPE_BASEBOARD && !seen_baseboard) {
            seen_baseboard = true;
            if (formatted_len >= TAMGA_SMBIOS_SERIAL_MIN_LEN) {
                tamga_hw_smbios_string_field(table, strings_start, strings_end,
                                             table[pos + TAMGA_SMBIOS_SERIAL_INDEX_AT],
                                             &out->board_serial);
            }
        }
        pos = strings_end;
    }
}

tamga_hw_reason tamga_hw_serial_fallback(const TamgaHwSmbiosField *system,
                                         const TamgaHwSmbiosField *board, TamgaHwValue *out) {
    const TamgaHwSmbiosField *winner = NULL;

    memset(out, 0, sizeof(*out));
    if (system->reason == TAMGA_HW_OK) {
        winner = system;
    } else if (board != NULL && board->reason == TAMGA_HW_OK) {
        winner = board;
    }
    if (winner != NULL) {
        /* A copy: the fields stay owned by the caller's result. */
        return tamga_hw_value_set(out, winner->value.text, winner->value.len)
                   ? TAMGA_HW_OK
                   : TAMGA_HW_REASON_IO_ERROR; /* out->oom is set by the copy */
    }
    /* Out of memory in either field stays out of memory: it is not a verdict. */
    if (system->value.oom || (board != NULL && board->value.oom)) {
        out->oom = true;
    }
    /* Both always exist on Windows, so the system serial's reason stands. */
    return system->reason;
}
