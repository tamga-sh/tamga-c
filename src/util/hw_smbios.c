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
    tamga_secure_zero(result, sizeof(*result));
}

/*
 * RED STUB. The walker is driven by the shared SMBIOS vectors and is written
 * only once they are frozen (hwfp brief, START NOW step 2). Until then every
 * field reports io-error, which fails closed: nothing can be detected from
 * SMBIOS through this function.
 */
void tamga_hw_smbios_extract(uint8_t major, uint8_t minor, const unsigned char *table,
                             size_t table_len, TamgaHwSmbiosResult *out) {
    (void)major;
    (void)minor;
    (void)table;
    (void)table_len;
    memset(out, 0, sizeof(*out));
    out->system_uuid.reason = TAMGA_HW_REASON_IO_ERROR;
    out->system_serial.reason = TAMGA_HW_REASON_IO_ERROR;
    out->board_serial.reason = TAMGA_HW_REASON_IO_ERROR;
}
