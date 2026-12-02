/*
 * The Windows buffer parsers (contract 3.3, Windows 2 and 3), kept free of any
 * Windows header so they compile and are tested on every platform. hw_windows.c
 * hands them what the OS returned; every number in these buffers is the driver's
 * claim and is checked against the bytes actually received before it is used.
 */
#include <string.h>

#include "tamga_mem.h"
#include "util/hw_internal.h"

/* STORAGE_DEVICE_DESCRIPTOR: a 36-byte header, SerialNumberOffset at byte 24. */
#define TAMGA_HW_DESCRIPTOR_HEADER 36u
#define TAMGA_HW_DESCRIPTOR_SERIAL_AT 24u
/* VOLUME_DISK_EXTENTS: u32 count, 4 padding bytes, then 24-byte extents. */
#define TAMGA_HW_EXTENTS_HEADER 8u
#define TAMGA_HW_EXTENT_SIZE 24u

#define TAMGA_HW_IF_TYPE_ETHERNET 6u
#define TAMGA_HW_IF_TYPE_IEEE80211 71u

static uint32_t tamga_hw_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

tamga_hw_reason tamga_hw_storage_descriptor_serial(const unsigned char *buf, size_t len,
                                                   TamgaHwValue *out) {
    size_t offset;
    size_t end;

    memset(out, 0, sizeof(*out));
    if (buf == NULL || len < TAMGA_HW_DESCRIPTOR_HEADER) {
        return TAMGA_HW_REASON_MISSING;
    }
    /* 0 means "no serial", an offset inside the header is not a string, and one
     * at or past the returned bytes is a driver pointing at nothing (some use
     * 0xFFFFFFFF). The descriptor's own `Size` field is not consulted. */
    offset = (size_t)tamga_hw_le32(buf + TAMGA_HW_DESCRIPTOR_SERIAL_AT);
    if (offset < TAMGA_HW_DESCRIPTOR_HEADER || offset >= len) {
        return TAMGA_HW_REASON_MISSING;
    }
    for (end = offset; end < len && buf[end] != 0u; end++) {
    }
    if (end == len) {
        return TAMGA_HW_REASON_MISSING; /* no terminator inside what came back */
    }
    /* Used exactly as returned: a driver that byte-swaps ATA serials is not
     * corrected for, so every SDK agrees with the vectors, not the drive label. */
    return tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, buf + offset, end - offset, out);
}

tamga_hw_reason tamga_hw_disk_extents_lowest(const unsigned char *buf, size_t len,
                                             uint32_t *disk_number) {
    uint64_t count;
    uint32_t lowest;
    uint64_t i;

    *disk_number = 0u;
    if (buf == NULL || len < TAMGA_HW_EXTENTS_HEADER) {
        return TAMGA_HW_REASON_MISSING;
    }
    count = tamga_hw_le32(buf);
    /* 64-bit arithmetic: 24 * a 32-bit count cannot wrap. */
    if (count == 0u || TAMGA_HW_EXTENTS_HEADER + (count * TAMGA_HW_EXTENT_SIZE) > (uint64_t)len) {
        return TAMGA_HW_REASON_MISSING;
    }
    lowest = tamga_hw_le32(buf + TAMGA_HW_EXTENTS_HEADER);
    for (i = 1u; i < count; i++) {
        uint32_t disk = tamga_hw_le32(buf + TAMGA_HW_EXTENTS_HEADER + (i * TAMGA_HW_EXTENT_SIZE));

        if (disk < lowest) {
            lowest = disk;
        }
    }
    *disk_number = lowest;
    return TAMGA_HW_OK;
}

void tamga_hw_adapter_pick_init(TamgaHwAdapterPick *pick) {
    memset(pick, 0, sizeof(*pick));
}

void tamga_hw_adapter_pick_wipe(TamgaHwAdapterPick *pick) {
    tamga_secure_zero(pick, sizeof(*pick));
}

static bool tamga_hw_mac_is_filler(const unsigned char *mac) {
    unsigned char any = 0u;
    unsigned char all = 0xFFu;
    size_t i;

    for (i = 0u; i < TAMGA_HW_MAC_LEN; i++) {
        any = (unsigned char)(any | mac[i]);
        all = (unsigned char)(all & mac[i]);
    }
    return any == 0u || all == 0xFFu;
}

void tamga_hw_adapter_consider(TamgaHwAdapterPick *pick, const char *name, uint32_t if_type,
                               const unsigned char *mac, size_t mac_len) {
    if ((if_type != TAMGA_HW_IF_TYPE_ETHERNET && if_type != TAMGA_HW_IF_TYPE_IEEE80211) ||
        mac_len != TAMGA_HW_MAC_LEN || mac == NULL || name == NULL || tamga_hw_mac_is_filler(mac)) {
        return;
    }
    /* The adapter name (a GUID string), never IfIndex: the index is not stable
     * across boots. strcmp compares as unsigned char, i.e. bytewise. */
    if (!pick->have || strcmp(name, pick->name) < 0) {
        pick->have = true;
        pick->name = name;
        memcpy(pick->mac, mac, TAMGA_HW_MAC_LEN);
    }
}

tamga_hw_reason tamga_hw_adapter_pick_finish(const TamgaHwAdapterPick *pick, TamgaHwValue *out) {
    memset(out, 0, sizeof(*out));
    if (!pick->have) {
        return TAMGA_HW_REASON_MISSING;
    }
    return tamga_hw_normalise(TAMGA_HW_KIND_MAC_BYTES, pick->mac, TAMGA_HW_MAC_LEN, out);
}

tamga_hw_reason tamga_hw_machine_guid_from_wide(const uint16_t *wide, size_t chars,
                                                TamgaHwValue *out) {
    unsigned char *narrow;
    tamga_hw_reason reason;
    size_t i;

    memset(out, 0, sizeof(*out));
    if (wide == NULL) {
        return TAMGA_HW_REASON_MISSING;
    }
    /* A REG_SZ carries its own terminator, and sometimes more than one. */
    while (chars > 0u && wide[chars - 1u] == 0u) {
        chars--;
    }
    if (chars == 0u) {
        return TAMGA_HW_REASON_MISSING;
    }
    narrow = (unsigned char *)tamga_malloc(chars);
    if (narrow == NULL) {
        out->oom = true;
        return TAMGA_HW_REASON_IO_ERROR;
    }
    /* A GUID is ASCII. Any other unit -- an interior NUL included, which must
     * not be read as the end of a shorter value -- makes the whole value
     * `missing`; nothing is truncated or repaired. */
    for (i = 0u; i < chars; i++) {
        if (wide[i] == 0u || wide[i] > 0x7Fu) {
            tamga_secure_free(narrow, chars);
            return TAMGA_HW_REASON_MISSING;
        }
        narrow[i] = (unsigned char)wide[i];
    }
    reason = tamga_hw_normalise(TAMGA_HW_KIND_MACHINE_ID, narrow, chars, out);
    tamga_secure_free(narrow, chars);
    return reason;
}
