/*
 * hw_internal.h -- the seams inside hardware fingerprint detection.
 *
 * Three layers, so each can be tested without the others:
 *
 *   1. readers (hw_linux.c, hw_windows.c, hw_macos.c) turn one source into a
 *      NORMALISED value or a reason. They are the only code that touches the
 *      OS, and each platform's native calls live in exactly that platform's
 *      file.
 *   2. pure parsers and normalisers (hw_smbios.c, hw_udev.c, hw_normalise.c)
 *      take bytes and return values or reasons. They compile on every
 *      platform, so the Windows SMBIOS walker is tested -- and fuzzed -- on
 *      Linux and macOS.
 *   3. the orchestrator (hardware_fingerprint.c) applies the default order,
 *      the pin and the opt-in, and hashes.
 *
 * A raw value lives in a TamgaHwValue on the stack of the function that read
 * it and is wiped with tamga_secure_zero() before that function returns.
 */
#ifndef TAMGA_UTIL_HW_INTERNAL_H
#define TAMGA_UTIL_HW_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tamga.h"
#include "tamga_compat.h"

/* Success marker for the functions that otherwise return a reason. */
#define TAMGA_HW_OK TAMGA_HW_REASON_NONE

/*
 * The longest normalised value. The longest thing that is read is an SMBIOS
 * string (at most 255 bytes) or a disk serial; anything longer is not an
 * identifier and is refused as `missing` rather than truncated, because a
 * truncated serial would collide with a different one.
 */
#define TAMGA_HW_VALUE_MAX 255u

typedef struct TamgaHwValue {
    char text[TAMGA_HW_VALUE_MAX + 1u]; /* NUL-terminated */
    size_t len;                         /* strlen(text) */
} TamgaHwValue;

/* What a raw read looks like, which decides how it is normalised. */
typedef enum TamgaHwValueKind {
    TAMGA_HW_KIND_UUID_TEXT = 1, /* sysfs / IOKit text, any case */
    TAMGA_HW_KIND_UUID_BYTES,    /* 16 bytes already in RFC 4122 order */
    TAMGA_HW_KIND_SERIAL,        /* a serial string */
    TAMGA_HW_KIND_MAC_TEXT,      /* "aa:bb:cc:dd:ee:ff" read from sysfs */
    TAMGA_HW_KIND_MAC_BYTES,     /* 6 raw bytes (Windows physical address) */
    TAMGA_HW_KIND_MACHINE_ID     /* /etc/machine-id, MachineGuid */
} TamgaHwValueKind;

/*
 * Normalises `raw` per its kind and rejects placeholders.
 *
 * Returns TAMGA_HW_OK and fills `out`, or TAMGA_HW_REASON_MISSING (nothing
 * usable: empty, an embedded control character, wrong length, not hex) or
 * TAMGA_HW_REASON_PLACEHOLDER. On any non-OK result `out` is zeroed. The
 * caller owns wiping `raw`.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_normalise(TamgaHwValueKind kind, const unsigned char *raw,
                                                   size_t len, TamgaHwValue *out);

/*
 * Extracts the serial from a udev database file's text (`E:ID_SERIAL_SHORT=`
 * first, then `E:ID_SCSI_SERIAL=`), normalised.
 * TAMGA_HW_OK, or the reason of the FIRST candidate key that is present when
 * none is usable (an empty, invalid or placeholder key falls through to the
 * next one). `*any_candidate` says whether at least one key was present at all:
 * when it is false the record contributed no candidate to the ordered fallback
 * of contract 3.3, and the reason must not be used.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_udev_serial(const char *text, size_t len,
                                                     TamgaHwValue *out, bool *any_candidate);

/* --- SMBIOS ------------------------------------------------------------- */

/* The Windows `RSMB` blob: a small header, then the structure table. */
#define TAMGA_HW_RAW_SMBIOS_HEADER_LEN 8u

/*
 * Splits a RawSMBIOSData blob into its version and table. The table is bounded
 * by the firmware-supplied `Length` field and clamped to the bytes actually
 * present, so a header that lies about its length can never cause an over-read.
 * False only for a blob shorter than the 8-byte header. `*table` points into
 * `blob`.
 */
TAMGA_NODISCARD bool tamga_hw_smbios_split_raw(const unsigned char *blob, size_t blob_len,
                                               uint8_t *major, uint8_t *minor,
                                               const unsigned char **table, size_t *table_len);

/* One value-or-reason, as the SMBIOS vectors express it. */
typedef struct TamgaHwSmbiosField {
    tamga_hw_reason reason; /* TAMGA_HW_OK when `value` is filled */
    TamgaHwValue value;
} TamgaHwSmbiosField;

typedef struct TamgaHwSmbiosResult {
    TamgaHwSmbiosField system_uuid;
    TamgaHwSmbiosField system_serial;
    TamgaHwSmbiosField board_serial;
} TamgaHwSmbiosResult;

/*
 * Walks an SMBIOS structure table and extracts the type 1 system UUID and
 * serial and the type 2 baseboard serial.
 *
 * `table` is untrusted firmware data: every offset and length is bounds-checked
 * against `table_len`, and any malformed input yields `missing` for the field it
 * affects, never a read past the buffer. Every field of `out` is always set.
 * This is the function the libFuzzer target drives.
 */
void tamga_hw_smbios_extract(uint8_t major, uint8_t minor, const unsigned char *table,
                             size_t table_len, TamgaHwSmbiosResult *out);

/* Wipes every value in a result. */
void tamga_hw_smbios_result_wipe(TamgaHwSmbiosResult *result);

/* --- readers ----------------------------------------------------------- */

/* Reads one source. TAMGA_HW_OK with `out` filled, or the reason it failed. */
typedef tamga_hw_reason (*TamgaHwReadFn)(void *ctx, tamga_hw_source source, TamgaHwValue *out);

/*
 * The Linux reader reads `/sys`, `/run`, `/proc`, `/etc` and `/var` under one
 * injectable root prefix: with `root` = "/fake" it reads `/fake/sys/...`. NULL,
 * "" and "/" all mean the real root. Tests point it at a fake tree.
 */
#if !defined(_WIN32)
tamga_hw_reason tamga_hw_linux_read(const char *root, tamga_hw_source source, TamgaHwValue *out);
#endif

#if defined(_WIN32)
tamga_hw_reason tamga_hw_windows_read(tamga_hw_source source, TamgaHwValue *out);
#endif
#if defined(__APPLE__)
tamga_hw_reason tamga_hw_macos_read(tamga_hw_source source, TamgaHwValue *out);
#endif

/*
 * The orchestration with its inputs injected. The public
 * tamga_hw_fingerprint_detect() is this with the platform's reader and
 * default order.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_hw_detect_with(TamgaHwReadFn read, void *ctx,
                                                    const tamga_hw_source *default_order,
                                                    size_t default_count, const char *ns,
                                                    const tamga_hw_options *opt,
                                                    tamga_hw_fingerprint *out,
                                                    tamga_hw_report *report);

/* True for a lowercase hyphenated 8-4-4-4-12 UUID and nothing else. */
bool tamga_hw_namespace_is_valid(const char *ns);

/* Wipes a value. */
void tamga_hw_value_wipe(TamgaHwValue *value);

#endif /* TAMGA_UTIL_HW_INTERNAL_H */
