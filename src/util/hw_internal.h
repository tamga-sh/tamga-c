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
 * A normalised value. It is heap-allocated to the exact length, with no ceiling
 * of its own: the contract has no length limit, and a sibling SDK without one
 * would hash a 300-byte serial that a capped reader refused (a different
 * fingerprint for one machine). The storage is wiped before it is freed.
 *
 * Ownership: every function that fills a TamgaHwValue starts it from empty (it
 * does not free what was there), and leaves it EMPTY -- `text` NULL, `len` 0 --
 * on any non-OK result. A caller that got a value owns it and releases it with
 * tamga_hw_value_wipe(), on every path.
 *
 * `os_error` is set by a reader that returns io-error or permission-denied, to
 * the OS error code (errno, GetLastError) when there is one, else 0. It is a
 * number only: never a path and never a value read from the machine.
 */
typedef struct TamgaHwValue {
    char *text; /* NUL-terminated, owned; NULL when empty */
    size_t len; /* strlen(text) */
    int os_error;
    /*
     * Set when the read FAILED because memory ran out. That is not a property of
     * the machine, so the detector must not move on to the next (weaker) source
     * -- a transient failure would hand the machine a different fingerprint -- and
     * returns TAMGA_ERR_OUT_OF_MEMORY instead. A reader returns io-error with this
     * set; nothing else ever sets it.
     */
    bool oom;
} TamgaHwValue;

/* What a raw read looks like, which decides how it is normalised. */
typedef enum TamgaHwValueKind {
    TAMGA_HW_KIND_UUID_TEXT = 1, /* sysfs / IOKit text, any case */
    TAMGA_HW_KIND_SERIAL,        /* a serial string */
    TAMGA_HW_KIND_MAC_TEXT,      /* "aa:bb:cc:dd:ee:ff" read from sysfs */
    TAMGA_HW_KIND_MAC_BYTES,     /* 6 raw bytes (Windows physical address) */
    TAMGA_HW_KIND_MACHINE_ID     /* /etc/machine-id, MachineGuid */
} TamgaHwValueKind;

/*
 * Normalises `raw` per its kind (contract 3.4), WITHOUT the placeholder gate.
 * TAMGA_HW_OK and `out` filled, or TAMGA_HW_REASON_MISSING (empty, a byte
 * outside 0x20-0x7E, wrong shape) or TAMGA_HW_REASON_IO_ERROR when out of memory. On any non-OK
 * result `out` is empty. The caller owns wiping `raw`. All rules are ASCII-only and byte-based;
 * nothing here consults the locale.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_normalise_only(TamgaHwValueKind kind,
                                                        const unsigned char *raw, size_t len,
                                                        TamgaHwValue *out);

/*
 * The pipeline every reader uses: tamga_hw_normalise_only(), then the
 * placeholder gate (contract 3.5). Adds TAMGA_HW_REASON_PLACEHOLDER to the
 * results above.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_normalise(TamgaHwValueKind kind, const unsigned char *raw,
                                                   size_t len, TamgaHwValue *out);

/*
 * Raw SMBIOS UUID bytes to lowercase 8-4-4-4-12, applying the byte-order rule:
 * from version (2, 6), compared as a tuple, the first three fields are
 * little-endian and are swapped. Not 16 bytes is MISSING. No placeholder gate.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_uuid_from_smbios_bytes(const unsigned char *bytes,
                                                                size_t len, uint8_t major,
                                                                uint8_t minor, TamgaHwValue *out);

/* The placeholder gate (contract 3.5) on an already-normalised value. */
bool tamga_hw_is_placeholder_uuid(const char *text);
bool tamga_hw_is_placeholder_string(const char *text, size_t len);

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

/*
 * The Windows serial chain (contract 3.3, ordered fallback): the system serial,
 * then the baseboard serial. Both always exist on Windows, so when neither is
 * usable the reason is the system serial's. `board` is not read when the system
 * serial wins, so a caller may pass NULL then.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_serial_fallback(const TamgaHwSmbiosField *system,
                                                         const TamgaHwSmbiosField *board,
                                                         TamgaHwValue *out);

/* Wipes every value in a result. */
void tamga_hw_smbios_result_wipe(TamgaHwSmbiosResult *result);

/* --- Windows buffers (pure, so they run and are tested on every OS) -------- */

/*
 * The serial in an IOCTL_STORAGE_QUERY_PROPERTY result (a STORAGE_DEVICE_DESCRIPTOR
 * with a 36-byte header): the NUL-terminated string at the u32 at byte 24. An
 * offset of 0, below 36, at or past `len`, a string with no NUL before `len`, or
 * a buffer under 36 bytes is MISSING. Then normalisation and the placeholder gate.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_storage_descriptor_serial(const unsigned char *buf,
                                                                   size_t len, TamgaHwValue *out);

/*
 * The lowest disk number (unsigned) of a VOLUME_DISK_EXTENTS result: a u32 count,
 * 4 padding bytes, then 24-byte extents whose first u32 is the disk number. A
 * count of 0, or one whose `8 + 24 * count` does not fit in `len` (computed in 64
 * bits), is MISSING.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_disk_extents_lowest(const unsigned char *buf, size_t len,
                                                             uint32_t *disk_number);

/*
 * Adapter selection for permanent-mac: feed every adapter to _consider(), then
 * _finish(). Only IfType 6 (Ethernet) and 71 (IEEE 802.11) with a six-byte
 * address that is neither all-zero nor broadcast are kept, and the one whose
 * name sorts first bytewise wins. `name` must stay valid until _finish().
 */
#define TAMGA_HW_MAC_LEN 6u
typedef struct TamgaHwAdapterPick {
    bool have;
    const char *name;
    unsigned char mac[TAMGA_HW_MAC_LEN];
} TamgaHwAdapterPick;

void tamga_hw_adapter_pick_init(TamgaHwAdapterPick *pick);
/* Wipes the copied address (and the name pointer). */
void tamga_hw_adapter_pick_wipe(TamgaHwAdapterPick *pick);
void tamga_hw_adapter_consider(TamgaHwAdapterPick *pick, const char *name, uint32_t if_type,
                               const unsigned char *mac, size_t mac_len);
TAMGA_NODISCARD tamga_hw_reason tamga_hw_adapter_pick_finish(const TamgaHwAdapterPick *pick,
                                                             TamgaHwValue *out);

/*
 * The Windows MachineGuid as read from the registry (UTF-16 code units): trailing
 * NULs are the terminator and are dropped; an interior NUL or any unit above 0x7F
 * makes the value MISSING (never a truncated shorter value); then machine-id
 * normalisation and the placeholder gate. The temporary narrow copy is wiped on
 * every path.
 */
TAMGA_NODISCARD tamga_hw_reason tamga_hw_machine_guid_from_wide(const uint16_t *wide, size_t chars,
                                                                TamgaHwValue *out);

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
/* The reason an errno maps to (and, for io-error and permission-denied, the code
 * the next tamga_hw_linux_read() failure reports): exposed so a test can pin the
 * mapping, which real files cannot all produce. */
tamga_hw_reason tamga_hw_linux_errno_reason(int err);
#endif

#if defined(_WIN32)
tamga_hw_reason tamga_hw_windows_read(tamga_hw_source source, TamgaHwValue *out);

/*
 * The two native steps behind boot-disk-serial, shared with the Windows disk test so
 * that it looks at the very bytes the reader does: the lowest disk number behind the
 * system volume, and that disk's storage descriptor (`storage` has `capacity` bytes;
 * `*returned` is what the driver filled).
 */
tamga_hw_reason tamga_hw_win_system_disk(unsigned long *disk_number);
tamga_hw_reason tamga_hw_win_descriptor(unsigned long disk, void *storage, unsigned long capacity,
                                        unsigned long *returned);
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

/*
 * Binds a fingerprint's source and strength to its value (the `binding` field):
 * detect does it, and the metadata code refuses a struct for which it does not
 * hold. Tests that build a struct by hand call tamga_hw_fingerprint_bind().
 */
void tamga_hw_fingerprint_bind(tamga_hw_fingerprint *fingerprint);
bool tamga_hw_fingerprint_is_bound(const tamga_hw_fingerprint *fingerprint);

/*
 * The smallest result structs the library accepts (struct_size). They end where the
 * 1.6.0 layout's meaningful fields end -- the fingerprint through `binding`, the
 * report through `attempts` -- and NOT at sizeof(): the `reserved` tail is the room
 * to grow into, and a binary built against this release must keep working when a
 * later one appends or carves a field out of it. A caller whose struct is shorter
 * than the current one gets only the prefix it holds.
 */
#define TAMGA_HW_FINGERPRINT_MIN_SIZE                                                              \
    (offsetof(tamga_hw_fingerprint, binding) + sizeof(((tamga_hw_fingerprint *)0)->binding))
#define TAMGA_HW_REPORT_MIN_SIZE                                                                   \
    (offsetof(tamga_hw_report, attempts) + sizeof(((tamga_hw_report *)0)->attempts))

/* True for a lowercase hyphenated 8-4-4-4-12 UUID and nothing else. */
bool tamga_hw_namespace_is_valid(const char *ns);

/* Wipes and frees a value, leaving it empty. Safe on an empty one. */
void tamga_hw_value_wipe(TamgaHwValue *value);

/* Makes `out` a copy of `len` bytes of `text` (empty first); false, with `out->oom` set,
 * when out of memory. */
TAMGA_NODISCARD bool tamga_hw_value_set(TamgaHwValue *out, const char *text, size_t len);

struct TamgaJson;

/* Adds `metadata.fingerprint = claim` to `options_json` (NULL means none),
 * refusing a caller's own `fingerprint` key. Consumes `claim` on every path. */
TAMGA_NODISCARD TamgaErrorCode tamga_stamp_fingerprint_claim(const char *options_json,
                                                             struct TamgaJson *claim,
                                                             char **out_options_json);

#endif /* TAMGA_UTIL_HW_INTERNAL_H */
