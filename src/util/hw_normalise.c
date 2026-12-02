/*
 * Normalisation (contract 3.4) and the placeholder gate (contract 3.5).
 *
 * Every rule here is ASCII-only and byte-based, on purpose. isspace(), tolower()
 * and isxdigit() are locale-dependent, and a Turkish locale lowercases `I` to a
 * dotless `i`; eight SDKs have to produce the same bytes on one machine, so the
 * rules are written out by hand and nothing here consults the locale. A value is
 * judged byte by byte, never decoded as UTF-8.
 */
#include <string.h>

#include "tamga_mem.h"
#include "util/hw_internal.h"

/* --- the value type's own helpers (kept here so the readers' tests need only this file) */

void tamga_hw_value_wipe(TamgaHwValue *value) {
    if (value->text != NULL) {
        tamga_secure_free(value->text, value->len + 1u);
    }
    memset(value, 0, sizeof(*value));
}

bool tamga_hw_value_set(TamgaHwValue *out, const char *text, size_t len) {
    memset(out, 0, sizeof(*out));
    out->text = (char *)tamga_malloc(len + 1u);
    if (out->text == NULL) {
        out->oom = true;
        return false;
    }
    if (len > 0u) {
        memcpy(out->text, text, len);
    }
    out->text[len] = '\0';
    out->len = len;
    return true;
}

/* --- byte classes -------------------------------------------------------- */

static bool tamga_hw_is_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static bool tamga_hw_is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static char tamga_hw_lower(unsigned char c) {
    return (char)((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
}

/* Trims the six ASCII whitespace bytes from both ends. */
static void tamga_hw_trim_span(const unsigned char *raw, size_t len, size_t *start, size_t *end) {
    size_t s = 0u;
    size_t e = len;

    while (s < e && tamga_hw_is_space(raw[s])) {
        s++;
    }
    while (e > s && tamga_hw_is_space(raw[e - 1u])) {
        e--;
    }
    *start = s;
    *end = e;
}

static tamga_hw_reason tamga_hw_missing(TamgaHwValue *out) {
    memset(out, 0, sizeof(*out));
    return TAMGA_HW_REASON_MISSING;
}

/* Allocates `out` with room for `len` bytes and a NUL, or reports io-error. */
static char *tamga_hw_value_alloc(TamgaHwValue *out, size_t len) {
    memset(out, 0, sizeof(*out));
    out->text = (char *)tamga_malloc(len + 1u);
    if (out->text == NULL) {
        out->oom = true;
        return NULL;
    }
    out->text[len] = '\0';
    out->len = len;
    return out->text;
}

/* --- the kinds ----------------------------------------------------------- */

/* Serial and machine id: trim, then every byte must be printable ASCII. */
static tamga_hw_reason tamga_hw_text_value(const unsigned char *raw, size_t len, bool lowercase,
                                           TamgaHwValue *out) {
    size_t start;
    size_t end;
    size_t i;
    char *text;

    tamga_hw_trim_span(raw, len, &start, &end);
    if (end == start) {
        return tamga_hw_missing(out);
    }
    for (i = start; i < end; i++) {
        if (raw[i] < 0x20u || raw[i] > 0x7Eu) {
            return tamga_hw_missing(out);
        }
    }
    text = tamga_hw_value_alloc(out, end - start);
    if (text == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    for (i = start; i < end; i++) {
        text[i - start] = lowercase ? tamga_hw_lower(raw[i]) : (char)raw[i];
    }
    return TAMGA_HW_OK;
}

/* "8-4-4-4-12" ASCII hex digits, re-emitted lowercase. */
static tamga_hw_reason tamga_hw_uuid_text(const unsigned char *raw, size_t len, TamgaHwValue *out) {
    size_t start;
    size_t end;
    size_t i;
    char *text;

    tamga_hw_trim_span(raw, len, &start, &end);
    if (end - start != 36u) {
        return tamga_hw_missing(out);
    }
    for (i = 0u; i < 36u; i++) {
        unsigned char c = raw[start + i];

        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (c != '-') {
                return tamga_hw_missing(out);
            }
        } else if (!tamga_hw_is_hex(c)) {
            return tamga_hw_missing(out);
        }
    }
    text = tamga_hw_value_alloc(out, 36u);
    if (text == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    for (i = 0u; i < 36u; i++) {
        text[i] = tamga_hw_lower(raw[start + i]);
    }
    return TAMGA_HW_OK;
}

static tamga_hw_reason tamga_hw_put_mac(const unsigned char *mac, TamgaHwValue *out) {
    static const char HEX[] = "0123456789abcdef";
    char *text = tamga_hw_value_alloc(out, (TAMGA_HW_MAC_LEN * 3u) - 1u);
    size_t i;

    if (text == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    for (i = 0u; i < TAMGA_HW_MAC_LEN; i++) {
        text[i * 3u] = HEX[mac[i] >> 4];
        text[(i * 3u) + 1u] = HEX[mac[i] & 0x0Fu];
        if (i + 1u < TAMGA_HW_MAC_LEN) {
            text[(i * 3u) + 2u] = ':';
        }
    }
    return TAMGA_HW_OK;
}

/* "aa:bb:cc:dd:ee:ff": six groups of two ASCII hex digits, lowercased. */
static tamga_hw_reason tamga_hw_mac_text(const unsigned char *raw, size_t len, TamgaHwValue *out) {
    size_t start;
    size_t end;
    size_t i;
    char *text;

    tamga_hw_trim_span(raw, len, &start, &end);
    if (end - start != 17u) {
        return tamga_hw_missing(out);
    }
    /* Validated in full before anything is copied, so a rejected value leaves no
     * partial copy of itself anywhere. */
    for (i = 0u; i < 17u; i++) {
        unsigned char c = raw[start + i];

        if ((i % 3u) == 2u) {
            if (c != ':') {
                return tamga_hw_missing(out);
            }
        } else if (!tamga_hw_is_hex(c)) {
            return tamga_hw_missing(out);
        }
    }
    text = tamga_hw_value_alloc(out, 17u);
    if (text == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    for (i = 0u; i < 17u; i++) {
        text[i] = tamga_hw_lower(raw[start + i]);
    }
    return TAMGA_HW_OK;
}

tamga_hw_reason tamga_hw_normalise_only(TamgaHwValueKind kind, const unsigned char *raw, size_t len,
                                        TamgaHwValue *out) {
    if (raw == NULL && len != 0u) {
        return tamga_hw_missing(out);
    }
    switch (kind) {
    case TAMGA_HW_KIND_UUID_TEXT:
        return tamga_hw_uuid_text(raw, len, out);
    case TAMGA_HW_KIND_SERIAL:
        return tamga_hw_text_value(raw, len, false, out);
    case TAMGA_HW_KIND_MACHINE_ID:
        return tamga_hw_text_value(raw, len, true, out);
    case TAMGA_HW_KIND_MAC_TEXT:
        return tamga_hw_mac_text(raw, len, out);
    case TAMGA_HW_KIND_MAC_BYTES:
        if (len != TAMGA_HW_MAC_LEN) {
            return tamga_hw_missing(out);
        }
        return tamga_hw_put_mac(raw, out);
    default:
        return tamga_hw_missing(out);
    }
}

tamga_hw_reason tamga_hw_uuid_from_smbios_bytes(const unsigned char *bytes, size_t len,
                                                uint8_t major, uint8_t minor, TamgaHwValue *out) {
    static const char HEX[] = "0123456789abcdef";
    /* From (2, 6), compared as a tuple, the first three fields are little-endian
     * and are swapped; before that the bytes are already in RFC 4122 order. */
    static const unsigned char SWAPPED[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    bool swap = major > 2u || (major == 2u && minor >= 6u);
    size_t i;
    size_t at = 0u;
    char *text;

    if (bytes == NULL || len != 16u) {
        return tamga_hw_missing(out);
    }
    text = tamga_hw_value_alloc(out, 36u);
    if (text == NULL) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    for (i = 0u; i < 16u; i++) {
        unsigned char b = bytes[swap ? SWAPPED[i] : i];

        if (i == 4u || i == 6u || i == 8u || i == 10u) {
            text[at++] = '-';
        }
        text[at++] = HEX[b >> 4];
        text[at++] = HEX[b & 0x0Fu];
    }
    return TAMGA_HW_OK;
}

/* --- placeholders (contract 3.5) ----------------------------------------- */

static bool tamga_hw_equal_ci(const char *text, size_t len, const char *listed) {
    size_t i;

    if (strlen(listed) != len) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (tamga_hw_lower((unsigned char)text[i]) != listed[i]) {
            return false;
        }
    }
    return true;
}

bool tamga_hw_is_placeholder_uuid(const char *text) {
    static const char *const LISTED[] = {
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
        "00020003-0004-0005-0006-000700080009",
    };
    size_t i;

    if (text == NULL) {
        return false;
    }
    for (i = 0u; i < sizeof(LISTED) / sizeof(LISTED[0]); i++) {
        if (tamga_hw_equal_ci(text, strlen(text), LISTED[i])) {
            return true;
        }
    }
    return false;
}

bool tamga_hw_is_placeholder_string(const char *text, size_t len) {
    static const char *const LISTED[] = {
        "none",
        "not specified",
        "not settable",
        "not applicable",
        "n/a",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "chassis serial number",
        "base board serial number",
        "0",
        "123456789",
        "0123456789",
    };
    size_t i;

    if (text == NULL || len == 0u) {
        return false;
    }
    for (i = 0u; i < sizeof(LISTED) / sizeof(LISTED[0]); i++) {
        if (tamga_hw_equal_ci(text, len, LISTED[i])) {
            return true;
        }
    }
    /* One repeated character, case-sensitive, a single character included. A
     * check on bytes, so a hyphenated UUID of one digit is not caught by it. */
    for (i = 1u; i < len; i++) {
        if (text[i] != text[0]) {
            return false;
        }
    }
    return true;
}

static bool tamga_hw_is_placeholder(TamgaHwValueKind kind, const TamgaHwValue *value) {
    return (kind == TAMGA_HW_KIND_UUID_TEXT)
               ? tamga_hw_is_placeholder_uuid(value->text)
               : tamga_hw_is_placeholder_string(value->text, value->len);
}

tamga_hw_reason tamga_hw_normalise(TamgaHwValueKind kind, const unsigned char *raw, size_t len,
                                   TamgaHwValue *out) {
    tamga_hw_reason reason = tamga_hw_normalise_only(kind, raw, len, out);

    if (reason == TAMGA_HW_OK && tamga_hw_is_placeholder(kind, out)) {
        tamga_hw_value_wipe(out);
        return TAMGA_HW_REASON_PLACEHOLDER;
    }
    return reason;
}
