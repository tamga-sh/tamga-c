#include <string.h>

#include "util/hw_internal.h"

#define TAMGA_HW_UDEV_KEYS 2u

/*
 * The udev database is bytes, not text: lines end at LF only (a lone CR, VT,
 * FF or a Unicode line separator does not end one), a line counts only if it
 * starts exactly `E:`, and the key is matched exactly. The file as a whole is
 * never decoded; only the value of the chosen key is judged, byte by byte.
 *
 * Candidates are ID_SERIAL_SHORT, then ID_SCSI_SERIAL -- a priority, not the
 * order of the lines. For a repeated key the first line wins. The ordered
 * fallback of contract 3.3 applies: a candidate that is not there is skipped,
 * the first one that normalises to a usable value wins, and when none does the
 * reason is that of the first candidate that WAS there.
 */

/* The value of the first line `E:<key>=<value>`, or false when no line has it. */
static bool tamga_hw_udev_find(const char *text, size_t len, const char *key,
                               const unsigned char **value, size_t *value_len) {
    size_t key_len = strlen(key);
    size_t pos = 0u;

    while (pos < len) {
        const char *eol = memchr(text + pos, '\n', len - pos);
        size_t line_end = (eol != NULL) ? (size_t)(eol - text) : len;
        size_t line_len = line_end - pos;
        const char *line = text + pos;

        if (line_len > 2u + key_len && line[0] == 'E' && line[1] == ':' &&
            memcmp(line + 2, key, key_len) == 0 && line[2u + key_len] == '=') {
            *value = (const unsigned char *)line + 3u + key_len;
            *value_len = line_len - (3u + key_len);
            return true;
        }
        pos = line_end + 1u;
    }
    return false;
}

tamga_hw_reason tamga_hw_udev_serial(const char *text, size_t len, TamgaHwValue *out,
                                     bool *any_candidate) {
    static const char *const KEYS[TAMGA_HW_UDEV_KEYS] = {"ID_SERIAL_SHORT", "ID_SCSI_SERIAL"};
    tamga_hw_reason first = TAMGA_HW_REASON_MISSING;
    size_t i;

    memset(out, 0, sizeof(*out));
    *any_candidate = false;
    if (text == NULL) {
        return TAMGA_HW_REASON_MISSING;
    }
    for (i = 0u; i < TAMGA_HW_UDEV_KEYS; i++) {
        const unsigned char *value = NULL;
        size_t value_len = 0u;
        tamga_hw_reason reason;

        if (!tamga_hw_udev_find(text, len, KEYS[i], &value, &value_len)) {
            continue;
        }
        reason = tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, value, value_len, out);
        if (reason == TAMGA_HW_OK) {
            *any_candidate = true;
            return TAMGA_HW_OK;
        }
        if (!*any_candidate) {
            *any_candidate = true;
            first = reason;
        }
    }
    return first;
}
