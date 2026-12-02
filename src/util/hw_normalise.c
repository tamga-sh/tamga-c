#include <string.h>

#include "util/hw_internal.h"

/*
 * RED STUB. Normalisation (UUID, serial, MAC, machine id) and placeholder
 * rejection are driven by vectors/normalise.json and vectors/placeholders.json
 * and are written once the vectors are frozen. Fails closed (io-error) until
 * then.
 */
tamga_hw_reason tamga_hw_normalise(TamgaHwValueKind kind, const unsigned char *raw, size_t len,
                                   TamgaHwValue *out) {
    (void)kind;
    (void)raw;
    (void)len;
    memset(out, 0, sizeof(*out));
    return TAMGA_HW_REASON_IO_ERROR;
}
