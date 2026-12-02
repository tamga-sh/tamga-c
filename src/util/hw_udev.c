#include <string.h>

#include "util/hw_internal.h"

/*
 * RED STUB. Driven by vectors/linux-udev.json; written once the vectors are
 * frozen. Fails closed (io-error) until then.
 */
tamga_hw_reason tamga_hw_udev_serial(const char *text, size_t len, TamgaHwValue *out,
                                     bool *any_candidate) {
    (void)text;
    (void)len;
    memset(out, 0, sizeof(*out));
    *any_candidate = false;
    return TAMGA_HW_REASON_IO_ERROR;
}
