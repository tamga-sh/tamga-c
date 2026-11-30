/*
 * numeric.h -- double <-> text conversion that does not depend on LC_NUMERIC.
 *
 * strtod() and printf("%e") both honour the process's numeric locale. A host
 * application that called setlocale(LC_ALL, "") under a comma-decimal locale
 * would otherwise have this library reject "1.5" as malformed and emit "1,5"
 * into a payload that is signed byte for byte. These wrappers translate the
 * locale's decimal point to and from '.', so the JSON layer always sees the
 * form the specification defines.
 */
#ifndef TAMGA_UTIL_NUMERIC_H
#define TAMGA_UTIL_NUMERIC_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga_compat.h"

/**
 * Converts a complete decimal floating-point token written with '.' as its
 * decimal point. Returns false when the token is empty or not wholly consumed.
 */
TAMGA_NODISCARD bool tamga_numeric_parse_double(const char *token, double *out);

/**
 * snprintf("%.*e") with the decimal point normalised to '.'. Returns the
 * length written, or a negative value when the result does not fit in `cap`.
 */
TAMGA_NODISCARD int tamga_numeric_format_exp(char *buf, size_t cap, int precision, double value);

#endif /* TAMGA_UTIL_NUMERIC_H */
