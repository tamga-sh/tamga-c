#include "util/numeric.h"

#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Longest token the JSON parser hands over (340 characters) plus room for a
 * multi-byte decimal point in place of the '.'. */
#define TAMGA_NUMERIC_TOKEN_CAP 400u

/* The numeric locale's decimal point, or NULL when it is already "." -- the
 * common case, in which nothing needs translating. localeconv() is a C89
 * function, so this does not cost the library its portability. */
static const char *tamga_numeric_locale_point(size_t *len) {
    const struct lconv *conv = localeconv();
    const char *point = (conv != NULL) ? conv->decimal_point : NULL;

    if (point == NULL || point[0] == '\0' || (point[0] == '.' && point[1] == '\0')) {
        return NULL;
    }
    *len = strlen(point);
    return point;
}

bool tamga_numeric_parse_double(const char *token, double *out) {
    char local[TAMGA_NUMERIC_TOKEN_CAP];
    const char *point;
    size_t point_len = 0u;
    size_t used = 0u;
    const char *cursor;
    char *end = NULL;
    double parsed;

    if (token == NULL || out == NULL || token[0] == '\0') {
        return false;
    }
    point = tamga_numeric_locale_point(&point_len);
    cursor = token;
    if (point != NULL) {
        for (; *cursor != '\0'; cursor++) {
            size_t take = (*cursor == '.') ? point_len : 1u;
            if (used + take >= sizeof(local)) {
                return false;
            }
            if (*cursor == '.') {
                memcpy(&local[used], point, point_len);
            } else {
                local[used] = *cursor;
            }
            used += take;
        }
        local[used] = '\0';
        cursor = local;
    }

    parsed = strtod(cursor, &end);
    if (end == cursor || *end != '\0') {
        return false;
    }
    *out = parsed;
    return true;
}

int tamga_numeric_format_exp(char *buf, size_t cap, int precision, double value) {
    const char *point;
    size_t point_len = 0u;
    int written;

    if (buf == NULL || cap == 0u) {
        return -1;
    }
    written = snprintf(buf, cap, "%.*e", precision, value);
    if (written < 0 || (size_t)written >= cap) {
        return -1;
    }
    point = tamga_numeric_locale_point(&point_len);
    if (point != NULL) {
        char *found = strstr(buf, point);
        if (found != NULL) {
            size_t tail = strlen(found + point_len) + 1u; /* includes the NUL */
            *found = '.';
            memmove(found + 1, found + point_len, tail);
            written -= (int)(point_len - 1u);
        }
    }
    return written;
}
