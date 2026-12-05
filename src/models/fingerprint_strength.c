/*
 * fingerprint_strength.c -- the server's rating of a machine's fingerprint.
 *
 * The strings are the server's (tamga-api `machines/fingerprint.rs`), the
 * numbers are this SDK's ABI. An unrecognised string becomes UNKNOWN instead
 * of an error, so a level the server adds tomorrow does not make a machine
 * unreadable for a caller built today; the string itself is always still
 * available from the raw accessors.
 *
 * There is no ordering here on purpose: whether a machine is below its policy's
 * minimum is the server's verdict (`fingerprint_below_minimum`), and a
 * client-side re-derivation would have to guess where an UNKNOWN level ranks.
 */
#include "models/fingerprint_strength.h"

#include <string.h>

typedef struct TamgaFingerprintStrengthEntry {
    const char *name;
    TamgaFingerprintStrength strength;
} TamgaFingerprintStrengthEntry;

static const TamgaFingerprintStrengthEntry TAMGA_FINGERPRINT_STRENGTHS[] = {
    {"HARDWARE", TAMGA_FINGERPRINT_STRENGTH_HARDWARE},
    {"HARDWARE_WEAK", TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK},
    {"OS_INSTALL", TAMGA_FINGERPRINT_STRENGTH_OS_INSTALL},
    {"CUSTOM", TAMGA_FINGERPRINT_STRENGTH_CUSTOM},
    {"UNREPORTED", TAMGA_FINGERPRINT_STRENGTH_UNREPORTED},
};

TamgaFingerprintStrength tamga_fingerprint_strength_parse(const char *value) {
    size_t i;

    if (value == NULL) {
        return TAMGA_FINGERPRINT_STRENGTH_UNKNOWN;
    }
    for (i = 0u; i < (sizeof(TAMGA_FINGERPRINT_STRENGTHS) / sizeof(TAMGA_FINGERPRINT_STRENGTHS[0]));
         i++) {
        if (strcmp(value, TAMGA_FINGERPRINT_STRENGTHS[i].name) == 0) {
            return TAMGA_FINGERPRINT_STRENGTHS[i].strength;
        }
    }
    return TAMGA_FINGERPRINT_STRENGTH_UNKNOWN;
}

const char *tamga_fingerprint_strength_name(TamgaFingerprintStrength strength) {
    size_t i;

    for (i = 0u; i < (sizeof(TAMGA_FINGERPRINT_STRENGTHS) / sizeof(TAMGA_FINGERPRINT_STRENGTHS[0]));
         i++) {
        if (TAMGA_FINGERPRINT_STRENGTHS[i].strength == strength) {
            return TAMGA_FINGERPRINT_STRENGTHS[i].name;
        }
    }
    return "UNKNOWN";
}

const char *tamga_machine_attr_fingerprint_scheme(const TamgaJson *attributes) {
    return tamga_json_as_string(tamga_json_object_get(attributes, "fingerprint_scheme"), NULL);
}

const char *tamga_machine_attr_fingerprint_source(const TamgaJson *attributes) {
    return tamga_json_as_string(tamga_json_object_get(attributes, "fingerprint_source"), NULL);
}

const char *tamga_machine_attr_fingerprint_strength(const TamgaJson *attributes) {
    const TamgaJson *value = tamga_json_object_get(attributes, "fingerprint_strength");

    if (value == NULL || tamga_json_is_null(value)) {
        return tamga_fingerprint_strength_name(TAMGA_FINGERPRINT_STRENGTH_UNREPORTED);
    }
    return tamga_json_as_string(value, NULL);
}

bool tamga_machine_attr_fingerprint_below_minimum(const TamgaJson *attributes) {
    return tamga_json_bool_or(tamga_json_object_get(attributes, "fingerprint_below_minimum"),
                              false);
}

TamgaFingerprintStrength tamga_machine_attr_fingerprint_strength_enum(const TamgaJson *attributes) {
    return tamga_fingerprint_strength_parse(tamga_machine_attr_fingerprint_strength(attributes));
}
