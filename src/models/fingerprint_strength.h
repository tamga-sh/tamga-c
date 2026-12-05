/*
 * fingerprint_strength.h -- how the server rates a machine's fingerprint, read
 * out of a machine's `attributes` object.
 *
 * Shared by the response accessors (src/http/fingerprint_provenance.c) and the
 * machine-file accessors (src/tamga_api.c), so a response and a signed `.mach`
 * decode the same four attributes by the same rules.
 *
 * Every function takes the machine's `attributes` object, or NULL, and treats
 * a missing attribute as the older-server default rather than as an error: a
 * server that predates the provenance attributes, and a `.mach` issued before
 * it, omit all four and must keep working.
 */
#ifndef TAMGA_MODELS_FINGERPRINT_STRENGTH_H
#define TAMGA_MODELS_FINGERPRINT_STRENGTH_H

#include <stdbool.h>

#include "tamga.h"
#include "util/json.h"

/** `fingerprint_scheme`, or NULL when absent, null or not a string. */
const char *tamga_machine_attr_fingerprint_scheme(const TamgaJson *attributes);

/** `fingerprint_source`, or NULL when absent, null or not a string. */
const char *tamga_machine_attr_fingerprint_source(const TamgaJson *attributes);

/**
 * `fingerprint_strength` as the wire string, borrowed from the document.
 * "UNREPORTED" (the static name of that level) when the attribute is absent
 * or null, which is what an older server's response looks like. NULL only
 * when the attribute is present but not a string, which no server sends.
 */
const char *tamga_machine_attr_fingerprint_strength(const TamgaJson *attributes);

/** `fingerprint_below_minimum`; false when absent or not a boolean. */
bool tamga_machine_attr_fingerprint_below_minimum(const TamgaJson *attributes);

/** The enum for a raw strength string from the function above. NULL, which
 *  that function answers for a malformed value, is TAMGA_FINGERPRINT_STRENGTH_UNKNOWN. */
TamgaFingerprintStrength tamga_machine_attr_fingerprint_strength_enum(const TamgaJson *attributes);

#endif /* TAMGA_MODELS_FINGERPRINT_STRENGTH_H */
