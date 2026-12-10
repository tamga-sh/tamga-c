/*
 * tamga_mldsa.c -- compiles the vendored mldsa-native as a verify-only
 * ML-DSA-87 for Tamga. The upstream sources under mldsa/ are unmodified; the
 * configuration lives here, in front of mldsa-native's own single-translation-
 * unit build.
 *
 * Internal functions are made static so that the only external symbols are
 * the tamga_mldsa_verify* family, and the pure-C backends are used everywhere
 * so the build needs no assembler and behaves the same on every platform.
 *
 * tamga_mldsa.h is deliberately not included here: mldsa_native.h already
 * declares the same function, and a second declaration in this translation
 * unit trips -Wredundant-decls.
 */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX tamga_mldsa
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

#include "mldsa/mldsa_native.c"
