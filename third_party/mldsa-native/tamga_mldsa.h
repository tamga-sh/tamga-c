/*
 * tamga_mldsa.h -- the one entry point Tamga takes from the vendored
 * mldsa-native: ML-DSA-87 pure verification with a FIPS 204 context string.
 *
 * Built by tamga_mldsa.c, which compiles mldsa-native's single-translation-unit
 * source for parameter set 87 with key generation, signing and randomness
 * compiled out. Everything else in it is static, so this one symbol is the
 * whole of what the library links against.
 */
#ifndef TAMGA_THIRD_PARTY_MLDSA_H
#define TAMGA_THIRD_PARTY_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#define TAMGA_MLDSA87_PUBLIC_KEY_BYTES 2592u
#define TAMGA_MLDSA87_SIGNATURE_BYTES 4627u

/*
 * Returns 0 when `sig` is a valid ML-DSA-87 signature of `m` under `pk` with
 * context `ctx`, and non-zero otherwise. `sig` must point at exactly
 * TAMGA_MLDSA87_SIGNATURE_BYTES bytes and `pk` at
 * TAMGA_MLDSA87_PUBLIC_KEY_BYTES: the function takes no lengths for them, so
 * the caller checks both. `ctxlen` must be at most 255.
 */
int tamga_mldsa_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                       size_t ctxlen, const uint8_t *pk);

#endif /* TAMGA_THIRD_PARTY_MLDSA_H */
