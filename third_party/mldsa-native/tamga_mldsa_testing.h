/*
 * tamga_mldsa_testing.h -- key generation and signing for the test-only
 * libtamga_testing. Built by tamga_mldsa_testing.c, a second, separate build of
 * the vendored mldsa-native that is never linked into libtamga itself.
 *
 * Both entry points are deterministic in their inputs: the caller supplies the
 * seed and the signing randomness (from the operating system's CSPRNG), so this
 * file needs no random-number source of its own.
 */
#ifndef TAMGA_THIRD_PARTY_MLDSA_TESTING_H
#define TAMGA_THIRD_PARTY_MLDSA_TESTING_H

#include <stddef.h>
#include <stdint.h>

#define TAMGA_MLDSA_TESTING_SEED_BYTES 32u
#define TAMGA_MLDSA_TESTING_RND_BYTES 32u
#define TAMGA_MLDSA_TESTING_PUBLIC_KEY_BYTES 2592u
#define TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES 4896u
#define TAMGA_MLDSA_TESTING_SIGNATURE_BYTES 4627u

#define TAMGA_MLDSA_TESTING_OK 0
/* An argument is out of range (a context longer than 255 bytes). */
#define TAMGA_MLDSA_TESTING_ERR_INVALID (-1)
/* A working buffer could not be allocated. */
#define TAMGA_MLDSA_TESTING_ERR_OUT_OF_MEMORY (-2)
/* Signing gave up after upstream's attempt limit; not reachable in practice. */
#define TAMGA_MLDSA_TESTING_ERR_FAILED (-3)

/* FIPS 204 ML-DSA.KeyGen_internal: the key pair for the 32-byte seed xi. */
int tamga_mldsa_testing_keypair(uint8_t pk[TAMGA_MLDSA_TESTING_PUBLIC_KEY_BYTES],
                                uint8_t sk[TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES],
                                const uint8_t seed[TAMGA_MLDSA_TESTING_SEED_BYTES]);

/*
 * FIPS 204 pure ML-DSA.Sign with a context string (Algorithm 2), hedged with
 * the caller's 32 bytes of randomness `rnd`: M' = 0x00 || len(ctx) || ctx || M.
 * `ctxlen` must be at most 255.
 */
int tamga_mldsa_testing_sign(uint8_t sig[TAMGA_MLDSA_TESTING_SIGNATURE_BYTES], const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen,
                             const uint8_t rnd[TAMGA_MLDSA_TESTING_RND_BYTES],
                             const uint8_t sk[TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES]);

#endif /* TAMGA_THIRD_PARTY_MLDSA_TESTING_H */
