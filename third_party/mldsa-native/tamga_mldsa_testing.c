/*
 * tamga_mldsa_testing.c -- a SECOND compilation of the vendored mldsa-native,
 * with key generation and signing switched ON, for libtamga_testing only.
 *
 * tamga_mldsa.c, which libtamga is built from, compiles the same sources
 * verify-only and is untouched by this file; it is not even in the source list
 * of a build with TAMGA_ENABLE_TEST_SIGNER off. The two builds cannot collide:
 *
 * - every upstream function here, internal and external, is static, so nothing
 *   but the two tamga_mldsa_testing_* functions below leaves this translation
 *   unit;
 * - the namespace prefix differs from tamga_mldsa.c's, so even the (static)
 *   names are distinct in a debugger or a symbol dump.
 *
 * Only the core API is compiled: ML-DSA.KeyGen_internal and Sign_internal take
 * their randomness as arguments, so mldsa-native needs no randombytes() and
 * the caller feeds it from the operating system's CSPRNG. Verification is
 * compiled out; the test signer's output is verified by libtamga's own
 * verifier, which is the point of the library.
 *
 * The large working buffers (well over 100 KiB while signing) go on the heap
 * through tamga_malloc(), as in tamga_mldsa.c, so a signature fits a small
 * thread stack; upstream zeroises each buffer before freeing it.
 */
#include "tamga_mldsa_testing.h"

#include <stdint.h>
#include <string.h>

#include "tamga_mem.h"

/* mldsa-native requires MLD_DEFAULT_ALIGN (32) of every buffer it allocates;
 * checked against the upstream constant below the include. */
#define TAMGA_MLDSA_TESTING_ALIGN 32u

/* Over-allocates by the alignment plus room for the base pointer, which is
 * stored just below the aligned block so the free can find it. */
static void *tamga_mldsa_testing_alloc(size_t size) {
    unsigned char *base;
    uintptr_t aligned;

    if (size > SIZE_MAX - TAMGA_MLDSA_TESTING_ALIGN - sizeof(void *)) {
        return NULL;
    }
    base = (unsigned char *)tamga_malloc(size + TAMGA_MLDSA_TESTING_ALIGN + sizeof(void *));
    if (base == NULL) {
        return NULL;
    }
    aligned = ((uintptr_t)(base + sizeof(void *)) + (TAMGA_MLDSA_TESTING_ALIGN - 1u)) &
              ~(uintptr_t)(TAMGA_MLDSA_TESTING_ALIGN - 1u);
    memcpy((unsigned char *)aligned - sizeof(void *), &base, sizeof(base));
    return (void *)aligned;
}

/* mldsa-native zeroises the block before calling this. */
static void tamga_mldsa_testing_release(void *block) {
    void *base;

    memcpy(&base, (unsigned char *)block - sizeof(void *), sizeof(base));
    tamga_free(base);
}

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX tamga_mldsa_testing_impl
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_CORE_API_ONLY
#define MLD_CONFIG_NO_VERIFY_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)tamga_mldsa_testing_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) tamga_mldsa_testing_release(v)

#include "mldsa/mldsa_native.c"

/* The length and seed constants in tamga_mldsa_testing.h are checked against
 * upstream's in src/testing/key.c, which can include the public header without
 * redeclaring the functions defined here. */
#if defined(MLD_DEFAULT_ALIGN) && MLD_DEFAULT_ALIGN > TAMGA_MLDSA_TESTING_ALIGN
#error "mldsa-native needs a stricter alignment than tamga_mldsa_testing_alloc() provides"
#endif

static int tamga_mldsa_testing_status(int upstream) {
    if (upstream == 0) {
        return TAMGA_MLDSA_TESTING_OK;
    }
    if (upstream == TAMGA_MLDSA_TESTING_ERR_OUT_OF_MEMORY) {
        return TAMGA_MLDSA_TESTING_ERR_OUT_OF_MEMORY;
    }
    return TAMGA_MLDSA_TESTING_ERR_FAILED;
}

int tamga_mldsa_testing_keypair(uint8_t pk[TAMGA_MLDSA_TESTING_PUBLIC_KEY_BYTES],
                                uint8_t sk[TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES],
                                const uint8_t seed[TAMGA_MLDSA_TESTING_SEED_BYTES]) {
    return tamga_mldsa_testing_status(tamga_mldsa_testing_impl_keypair_internal(pk, sk, seed));
}

int tamga_mldsa_testing_sign(uint8_t sig[TAMGA_MLDSA_TESTING_SIGNATURE_BYTES], const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen,
                             const uint8_t rnd[TAMGA_MLDSA_TESTING_RND_BYTES],
                             const uint8_t sk[TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES]) {
    uint8_t pre[2u + 255u];

    if (ctxlen > 255u || (ctx == NULL && ctxlen != 0u)) {
        return TAMGA_MLDSA_TESTING_ERR_INVALID;
    }
    /* FIPS 204 Algorithm 2: M' = 0x00 (pure ML-DSA, not HashML-DSA) || len(ctx) ||
     * ctx || M. The message is handed to the internal signer as prefix + message. */
    pre[0] = 0u;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen > 0u) {
        memcpy(&pre[2], ctx, ctxlen);
    }
    return tamga_mldsa_testing_status(
        tamga_mldsa_testing_impl_signature_internal(sig, m, mlen, pre, 2u + ctxlen, rnd, sk, 0));
}
