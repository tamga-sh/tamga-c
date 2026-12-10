/*
 * tamga_mldsa.c -- compiles the vendored mldsa-native as a verify-only
 * ML-DSA-87 for Tamga. The upstream sources under mldsa/ are unmodified; the
 * configuration lives here, in front of mldsa-native's own single-translation-
 * unit build.
 *
 * - Only the core API is compiled (MLD_CONFIG_CORE_API_ONLY), with signing,
 *   key generation and randomness compiled out, and every upstream function --
 *   internal and external -- is static. tamga_mldsa_verify(), defined below
 *   from the two upstream functions FIPS 204's pure verify is made of, is the
 *   one external symbol, in the shared library and the static archive alike.
 * - The large working buffers go on the heap (MLD_CONFIG_CUSTOM_ALLOC_FREE)
 *   through tamga_malloc(), so a verify fits a small thread stack and an
 *   allocation failure is reported as one rather than as a bad signature.
 * - The pure-C backends are used everywhere, so the build needs no assembler
 *   and behaves the same on every platform.
 */
#include "tamga_mldsa.h"

#include <stdint.h>
#include <string.h>

#include "tamga_mem.h"

/* mldsa-native requires MLD_DEFAULT_ALIGN (32) of every buffer it allocates;
 * checked against the upstream constant below the include. */
#define TAMGA_MLDSA_ALIGN 32u

/* Over-allocates by the alignment plus room for the base pointer, which is
 * stored just below the aligned block so the free can find it. */
static void *tamga_mldsa_alloc(size_t size) {
    unsigned char *base;
    uintptr_t aligned;

    if (size > SIZE_MAX - TAMGA_MLDSA_ALIGN - sizeof(void *)) {
        return NULL;
    }
    base = (unsigned char *)tamga_malloc(size + TAMGA_MLDSA_ALIGN + sizeof(void *));
    if (base == NULL) {
        return NULL;
    }
    aligned = ((uintptr_t)(base + sizeof(void *)) + (TAMGA_MLDSA_ALIGN - 1u)) &
              ~(uintptr_t)(TAMGA_MLDSA_ALIGN - 1u);
    memcpy((unsigned char *)aligned - sizeof(void *), &base, sizeof(base));
    return (void *)aligned;
}

/* mldsa-native zeroises the block before calling this. */
static void tamga_mldsa_release(void *block) {
    void *base;

    memcpy(&base, (unsigned char *)block - sizeof(void *), sizeof(base));
    tamga_free(base);
}

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX tamga_mldsa_impl
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_CORE_API_ONLY
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)tamga_mldsa_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) tamga_mldsa_release(v)

#include "mldsa/mldsa_native.c"

#if defined(MLD_DEFAULT_ALIGN) && MLD_DEFAULT_ALIGN > TAMGA_MLDSA_ALIGN
#error "mldsa-native needs a stricter alignment than tamga_mldsa_alloc() provides"
#endif

/* FIPS 204 pure ML-DSA verify (Algorithm 3): M' = 0x00 || len(ctx) || ctx || M,
 * with M' handed to the internal verify as prefix and message. Upstream's
 * non-core crypto_sign_verify() builds the same prefix; it is compiled out
 * here with the rest of the non-core API. */
int tamga_mldsa_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                       size_t ctxlen, const uint8_t *pk) {
    uint8_t pre[TAMGA_MLDSA_DOMAIN_PREFIX_MAX];
    int ret;

    if (ctxlen > 255u || (ctx == NULL && ctxlen != 0u)) {
        return TAMGA_MLDSA_ERR_INVALID;
    }
    pre[0] = 0u; /* pure ML-DSA, not HashML-DSA */
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen > 0u) {
        memcpy(&pre[2], ctx, ctxlen);
    }
    ret = tamga_mldsa_impl_verify_internal(sig, m, mlen, pre, 2u + ctxlen, pk, 0);
    if (ret == 0) {
        return TAMGA_MLDSA_OK;
    }
    return (ret == TAMGA_MLDSA_ERR_OUT_OF_MEMORY) ? TAMGA_MLDSA_ERR_OUT_OF_MEMORY
                                                 : TAMGA_MLDSA_ERR_INVALID;
}
