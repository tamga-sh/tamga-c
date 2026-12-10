/*
 * sha512.h -- FIPS 180-4 SHA-512 and SHA-384.
 *
 * SHA-384 is the signing-key `kid` digest; SHA-512 is the digest of a signed
 * validation response's `content_digest` and of the request body it covers. The two share one
 * compression function, one context type and one update routine: SHA-384 differs only in its
 * initial value and in writing the first 48 bytes of the final state.
 */
#ifndef TAMGA_CRYPTO_SHA512_H
#define TAMGA_CRYPTO_SHA512_H

#include <stddef.h>
#include <stdint.h>

#define TAMGA_SHA512_DIGEST_LEN 64u
#define TAMGA_SHA384_DIGEST_LEN 48u
#define TAMGA_SHA512_BLOCK_LEN 128u

typedef struct TamgaSha512 {
    uint64_t state[8];
    uint64_t total_len;
    unsigned char block[TAMGA_SHA512_BLOCK_LEN];
    size_t block_len;
} TamgaSha512;

void tamga_sha512_init(TamgaSha512 *ctx);
/** Starts a SHA-384 computation; feed it with tamga_sha512_update(). */
void tamga_sha384_init(TamgaSha512 *ctx);
void tamga_sha512_update(TamgaSha512 *ctx, const void *data, size_t len);
/** Writes the digest and wipes the context. */
void tamga_sha512_final(TamgaSha512 *ctx, unsigned char out[TAMGA_SHA512_DIGEST_LEN]);

/** Writes the 48-byte SHA-384 digest of a context from tamga_sha384_init(), and wipes it. */
void tamga_sha384_final(TamgaSha512 *ctx, unsigned char out[TAMGA_SHA384_DIGEST_LEN]);

void tamga_sha512(const void *data, size_t len, unsigned char out[TAMGA_SHA512_DIGEST_LEN]);
void tamga_sha384(const void *data, size_t len, unsigned char out[TAMGA_SHA384_DIGEST_LEN]);

#endif /* TAMGA_CRYPTO_SHA512_H */
