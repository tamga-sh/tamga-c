/*
 * ml_dsa.h -- ML-DSA-87 (FIPS 204, pure) verification, the only signature
 * Tamga produces or accepts.
 *
 * Verification only, like everything else in this library: it checks
 * material the Tamga server issued and holds no signing keys. The arithmetic
 * is the vendored mldsa-native (third_party/mldsa-native); this module owns
 * the parts that are Tamga's contract rather than FIPS 204's:
 *
 *   - the public key travels as a 2614-byte SubjectPublicKeyInfo, which is a
 *     fixed 22-byte DER prefix followed by the 2592-byte raw key. Both the
 *     prefix and the length are checked, so a key for another algorithm or
 *     parameter set is refused before any arithmetic runs;
 *   - the key id is the first 8 bytes of SHA-384 over that whole SPKI DER,
 *     as lower-case hex;
 *   - every signed format has its own FIPS 204 context string. The caller
 *     names the format it is verifying -- which API it called -- and that
 *     alone picks the context. Nothing read from the signed material (a PEM
 *     label, an `alg`, a payload field) ever does, so a valid signature over
 *     one format cannot be presented as another.
 */
#ifndef TAMGA_CRYPTO_ML_DSA_H
#define TAMGA_CRYPTO_ML_DSA_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"

#define TAMGA_ML_DSA_87_SPKI_LEN 2614u
#define TAMGA_ML_DSA_87_RAW_KEY_LEN 2592u
#define TAMGA_ML_DSA_87_SPKI_PREFIX_LEN 22u
#define TAMGA_ML_DSA_87_SIG_LEN 4627u
/* 16 lower-case hex characters plus the terminator. */
#define TAMGA_ML_DSA_KEY_ID_SIZE 17u

/** The signed formats, each with its own context string. */
typedef enum TamgaSigningContext {
    TAMGA_SIGNING_CONTEXT_LICENSE_FILE = 0,
    TAMGA_SIGNING_CONTEXT_MACHINE_FILE,
    TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
    TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE,
    /* module 21: the offline activation bundle (`.tamga`) */
    TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE
} TamgaSigningContext;

/**
 * The ASCII context string for `context`, without a terminator in `*out_len`
 * (the pointer itself is NUL-terminated for logging). NULL for a value
 * outside the enum.
 */
const char *tamga_signing_context_string(TamgaSigningContext context, size_t *out_len);

/** True when `spki` is exactly an ML-DSA-87 SubjectPublicKeyInfo. */
TAMGA_NODISCARD bool tamga_ml_dsa_spki_is_valid(const unsigned char *spki, size_t len);

/**
 * Decodes the standard, padded base64 of an SPKI DER into `out` and checks it
 * with tamga_ml_dsa_spki_is_valid(). Returns TAMGA_OK, TAMGA_ERR_INVALID_BASE64
 * for text that is not standard padded base64, TAMGA_ERR_LENGTH_INVALID for
 * bytes that are not an ML-DSA-87 SPKI, or TAMGA_ERR_OUT_OF_MEMORY. Does not
 * touch the error slot; the caller reports.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_ml_dsa_decode_public_key(
    const char *b64, size_t b64_len, unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN]);

/** Writes the key id of a valid SPKI DER: hex(SHA-384(spki)[0..8]). */
void tamga_ml_dsa_key_id(const unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN],
                         char out[TAMGA_ML_DSA_KEY_ID_SIZE]);

/**
 * Verifies `signature` over `message` under the SPKI `spki`, with the context
 * string of `context`. TAMGA_OK when it verifies; TAMGA_ERR_SIGNATURE_INVALID
 * on any malformed input -- an invalid SPKI, a signature that is not exactly
 * TAMGA_ML_DSA_87_SIG_LEN bytes, an unknown context -- as well as on a
 * signature that does not verify; TAMGA_ERR_OUT_OF_MEMORY when the verifier's
 * working buffers (about 70 KiB, on the heap) could not be allocated, which
 * says nothing about the signature. Does not touch the error slot.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_ml_dsa_87_verify(const unsigned char *spki, size_t spki_len,
                                                      TamgaSigningContext context,
                                                      const unsigned char *message,
                                                      size_t message_len,
                                                      const unsigned char *signature,
                                                      size_t signature_len);

#endif /* TAMGA_CRYPTO_ML_DSA_H */
