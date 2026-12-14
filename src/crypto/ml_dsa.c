#include "crypto/ml_dsa.h"

#include <string.h>

#include "../../third_party/mldsa-native/tamga_mldsa.h"
#include "crypto/sha512.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/hex.h"

_Static_assert(TAMGA_ML_DSA_87_SPKI_LEN ==
                   TAMGA_ML_DSA_87_SPKI_PREFIX_LEN + TAMGA_MLDSA87_PUBLIC_KEY_BYTES,
               "the SPKI is the DER prefix followed by the raw key");
_Static_assert(TAMGA_ML_DSA_87_SIG_LEN == TAMGA_MLDSA87_SIGNATURE_BYTES,
               "the signature length is FIPS 204's for ML-DSA-87");

/*
 * SEQUENCE(2610) { SEQUENCE(11) { OID 2.16.840.1.101.3.4.3.19 (id-ml-dsa-87) },
 * BIT STRING(2593) { 0 unused bits, <2592-byte key> } }. RFC 9881 encodes the
 * AlgorithmIdentifier with absent parameters, so for one parameter set the
 * whole prefix is a constant and a byte comparison is a complete check.
 */
static const unsigned char TAMGA_ML_DSA_87_SPKI_PREFIX[TAMGA_ML_DSA_87_SPKI_PREFIX_LEN] = {
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00};

/* ASCII, no terminator in the signed bytes. Part of the wire contract: the
 * server signs each format under exactly these strings. */
static const char TAMGA_CONTEXT_LICENSE_FILE[] = "tamga/license-file/v1";
static const char TAMGA_CONTEXT_MACHINE_FILE[] = "tamga/machine-file/v1";
static const char TAMGA_CONTEXT_OFFLINE_PROOF[] = "tamga/offline-proof/v3";
static const char TAMGA_CONTEXT_VALIDATION_RESPONSE[] = "tamga/validation-response/v1";
static const char TAMGA_CONTEXT_OFFLINE_BUNDLE[] = "tamga/offline-bundle/v1";

const char *tamga_signing_context_string(TamgaSigningContext context, size_t *out_len) {
    const char *text;
    size_t len;

    switch (context) {
    case TAMGA_SIGNING_CONTEXT_LICENSE_FILE:
        text = TAMGA_CONTEXT_LICENSE_FILE;
        len = sizeof(TAMGA_CONTEXT_LICENSE_FILE) - 1u;
        break;
    case TAMGA_SIGNING_CONTEXT_MACHINE_FILE:
        text = TAMGA_CONTEXT_MACHINE_FILE;
        len = sizeof(TAMGA_CONTEXT_MACHINE_FILE) - 1u;
        break;
    case TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF:
        text = TAMGA_CONTEXT_OFFLINE_PROOF;
        len = sizeof(TAMGA_CONTEXT_OFFLINE_PROOF) - 1u;
        break;
    case TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE:
        text = TAMGA_CONTEXT_VALIDATION_RESPONSE;
        len = sizeof(TAMGA_CONTEXT_VALIDATION_RESPONSE) - 1u;
        break;
    case TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE:
        text = TAMGA_CONTEXT_OFFLINE_BUNDLE;
        len = sizeof(TAMGA_CONTEXT_OFFLINE_BUNDLE) - 1u;
        break;
    default:
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return text;
}

bool tamga_ml_dsa_spki_is_valid(const unsigned char *spki, size_t len) {
    return spki != NULL && len == TAMGA_ML_DSA_87_SPKI_LEN &&
           memcmp(spki, TAMGA_ML_DSA_87_SPKI_PREFIX, sizeof(TAMGA_ML_DSA_87_SPKI_PREFIX)) == 0;
}

TamgaErrorCode tamga_ml_dsa_decode_public_key(const char *b64, size_t b64_len,
                                              unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN]) {
    unsigned char *decoded;
    size_t decoded_len = 0u;
    TamgaBase64Failure why = TAMGA_BASE64_FAILURE_MALFORMED;
    bool valid;

    if (b64 == NULL || out == NULL) {
        return TAMGA_ERR_NULL_ARGUMENT;
    }
    decoded = tamga_base64_decode_padded_alloc_why(b64, b64_len, &decoded_len, &why);
    if (decoded == NULL) {
        return (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) ? TAMGA_ERR_OUT_OF_MEMORY
                                                           : TAMGA_ERR_INVALID_BASE64;
    }
    valid = tamga_ml_dsa_spki_is_valid(decoded, decoded_len);
    if (valid) {
        memcpy(out, decoded, TAMGA_ML_DSA_87_SPKI_LEN);
    }
    tamga_free(decoded);
    return valid ? TAMGA_OK : TAMGA_ERR_LENGTH_INVALID;
}

void tamga_ml_dsa_key_id(const unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN],
                         char out[TAMGA_ML_DSA_KEY_ID_SIZE]) {
    unsigned char digest[TAMGA_SHA384_DIGEST_LEN];

    /* Over the whole DER, prefix included -- not the raw key, and not the
     * base64 text. Only the first eight bytes are kept. */
    tamga_sha384(spki, TAMGA_ML_DSA_87_SPKI_LEN, digest);
    tamga_hex_encode(digest, (TAMGA_ML_DSA_KEY_ID_SIZE - 1u) / 2u, out);
}

TamgaErrorCode tamga_ml_dsa_87_verify(const unsigned char *spki, size_t spki_len,
                                      TamgaSigningContext context, const unsigned char *message,
                                      size_t message_len, const unsigned char *signature,
                                      size_t signature_len) {
    const char *ctx;
    size_t ctx_len = 0u;
    int verdict;

    if (!tamga_ml_dsa_spki_is_valid(spki, spki_len) || signature == NULL ||
        signature_len != TAMGA_ML_DSA_87_SIG_LEN || (message == NULL && message_len != 0u)) {
        return TAMGA_ERR_SIGNATURE_INVALID;
    }
    ctx = tamga_signing_context_string(context, &ctx_len);
    if (ctx == NULL) {
        return TAMGA_ERR_SIGNATURE_INVALID;
    }
    /* FIPS 204 binds the context as 0x00 || len(ctx) || ctx || M inside the
     * library; it is never prepended to the message here. */
    verdict = tamga_mldsa_verify(signature, (message != NULL) ? message : (const unsigned char *)"",
                                 message_len, (const unsigned char *)ctx, ctx_len,
                                 &spki[TAMGA_ML_DSA_87_SPKI_PREFIX_LEN]);
    if (verdict == TAMGA_MLDSA_OK) {
        return TAMGA_OK;
    }
    return (verdict == TAMGA_MLDSA_ERR_OUT_OF_MEMORY) ? TAMGA_ERR_OUT_OF_MEMORY
                                                      : TAMGA_ERR_SIGNATURE_INVALID;
}
