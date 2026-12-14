#include <string.h>

#include "../../third_party/mldsa-native/tamga_mldsa_testing.h"

/* Upstream's public header, only for the constants checked below: this is a
 * different translation unit from the one that compiles mldsa-native, so
 * nothing here is declared twice. */
#define MLD_CONFIG_PARAMETER_SET 87
#include "../../third_party/mldsa-native/mldsa/mldsa_native.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "testing/testing_internal.h"
#include "util/base64.h"

/* The same constant ml_dsa.c checks every key against: SEQUENCE { SEQUENCE {
 * OID id-ml-dsa-87 }, BIT STRING { <2592-byte key> } }. Duplicated rather than
 * exported from libtamga so the production library gains no symbol; the check
 * below fails key creation if the two ever drift apart. */
static const unsigned char TAMGA_TESTING_SPKI_PREFIX[TAMGA_ML_DSA_87_SPKI_PREFIX_LEN] = {
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00};

_Static_assert(TAMGA_ML_DSA_87_SPKI_PREFIX_LEN + TAMGA_MLDSA_TESTING_PUBLIC_KEY_BYTES ==
                   TAMGA_ML_DSA_87_SPKI_LEN,
               "the SPKI is the DER prefix followed by the raw key");
_Static_assert(TAMGA_ML_DSA_87_SIG_LEN == TAMGA_MLDSA_TESTING_SIGNATURE_BYTES,
               "the signature length is FIPS 204's for ML-DSA-87");
_Static_assert(TAMGA_TESTING_SEED_BYTES == TAMGA_MLDSA_TESTING_SEED_BYTES,
               "the seed is FIPS 204's xi");
_Static_assert(TAMGA_TESTING_KEY_ID_SIZE == TAMGA_ML_DSA_KEY_ID_SIZE,
               "the key id is the library's");

_Static_assert(TAMGA_MLDSA_TESTING_PUBLIC_KEY_BYTES == MLDSA87_PUBLICKEYBYTES,
               "the public key length is FIPS 204's for ML-DSA-87");
_Static_assert(TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES == MLDSA87_SECRETKEYBYTES,
               "the secret key length is FIPS 204's for ML-DSA-87");
_Static_assert(TAMGA_MLDSA_TESTING_SIGNATURE_BYTES == MLDSA87_BYTES,
               "the signature length is FIPS 204's for ML-DSA-87");
_Static_assert(TAMGA_MLDSA_TESTING_SEED_BYTES == MLDSA_SEEDBYTES, "the seed is 32 bytes");
_Static_assert(TAMGA_MLDSA_TESTING_RND_BYTES == MLDSA_RNDBYTES,
               "the signing randomness is 32 bytes");
_Static_assert(MLD_ERR_OUT_OF_MEMORY == TAMGA_MLDSA_TESTING_ERR_OUT_OF_MEMORY,
               "the out-of-memory code is upstream's");

struct TamgaTestingKey {
    unsigned char secret[TAMGA_MLDSA_TESTING_SECRET_KEY_BYTES];
    unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
};

static TamgaErrorCode tamga_testing_key_status(int status, const char *what) {
    if (status == TAMGA_MLDSA_TESTING_ERR_OUT_OF_MEMORY) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate memory to %s", what);
    }
    return tamga_error_set(TAMGA_ERR_UNKNOWN, "could not %s", what);
}

TamgaErrorCode tamga_testing_key_from_seed(const unsigned char seed[TAMGA_TESTING_SEED_BYTES],
                                           TamgaTestingKey **out_key) {
    TamgaTestingKey *key;
    int status;

    if (seed == NULL || out_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_key = NULL;
    key = (TamgaTestingKey *)tamga_calloc(1u, sizeof(*key));
    if (key == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the test key");
    }
    memcpy(key->spki, TAMGA_TESTING_SPKI_PREFIX, sizeof(TAMGA_TESTING_SPKI_PREFIX));
    status =
        tamga_mldsa_testing_keypair(&key->spki[TAMGA_ML_DSA_87_SPKI_PREFIX_LEN], key->secret, seed);
    if (status != TAMGA_MLDSA_TESTING_OK) {
        tamga_secure_free(key, sizeof(*key));
        return tamga_testing_key_status(status, "generate the test key");
    }
    if (!tamga_ml_dsa_spki_is_valid(key->spki, sizeof(key->spki))) {
        tamga_secure_free(key, sizeof(*key));
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the generated public key is not an ML-DSA-87 SPKI");
    }
    *out_key = key;
    return TAMGA_OK;
}

TamgaErrorCode tamga_testing_key_generate(TamgaTestingKey **out_key) {
    unsigned char seed[TAMGA_TESTING_SEED_BYTES];
    TamgaErrorCode status;

    if (out_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_key = NULL;
    if (!tamga_testing_random(seed, sizeof(seed))) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the operating system's random number generator failed");
    }
    status = tamga_testing_key_from_seed(seed, out_key);
    tamga_secure_zero(seed, sizeof(seed));
    return status;
}

void tamga_testing_key_free(TamgaTestingKey *key) {
    tamga_secure_free(key, sizeof(*key));
}

const unsigned char *tamga_testing_key_public_spki(const TamgaTestingKey *key, size_t *out_len) {
    if (key == NULL) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = sizeof(key->spki);
    }
    return key->spki;
}

TamgaErrorCode tamga_testing_key_public_base64(const TamgaTestingKey *key, char **out_base64) {
    if (key == NULL || out_base64 == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_base64 = tamga_testing_base64(key->spki, sizeof(key->spki));
    return (*out_base64 != NULL) ? TAMGA_OK : TAMGA_ERR_OUT_OF_MEMORY;
}

TamgaErrorCode tamga_testing_key_id(const TamgaTestingKey *key,
                                    char out_key_id[TAMGA_TESTING_KEY_ID_SIZE]) {
    if (key == NULL || out_key_id == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    tamga_ml_dsa_key_id(key->spki, out_key_id);
    return TAMGA_OK;
}

TamgaErrorCode
tamga_testing_sign_with_raw_context(const TamgaTestingKey *key, const unsigned char *context,
                                    size_t context_len, const unsigned char *message,
                                    size_t message_len,
                                    unsigned char out_signature[TAMGA_ML_DSA_87_SIGNATURE_LEN]) {
    unsigned char rnd[TAMGA_MLDSA_TESTING_RND_BYTES];
    int status;

    if (key == NULL || out_signature == NULL || (message == NULL && message_len != 0u) ||
        (context == NULL && context_len != 0u)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    if (context_len > 255u) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID, "a FIPS 204 context is at most 255 bytes");
    }
    if (!tamga_testing_random(rnd, sizeof(rnd))) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the operating system's random number generator failed");
    }
    status = tamga_mldsa_testing_sign(out_signature,
                                      (message != NULL) ? message : (const unsigned char *)"",
                                      message_len, context, context_len, rnd, key->secret);
    tamga_secure_zero(rnd, sizeof(rnd));
    if (status != TAMGA_MLDSA_TESTING_OK) {
        tamga_secure_zero(out_signature, TAMGA_ML_DSA_87_SIGNATURE_LEN);
        return tamga_testing_key_status(status, "sign");
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_testing_sign(const TamgaTestingKey *key, TamgaTestingContext context,
                                  const unsigned char *message, size_t message_len,
                                  unsigned char out_signature[TAMGA_ML_DSA_87_SIGNATURE_LEN]) {
    TamgaSigningContext internal;
    const char *text;
    size_t text_len = 0u;

    switch (context) {
    case TAMGA_TESTING_CONTEXT_LICENSE_FILE:
        internal = TAMGA_SIGNING_CONTEXT_LICENSE_FILE;
        break;
    case TAMGA_TESTING_CONTEXT_MACHINE_FILE:
        internal = TAMGA_SIGNING_CONTEXT_MACHINE_FILE;
        break;
    case TAMGA_TESTING_CONTEXT_OFFLINE_PROOF:
        internal = TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF;
        break;
    case TAMGA_TESTING_CONTEXT_VALIDATION_RESPONSE:
        internal = TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE;
        break;
    case TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE:
        internal = TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE;
        break;
    default:
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "unknown signing context");
    }
    /* The string comes from the library's own table, so a context a test signs
     * under is by construction the one the verifier applies. */
    text = tamga_signing_context_string(internal, &text_len);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "unknown signing context");
    }
    return tamga_testing_sign_with_raw_context(key, (const unsigned char *)text, text_len, message,
                                               message_len, out_signature);
}
