#include <string.h>

#include "crypto/gcm.h"
#include "crypto/hkdf.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "testing/json_build.h"
#include "testing/testing_internal.h"
#include "util/base64.h"
#include "util/buf.h"

static const char TAMGA_TESTING_ALG_PLAIN[] = "base64+ml-dsa-87";
static const char TAMGA_TESTING_ALG_ENCRYPTED[] = "aes-256-gcm+ml-dsa-87";

static TamgaErrorCode tamga_testing_null_argument(void) {
    return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
}

/* Encrypts `plaintext` under `key` with a fresh random nonce and returns
 * nonce(12) || ciphertext || tag(16). Owned by the caller, released with
 * tamga_secure_free() at `*out_len`. */
static TamgaErrorCode tamga_testing_seal(const unsigned char key[TAMGA_FILE_KEY_LEN],
                                         const char *plaintext, unsigned char **out,
                                         size_t *out_len) {
    const size_t plain_len = strlen(plaintext);
    const size_t total = TAMGA_GCM_NONCE_LEN + plain_len + TAMGA_GCM_TAG_LEN;
    unsigned char *sealed = (unsigned char *)tamga_malloc(total);
    size_t sealed_len = plain_len + TAMGA_GCM_TAG_LEN;

    if (sealed == NULL) {
        return tamga_testing_oom("encrypted payload");
    }
    if (!tamga_testing_random(sealed, TAMGA_GCM_NONCE_LEN)) {
        tamga_secure_free(sealed, total);
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the operating system's random number generator failed");
    }
    if (!tamga_gcm_seal(key, sealed, NULL, 0u, (const unsigned char *)plaintext, plain_len,
                        &sealed[TAMGA_GCM_NONCE_LEN], &sealed_len) ||
        sealed_len != plain_len + TAMGA_GCM_TAG_LEN) {
        tamga_secure_free(sealed, total);
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "could not encrypt the payload");
    }
    *out = sealed;
    *out_len = total;
    return TAMGA_OK;
}

/* `{"enc":..,"sig":..,"alg":..}` for an `enc` string already built, signed under
 * `context`, wrapped in the PEM envelope with `label`. */
static TamgaErrorCode tamga_testing_certificate(const TamgaTestingKey *key,
                                                TamgaTestingContext context, const char *label,
                                                const char *alg, const char *enc, char **out_pem) {
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char *signature_b64 = NULL;
    char *body = NULL;
    char *certificate = NULL;
    TamgaJson *root = NULL;
    TamgaBuf pem;
    TamgaErrorCode status;

    /* ⚠️ Over the base64 STRING of enc, as the verifier reads it, never over the
     * bytes it decodes to. */
    status = tamga_testing_sign(key, context, (const unsigned char *)enc, strlen(enc), signature);
    if (status != TAMGA_OK) {
        return status;
    }
    signature_b64 = tamga_testing_base64(signature, sizeof(signature));
    root = tamga_json_new_object();
    if (signature_b64 != NULL && root != NULL && tj_str(root, "enc", enc) &&
        tj_str(root, "sig", signature_b64) && tj_str(root, "alg", alg)) {
        certificate = tamga_json_write(root, NULL);
    }
    tamga_json_free(root);
    tamga_string_free(signature_b64);
    if (certificate == NULL) {
        return tamga_testing_oom("certificate");
    }
    body = tamga_testing_base64((const unsigned char *)certificate, strlen(certificate));
    tamga_string_free(certificate);
    if (body == NULL) {
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    tamga_buf_init(&pem);
    tamga_buf_append_fmt(&pem, "-----BEGIN %s-----\n%s\n-----END %s-----\n", label, body, label);
    tamga_string_free(body);
    *out_pem = tamga_buf_detach_string(&pem, NULL);
    tamga_buf_free(&pem);
    return (*out_pem != NULL) ? TAMGA_OK : tamga_testing_oom("certificate");
}

/* --- plain --------------------------------------------------------------------- */

static TamgaErrorCode tamga_testing_plain_file(const TamgaTestingKey *key,
                                               TamgaTestingContext context, const char *label,
                                               const char *payload_json, char **out_pem) {
    char *enc;
    TamgaErrorCode status;

    if (key == NULL || payload_json == NULL || out_pem == NULL) {
        return tamga_testing_null_argument();
    }
    *out_pem = NULL;
    enc = tamga_testing_base64((const unsigned char *)payload_json, strlen(payload_json));
    if (enc == NULL) {
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    status = tamga_testing_certificate(key, context, label, TAMGA_TESTING_ALG_PLAIN, enc, out_pem);
    tamga_string_free(enc);
    return status;
}

TamgaErrorCode tamga_testing_license_file_plain(const TamgaTestingKey *key,
                                                const char *payload_json, char **out_pem) {
    return tamga_testing_plain_file(key, TAMGA_TESTING_CONTEXT_LICENSE_FILE, "LICENSE FILE",
                                    payload_json, out_pem);
}

TamgaErrorCode tamga_testing_machine_file_plain(const TamgaTestingKey *key,
                                                const char *payload_json, char **out_pem) {
    return tamga_testing_plain_file(key, TAMGA_TESTING_CONTEXT_MACHINE_FILE, "MACHINE FILE",
                                    payload_json, out_pem);
}

TamgaErrorCode tamga_testing_offline_bundle(const TamgaTestingKey *key, const char *payload_json,
                                            char **out_pem) {
    return tamga_testing_plain_file(key, TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE,
                                    "TAMGA OFFLINE BUNDLE", payload_json, out_pem);
}

/* --- encrypted ----------------------------------------------------------------- */

/* The licence file's `enc`: ONE base64 blob of nonce || ciphertext || tag. */
static char *tamga_testing_license_enc(const unsigned char *sealed, size_t sealed_len) {
    return tamga_testing_base64(sealed, sealed_len);
}

/* The machine file's `enc`: "<base64 nonce>.<base64 ciphertext || tag>", the two
 * halves encoded SEPARATELY. */
static char *tamga_testing_machine_enc(const unsigned char *sealed, size_t sealed_len) {
    char *nonce_b64 = tamga_testing_base64(sealed, TAMGA_GCM_NONCE_LEN);
    char *cipher_b64 =
        tamga_testing_base64(&sealed[TAMGA_GCM_NONCE_LEN], sealed_len - TAMGA_GCM_NONCE_LEN);
    TamgaBuf enc;
    char *joined = NULL;

    if (nonce_b64 != NULL && cipher_b64 != NULL) {
        tamga_buf_init(&enc);
        tamga_buf_append_fmt(&enc, "%s.%s", nonce_b64, cipher_b64);
        joined = tamga_buf_detach_string(&enc, NULL);
        tamga_buf_free(&enc);
    }
    tamga_string_free(nonce_b64);
    tamga_string_free(cipher_b64);
    return joined;
}

TamgaErrorCode tamga_testing_license_file_encrypted(const TamgaTestingKey *key,
                                                    const char *payload_json,
                                                    const char *license_key, char **out_pem) {
    unsigned char file_key[TAMGA_FILE_KEY_LEN];
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    char *enc;
    TamgaErrorCode status;

    if (key == NULL || payload_json == NULL || license_key == NULL || out_pem == NULL) {
        return tamga_testing_null_argument();
    }
    *out_pem = NULL;
    if (!tamga_derive_license_file_key(license_key, file_key)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }
    status = tamga_testing_seal(file_key, payload_json, &sealed, &sealed_len);
    tamga_secure_zero(file_key, sizeof(file_key));
    if (status != TAMGA_OK) {
        return status;
    }
    enc = tamga_testing_license_enc(sealed, sealed_len);
    tamga_secure_free(sealed, sealed_len);
    if (enc == NULL) {
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    status = tamga_testing_certificate(key, TAMGA_TESTING_CONTEXT_LICENSE_FILE, "LICENSE FILE",
                                       TAMGA_TESTING_ALG_ENCRYPTED, enc, out_pem);
    tamga_string_free(enc);
    return status;
}

TamgaErrorCode tamga_testing_machine_file_encrypted(const TamgaTestingKey *key,
                                                    const char *payload_json,
                                                    const char *license_key,
                                                    const char *fingerprint, char **out_pem) {
    unsigned char file_key[TAMGA_FILE_KEY_LEN];
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    char *enc;
    TamgaErrorCode status;

    if (key == NULL || payload_json == NULL || license_key == NULL || fingerprint == NULL ||
        out_pem == NULL) {
        return tamga_testing_null_argument();
    }
    *out_pem = NULL;
    if (!tamga_derive_machine_file_key(license_key, fingerprint, file_key)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }
    status = tamga_testing_seal(file_key, payload_json, &sealed, &sealed_len);
    tamga_secure_zero(file_key, sizeof(file_key));
    if (status != TAMGA_OK) {
        return status;
    }
    enc = tamga_testing_machine_enc(sealed, sealed_len);
    tamga_secure_free(sealed, sealed_len);
    if (enc == NULL) {
        return tamga_testing_oom("machine file");
    }
    status = tamga_testing_certificate(key, TAMGA_TESTING_CONTEXT_MACHINE_FILE, "MACHINE FILE",
                                       TAMGA_TESTING_ALG_ENCRYPTED, enc, out_pem);
    tamga_string_free(enc);
    return status;
}

/* --- offline proof ------------------------------------------------------------- */

/* Standard base64 turned into the URL-safe alphabet with the padding dropped, in
 * place: what the proof's two segments are written in. */
static void tamga_testing_to_base64url(char *text) {
    size_t i;
    size_t out = 0u;

    for (i = 0u; text[i] != '\0'; i++) {
        if (text[i] == '=') {
            continue;
        }
        if (text[i] == '+') {
            text[out++] = '-';
        } else if (text[i] == '/') {
            text[out++] = '_';
        } else {
            text[out++] = text[i];
        }
    }
    text[out] = '\0';
}

TamgaErrorCode tamga_testing_offline_proof(const TamgaTestingKey *key, const char *payload_json,
                                           char **out_proof) {
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char *middle;
    char *signature_b64;
    TamgaBuf proof;
    TamgaErrorCode status;

    if (key == NULL || payload_json == NULL || out_proof == NULL) {
        return tamga_testing_null_argument();
    }
    *out_proof = NULL;
    middle = tamga_testing_base64((const unsigned char *)payload_json, strlen(payload_json));
    if (middle == NULL) {
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    tamga_testing_to_base64url(middle);
    /* Over the ASCII of the middle segment as transmitted. */
    status = tamga_testing_sign(key, TAMGA_TESTING_CONTEXT_OFFLINE_PROOF,
                                (const unsigned char *)middle, strlen(middle), signature);
    if (status != TAMGA_OK) {
        tamga_string_free(middle);
        return status;
    }
    signature_b64 = tamga_testing_base64(signature, sizeof(signature));
    if (signature_b64 == NULL) {
        tamga_string_free(middle);
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    tamga_testing_to_base64url(signature_b64);
    tamga_buf_init(&proof);
    tamga_buf_append_fmt(&proof, "v3.%s.%s", middle, signature_b64);
    tamga_string_free(middle);
    tamga_string_free(signature_b64);
    *out_proof = tamga_buf_detach_string(&proof, NULL);
    tamga_buf_free(&proof);
    return (*out_proof != NULL) ? TAMGA_OK : tamga_testing_oom("offline proof");
}
