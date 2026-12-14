/*
 * tamga_testing.h -- a TEST-ONLY ML-DSA-87 signer and builders for the signed
 * artefacts the Tamga server issues.
 *
 * ⚠️ FOR TESTS ONLY. This library holds private keys and produces signatures,
 * which libtamga deliberately never does. Do not link it into a shipped build,
 * do not embed the public key of a key made here in anything you ship (it would
 * make every file a test can forge verify in production), and do not use it
 * with real licence keys or customer data. It is built only when the project is
 * configured with -DTAMGA_ENABLE_TEST_SIGNER=ON (default OFF), and it is a
 * separate library: libtamga itself stays verify-only whatever this option says.
 *
 * What it is for: since ML-DSA-87 every Tamga signature carries a FIPS 204
 * context string, so an application's test suite can no longer sign a throwaway
 * licence file with whatever key it likes. This header makes a throwaway key
 * and builds the licence files, machine files, offline proofs and signed
 * validation responses in exactly the format the server sends, so the
 * application's own tests can feed them to the public verifiers in tamga.h
 * (tamga_license_file_verify_ex(), tamga_machine_file_verify_ex(),
 * tamga_offline_proof_v3_verify(), tamga_client_set_response_signing(), ...)
 * under the key set of its choosing.
 *
 * Linking: libtamga_testing is a STATIC library that depends on the static
 * libtamga. Link `tamga::tamga_testing` in the test executable INSTEAD of
 * `tamga::tamga`, not alongside it: two copies of the library in one process
 * (this static one and a shared one) would each keep their own last-error slot.
 *
 * Every function returns a TamgaErrorCode and details a failure through
 * tamga_last_error_message(). Strings handed back through `char **` are owned
 * by the caller and released with tamga_string_free().
 */
#ifndef TAMGA_TESTING_H
#define TAMGA_TESTING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tamga.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- keys ------------------------------------------------------------------ */

/** The seed of a deterministic key: FIPS 204's xi, 32 bytes. */
#define TAMGA_TESTING_SEED_BYTES 32u

/** Room for a key id: 16 lower-case hex characters and a terminator. */
#define TAMGA_TESTING_KEY_ID_SIZE 17u

/**
 * A throwaway ML-DSA-87 key pair. Opaque; the private half never leaves it, and
 * is zeroised when the key is freed. There is no way to import a private key.
 */
typedef struct TamgaTestingKey TamgaTestingKey;

/** The signed formats, each with its own FIPS 204 context string. */
typedef enum TamgaTestingContext {
    /** `tamga/license-file/v1`. */
    TAMGA_TESTING_CONTEXT_LICENSE_FILE = 0,
    /** `tamga/machine-file/v1`. */
    TAMGA_TESTING_CONTEXT_MACHINE_FILE = 1,
    /** `tamga/offline-proof/v3`. */
    TAMGA_TESTING_CONTEXT_OFFLINE_PROOF = 2,
    /** `tamga/validation-response/v1`. */
    TAMGA_TESTING_CONTEXT_VALIDATION_RESPONSE = 3,
    /** `tamga/offline-bundle/v1`. */
    TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE = 4
} TamgaTestingContext;

/** A fresh key pair from the operating system's CSPRNG. */
TamgaErrorCode tamga_testing_key_generate(TamgaTestingKey **out_key);

/**
 * The key pair for `seed` (FIPS 204 ML-DSA.KeyGen_internal), for fixtures that
 * must be reproducible. The same seed always gives the same key; signatures
 * stay randomised (hedged), so two signatures of one message differ.
 */
TamgaErrorCode tamga_testing_key_from_seed(const unsigned char seed[TAMGA_TESTING_SEED_BYTES],
                                           TamgaTestingKey **out_key);

/** Zeroises the private key and releases it. NULL-safe. */
void tamga_testing_key_free(TamgaTestingKey *key);

/**
 * The public key as a SubjectPublicKeyInfo DER, TAMGA_ML_DSA_87_PUBLIC_KEY_LEN
 * (2614) bytes, borrowed from `key`. NULL for a NULL key.
 */
const unsigned char *tamga_testing_key_public_spki(const TamgaTestingKey *key, size_t *out_len);

/**
 * The public key as standard padded base64 of its SPKI DER, the encoding the
 * server publishes and tamga_signing_key_set_add_public_key() takes.
 */
TamgaErrorCode tamga_testing_key_public_base64(const TamgaTestingKey *key, char **out_base64);

/** The key id, hex(SHA-384(SPKI)[0..8]): TAMGA_TESTING_KEY_ID_SIZE bytes. */
TamgaErrorCode tamga_testing_key_id(const TamgaTestingKey *key,
                                    char out_key_id[TAMGA_TESTING_KEY_ID_SIZE]);

/**
 * Signs `message` (pure ML-DSA-87) under the context string of `context`.
 * `out_signature` takes TAMGA_ML_DSA_87_SIGNATURE_LEN (4627) bytes.
 */
TamgaErrorCode tamga_testing_sign(const TamgaTestingKey *key, TamgaTestingContext context,
                                  const unsigned char *message, size_t message_len,
                                  unsigned char out_signature[TAMGA_ML_DSA_87_SIGNATURE_LEN]);

/**
 * As tamga_testing_sign() with an arbitrary FIPS 204 context of at most 255
 * bytes (empty allowed). FOR NEGATIVE TESTS ONLY: it signs what no Tamga
 * format is signed under, so that a test can show a verifier refuses it.
 */
TamgaErrorCode
tamga_testing_sign_with_raw_context(const TamgaTestingKey *key, const unsigned char *context,
                                    size_t context_len, const unsigned char *message,
                                    size_t message_len,
                                    unsigned char out_signature[TAMGA_ML_DSA_87_SIGNATURE_LEN]);

/* --- key sets --------------------------------------------------------------- */

/** Adds the public half of `key` to a key set, as a pinned key (always live). */
TamgaErrorCode tamga_testing_key_set_add(TamgaSigningKeySet *set, const TamgaTestingKey *key);

/** One row of a fake `GET /signing-keys` answer. */
typedef struct TamgaTestingKeyEntry {
    const TamgaTestingKey *key;
    /** A retired key still verifies files and proofs, never a signed response. */
    bool retired;
} TamgaTestingKeyEntry;

/**
 * A `GET /signing-keys` document (JSON:API, the server's shape) for `entries`,
 * for tamga_signing_key_set_add_json(): the active key and any retired ones, to
 * test a rotation. Each resource id is the key's own kid.
 */
TamgaErrorCode tamga_testing_signing_keys_json(const TamgaTestingKeyEntry *entries, size_t count,
                                               char **out_json);

/* --- defaults used by the payload helpers -----------------------------------
 * The same ids and key the conformance vectors use, so a fixture written here
 * and one from tests/fixtures/vectors read alike. */
#define TAMGA_TESTING_DEFAULT_ACCOUNT_ID "01936f3e-0000-7000-8000-00000000a001"
#define TAMGA_TESTING_DEFAULT_LICENSE_ID "01936f3e-0000-7000-8000-00000000b001"
#define TAMGA_TESTING_DEFAULT_POLICY_ID "01936f3e-0000-7000-8000-00000000c001"
#define TAMGA_TESTING_DEFAULT_PRODUCT_ID "01936f3e-0000-7000-8000-00000000d001"
#define TAMGA_TESTING_DEFAULT_MACHINE_ID "01936f3e-0000-7000-8000-00000000e001"
#define TAMGA_TESTING_DEFAULT_LICENSE_KEY "TAMGA-TESTING-LICENSE-KEY-0001"
#define TAMGA_TESTING_DEFAULT_FINGERPRINT                                                          \
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
/** A licence expiry far enough away that a test never trips over it. */
#define TAMGA_TESTING_DEFAULT_LICENSE_EXPIRY "2099-01-01T00:00:00Z"
/** meta.exp is meta.iat plus this, 30 days, unless the spec says otherwise. */
#define TAMGA_TESTING_DEFAULT_FILE_TTL_SECONDS ((int64_t)30 * 24 * 3600)

/* --- licence files ----------------------------------------------------------- */

/**
 * The signed payload of a licence file, field by field. Fill it with
 * tamga_testing_license_spec_init(), change what the test cares about, and pass
 * it to tamga_testing_license_payload(). Whatever the fields cannot express goes
 * in `overrides_json`.
 */
typedef struct TamgaTestingLicenseSpec {
    const char *license_id;
    const char *product_id;
    const char *policy_id;
    const char *license_key;
    const char *name;
    /** RFC 3339 licence expiry, or NULL for a licence that never expires. */
    const char *expiry;
    bool suspended;
    /** Entitlement codes; NULL with a count of 0 signs an empty list. */
    const char *const *entitlements;
    size_t entitlement_count;
    /** meta.iat, Unix seconds. _init sets the current time. */
    int64_t issued_at;
    /** meta.exp = issued_at + this; 0 or less signs no exp (the file never expires). */
    int64_t file_ttl_seconds;
    /**
     * Optional JSON object merged over the finished payload, RFC 7396 style:
     * members replace, objects merge recursively, a null deletes the member.
     * Shaped like the payload itself: {"data":{"attributes":{"suspended":true}},
     * "meta":{"exp":null}}. NULL leaves the payload as built.
     */
    const char *overrides_json;
} TamgaTestingLicenseSpec;

void tamga_testing_license_spec_init(TamgaTestingLicenseSpec *spec);

/**
 * The licence-file payload JSON for `spec`, as the server signs it: a `data`
 * resource and a `meta` of iat, exp, jti and kid. `key` is optional and only
 * names the kid; pass NULL to sign none. Raw JSON of your own can skip this and
 * go straight to tamga_testing_license_file_plain()/_encrypted().
 */
TamgaErrorCode tamga_testing_license_payload(const TamgaTestingKey *key,
                                             const TamgaTestingLicenseSpec *spec,
                                             char **out_payload_json);

/**
 * A `-----BEGIN LICENSE FILE-----` certificate (alg `base64+ml-dsa-87`) signed by
 * `key` over `payload_json`, which is signed as given, byte for byte.
 */
TamgaErrorCode tamga_testing_license_file_plain(const TamgaTestingKey *key,
                                                const char *payload_json, char **out_pem);

/**
 * As tamga_testing_license_file_plain() with alg `aes-256-gcm+ml-dsa-87`: the
 * payload encrypted under the key derived from `license_key` the way the
 * verifier derives it.
 */
TamgaErrorCode tamga_testing_license_file_encrypted(const TamgaTestingKey *key,
                                                    const char *payload_json,
                                                    const char *license_key, char **out_pem);

/* --- machine files ----------------------------------------------------------- */

/** The signed payload of a machine file; see TamgaTestingLicenseSpec. */
typedef struct TamgaTestingMachineSpec {
    const char *machine_id;
    const char *license_id;
    const char *policy_id;
    const char *fingerprint;
    const char *hostname;
    const char *platform;
    const char *name;
    int64_t issued_at;
    int64_t file_ttl_seconds;
    /** Merged over the payload as in TamgaTestingLicenseSpec; NULL for none. */
    const char *overrides_json;
} TamgaTestingMachineSpec;

void tamga_testing_machine_spec_init(TamgaTestingMachineSpec *spec);

/** The machine-file payload JSON for `spec`; `key` is optional, as above. */
TamgaErrorCode tamga_testing_machine_payload(const TamgaTestingKey *key,
                                             const TamgaTestingMachineSpec *spec,
                                             char **out_payload_json);

/** A `-----BEGIN MACHINE FILE-----` certificate, alg `base64+ml-dsa-87`. */
TamgaErrorCode tamga_testing_machine_file_plain(const TamgaTestingKey *key,
                                                const char *payload_json, char **out_pem);

/**
 * As tamga_testing_machine_file_plain() with alg `aes-256-gcm+ml-dsa-87`: the
 * payload is encrypted under the key derived from `license_key` AND
 * `fingerprint`, and framed as the machine file frames it, "<nonce>.<ciphertext>".
 */
TamgaErrorCode tamga_testing_machine_file_encrypted(const TamgaTestingKey *key,
                                                    const char *payload_json,
                                                    const char *license_key,
                                                    const char *fingerprint, char **out_pem);

/* --- offline activation bundles ------------------------------------------------ */

/** The signed payload of a `.tamga` offline activation bundle (module 21). */
typedef struct TamgaTestingBundleSpec {
    /** "activate" or "renew". */
    const char *kind;
    /** The bundle id, both `data.id` and `meta.jti`. */
    const char *jti;
    const char *account_id;
    const char *product_id;
    const char *license_id;
    const char *machine_id;
    const char *fingerprint;
    /** The nonce and digest of the request this bundle answers. */
    const char *request_nonce;
    const char *request_digest;
    /** The two PEM files the bundle carries, from tamga_testing_license_file_encrypted()
     *  and tamga_testing_machine_file_encrypted(). */
    const char *license_file;
    const char *machine_file;
    /** meta.iat, Unix seconds. _init sets the current time. */
    int64_t issued_at;
    /** meta.exp, Unix seconds, or 0 to sign none. */
    int64_t expires_at;
    /** Merged over the payload as in TamgaTestingLicenseSpec; NULL for none. */
    const char *overrides_json;
} TamgaTestingBundleSpec;

void tamga_testing_bundle_spec_init(TamgaTestingBundleSpec *spec);

/** The bundle payload JSON for `spec`; `key` is optional and names the kid. */
TamgaErrorCode tamga_testing_bundle_payload(const TamgaTestingKey *key,
                                            const TamgaTestingBundleSpec *spec,
                                            char **out_payload_json);

/**
 * A `-----BEGIN TAMGA OFFLINE BUNDLE-----` certificate (alg `base64+ml-dsa-87`)
 * signed by `key` over `payload_json`, under the offline-bundle context.
 */
TamgaErrorCode tamga_testing_offline_bundle(const TamgaTestingKey *key, const char *payload_json,
                                            char **out_pem);

/* --- offline proofs ---------------------------------------------------------- */

/** The signed payload of a `v3.` offline proof. */
typedef struct TamgaTestingProofSpec {
    const char *account_id;
    const char *license_id;
    const char *policy_id;
    const char *product_id;
    const char *machine_id;
    const char *fingerprint;
    /** RFC 3339, or NULL for a licence that never expires. */
    const char *license_expiry;
    bool suspended;
    /** iat, Unix seconds. _init sets the current time. */
    int64_t issued_at;
    /** A JSON object the proof carries as its dataset; NULL signs `{}`. */
    const char *dataset_json;
    /** Merged over the payload as in TamgaTestingLicenseSpec; NULL for none. */
    const char *overrides_json;
} TamgaTestingProofSpec;

void tamga_testing_proof_spec_init(TamgaTestingProofSpec *spec);

/** The proof payload JSON for `spec`, in the server's field order; `key` names the kid. */
TamgaErrorCode tamga_testing_proof_payload(const TamgaTestingKey *key,
                                           const TamgaTestingProofSpec *spec,
                                           char **out_payload_json);

/** `v3.<base64url payload>.<base64url signature>` over `payload_json`, as given. */
TamgaErrorCode tamga_testing_offline_proof(const TamgaTestingKey *key, const char *payload_json,
                                           char **out_proof);

/* --- signed validation responses --------------------------------------------- */

/** The request a signed response answers, as the client sent it. */
typedef struct TamgaTestingSignedRequest {
    /** Upper case, "POST". */
    const char *method;
    /** The URL as sent; the signed path starts at its first "/v1/", without the query. */
    const char *url;
    /** The nonce from the request's Tamga-Accept-Signature header. */
    const char *nonce;
    /** The exact request body bytes, or NULL / 0 for a request with none. */
    const char *body;
    size_t body_len;
} TamgaTestingSignedRequest;

/**
 * Pulls the nonce out of a `Tamga-Accept-Signature` header value
 * (`algorithm="ml-dsa-87"; nonce="..."`) into `out`. TAMGA_ERR_INVALID_JSON when
 * the header carries none, TAMGA_ERR_LENGTH_INVALID when it does not fit.
 */
TamgaErrorCode tamga_testing_nonce_from_accept_signature(const char *header_value, char *out,
                                                         size_t out_size);

/**
 * The `{"meta":{"signed":{...}}}` envelope the server answers a signed
 * validation request with, for the inner `body` (the JSON the endpoint would
 * send unsigned) and the `request` it answers, under `key`. `status` is the
 * HTTP status the envelope is sent with. `created_unix` is the signature's
 * `created`: keep it within 60 seconds of the body's `meta.ts` (or quick-validate's
 * top-level `ts`), as the verifier requires.
 */
TamgaErrorCode tamga_testing_signed_response(const TamgaTestingKey *key, int status,
                                             const TamgaTestingSignedRequest *request,
                                             const char *body, size_t body_len,
                                             int64_t created_unix, char **out_envelope);

#ifdef __cplusplus
}
#endif

#endif /* TAMGA_TESTING_H */
