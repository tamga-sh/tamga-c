/* tamga_offline_proof_v2_verify(): the base64url shape, the signature over the
 * middle segment, the payload parse and the comparison chain. The seeds are the
 * golden vectors' proofs (corpus/proof_v2/), signed by the same key as the key
 * set below, so the fuzzer starts on the success path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static const char FIXTURE_KEY_B64[] = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=";

static TamgaSigningKeySet *fuzz_key_set(void) {
    static TamgaSigningKeySet *set;
    static bool attempted;

    if (!attempted) {
        attempted = true;
        if (tamga_signing_key_set_new(&set) == TAMGA_OK &&
            tamga_signing_key_set_add_public_key(set, FIXTURE_KEY_B64) != TAMGA_OK) {
            tamga_signing_key_set_free(set);
            set = NULL;
        }
    }
    return set;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TamgaSigningKeySet *keys = fuzz_key_set();
    TamgaProofV2Options options;
    char *proof;
    char *payload = NULL;

    if (keys == NULL || size == 0u) {
        return 0;
    }
    /* The API takes a C string; the input is not NUL-terminated. */
    proof = (char *)malloc(size + 1u);
    if (proof == NULL) {
        return 0;
    }
    memcpy(proof, data, size);
    proof[size] = '\0';

    tamga_proof_v2_options_init(&options);
    options.expected_account_id = "01936f3e-0000-7000-8000-00000000a001";
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e001";
    options.expected_fingerprint =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    options.expected_dataset_json = "{\"nonce\":\"verifier-nonce-123\"}";
    options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
    options.now_unix = 1764464400;
    if (tamga_offline_proof_v2_verify(proof, keys, &options, &payload) == TAMGA_OK) {
        tamga_string_free(payload);
    }
    free(proof);
    return 0;
}
