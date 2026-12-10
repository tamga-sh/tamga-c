/* tamga_offline_proof_v3_verify(): the `v3.` shape, base64url, the ML-DSA-87
 * signature under the offline-proof context, the payload parse and the
 * comparison chain. The seeds are the hardening proofs (corpus/proof_v3/),
 * signed by the key in the set below, so the fuzzer starts on the success
 * path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_keys.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static TamgaSigningKeySet *keys;
    static bool attempted;
    TamgaProofOptions options;
    char *proof;
    char *payload = NULL;

    if (!attempted) {
        attempted = true;
        keys = fuzz_key_set_of(FUZZ_HARDENING_KEY_B64, FUZZ_HARDENING_OTHER_KEY_B64);
    }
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

    tamga_proof_options_init(&options);
    options.expected_account_id = "01936f3e-0000-7000-8000-00000000a001";
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e001";
    options.expected_fingerprint =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    options.expected_license_id = "01936f3e-0000-7000-8000-00000000b001";
    options.expected_product_id = "01936f3e-0000-7000-8000-00000000d001";
    options.expected_dataset_json = "{\"nonce\":\"verifier-nonce-123\"}";
    options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
    options.now_unix = 1764464400;
    if (tamga_offline_proof_v3_verify(proof, keys, &options, &payload) == TAMGA_OK) {
        tamga_string_free(payload);
    }
    free(proof);
    return 0;
}
