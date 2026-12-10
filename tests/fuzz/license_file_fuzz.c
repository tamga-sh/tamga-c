/* The whole licence-file path on arbitrary bytes: envelope, certificate JSON,
 * the pinned alg, the ML-DSA-87 signature under the licence-file context,
 * decryption and claim parsing. The key is the one that signs the hardening
 * seeds, so a seed verifies and the fuzzer also reaches the payload parse. */
#include <stdbool.h>
#include <stdint.h>

#include "checkout/license_file.h"
#include "crypto/ml_dsa.h"
#include "fuzz_keys.h"
#include "util/json.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
    static bool loaded;
    TamgaJson *resource = NULL;

    if (!loaded) {
        if (tamga_ml_dsa_decode_public_key(FUZZ_HARDENING_KEY_B64,
                                           sizeof(FUZZ_HARDENING_KEY_B64) - 1u, spki) != TAMGA_OK) {
            return 0;
        }
        loaded = true;
    }
    /* A fixed clock inside the hardening seeds' validity, so an input that
     * verifies does so on every run. */
    if (tamga_license_file_verify_at((const char *)data, size, spki, sizeof(spki),
                                     "HARDENING-LICENSE-KEY-0001", 1764464400, &resource,
                                     NULL) == TAMGA_OK) {
        tamga_json_free(resource);
    }
    return 0;
}
