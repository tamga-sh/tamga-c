/* The offline bundle reader: the PEM-like armour, the envelope, the ML-DSA-87
 * signature under the bundle context and the payload shape. The seeds are the
 * vector file's bundles (corpus/offline_bundle/), signed by the key in the set
 * below, so the fuzzer starts on the success path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_keys.h"
#include "offline/bundle.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static TamgaSigningKeySet *keys;
    static bool attempted;
    unsigned use;

    if (!attempted) {
        attempted = true;
        keys = fuzz_key_set_of(FUZZ_OFFLINE_BUNDLE_KEY_B64, FUZZ_OFFLINE_BUNDLE_OTHER_KEY_B64);
    }
    if (keys == NULL) {
        return 0;
    }
    for (use = 0u; use < 2u; use++) {
        TamgaOfflineBundle *bundle = NULL;
        TamgaErrorCode code = tamga_offline_bundle_open(
            (const char *)data, size, keys,
            (use == 0u) ? TAMGA_OFFLINE_KEYS_IMPORT : TAMGA_OFFLINE_KEYS_INSTALLED, &bundle);

        /* One answer for every failure, and nothing returned with it. */
        if ((code == TAMGA_OK) != (bundle != NULL)) {
            abort();
        }
        tamga_offline_bundle_free(bundle);
    }
    return 0;
}
