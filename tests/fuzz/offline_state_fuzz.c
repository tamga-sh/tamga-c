/* Opening the sealed offline state record: the envelope, the AES-256-GCM tag
 * under the key derived from the identity, and the plaintext shape rules. The
 * seeds (corpus/offline_state/) were sealed under the identity below, so the
 * fuzzer starts on the success path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "offline/state.h"
#include "tamga.h"
#include "tamga_mem.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static TamgaOfflineSealer sealer;
    static bool attempted;
    static bool ready;
    TamgaOfflineState state;

    if (!attempted) {
        attempted = true;
        ready = tamga_offline_sealer_init(
                    &sealer, "TAMGA-VECTOR-KEY-0001", "01936f3e-0000-7000-8000-00000000a001",
                    "01936f3e-0000-7000-8000-00000000d001",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == TAMGA_OK;
    }
    if (!ready) {
        return 0;
    }
    tamga_offline_state_init(&state);
    if (tamga_offline_unseal(&sealer, data, size, &state) == TAMGA_OK) {
        /* A record that opened must seal and open again to the same shape. */
        unsigned char *sealed = NULL;
        size_t sealed_len = 0u;
        TamgaOfflineState again;

        if (tamga_offline_seal(&sealer, &state, &sealed, &sealed_len) != TAMGA_OK) {
            abort();
        }
        tamga_offline_state_init(&again);
        if (tamga_offline_unseal(&sealer, sealed, sealed_len, &again) != TAMGA_OK ||
            again.receipt_count != state.receipt_count ||
            again.has_installed != state.has_installed) {
            abort();
        }
        tamga_offline_state_clear(&again);
        tamga_secure_free(sealed, sealed_len);
    }
    tamga_offline_state_clear(&state);
    return 0;
}
