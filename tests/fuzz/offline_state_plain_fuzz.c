/* The offline state record's plaintext reader, with the AES-GCM tag taken out of the
 * way: behind it the shape rules are reachable only by a record that authenticated, so
 * the sealed harness (offline_state_fuzz.c) never exercises them with hostile JSON.
 * The seeds (corpus/offline_state_plain/) are records the encoder produced. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "offline/state.h"
#include "tamga.h"
#include "tamga_mem.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TamgaOfflineState state;
    TamgaErrorCode code;

    tamga_offline_state_init(&state);
    code = tamga_offline_state_decode((const char *)data, size, &state);
    if (code == TAMGA_OK) {
        /* A record that decoded must encode and decode again to the same shape. */
        char *json = NULL;
        size_t json_len = 0u;
        TamgaOfflineState again;

        if (tamga_offline_state_encode(&state, &json, &json_len) != TAMGA_OK) {
            abort();
        }
        tamga_offline_state_init(&again);
        if (tamga_offline_state_decode(json, json_len, &again) != TAMGA_OK ||
            again.receipt_count != state.receipt_count ||
            again.has_installed != state.has_installed || again.has_pending != state.has_pending ||
            again.high_water != state.high_water ||
            again.tombstone_count != state.tombstone_count) {
            abort();
        }
        tamga_offline_state_clear(&again);
        tamga_secure_free(json, json_len);
    } else if (code != TAMGA_ERR_STATE_TAMPERED && code != TAMGA_ERR_OUT_OF_MEMORY) {
        abort();
    }
    tamga_offline_state_clear(&state);
    return 0;
}
