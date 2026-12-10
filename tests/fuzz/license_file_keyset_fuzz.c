/* The verify-first key-set path: tamga_key_set_find_verifier() tries every
 * held key against the signature before a byte of `enc` is decoded (see
 * checkout/key_set.h), a different code path from the single-key one
 * license_file_fuzz.c drives. The set holds the key that signs the seeds under
 * corpus/license_file_keyset/ and a second, unrelated one, so the loop runs
 * more than once and a seed still verifies on the first run. */
#include <stdbool.h>
#include <stdint.h>

#include "checkout/license_file.h"
#include "fuzz_keys.h"
#include "tamga.h"
#include "util/json.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static TamgaSigningKeySet *keys;
    static bool attempted;
    TamgaJson *resource = NULL;

    if (!attempted) {
        attempted = true;
        keys = fuzz_key_set_of(FUZZ_HARDENING_OTHER_KEY_B64, FUZZ_HARDENING_KEY_B64);
    }
    if (keys == NULL) {
        return 0;
    }
    if (tamga_license_file_verify_at_with_key_set((const char *)data, size, keys,
                                                  "HARDENING-LICENSE-KEY-0001", 1764464400,
                                                  &resource, NULL) == TAMGA_OK) {
        tamga_json_free(resource);
    }
    return 0;
}
