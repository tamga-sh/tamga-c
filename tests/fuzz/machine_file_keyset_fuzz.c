/* The verify-first key-set path for machine files. The set holds the key that
 * signs the seeds under corpus/machine_file_keyset/ (the server fixtures,
 * tests/fixtures/server-machine-files/) and a second, unrelated key -- what an
 * account would sign with after a rotation -- so tamga_key_set_find_verifier()
 * loops more than once and a seed still verifies on the first run. */
#include <stdbool.h>
#include <stdint.h>

#include "fuzz_keys.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static TamgaSigningKeySet *keys;
    static bool attempted;
    TamgaMachineFile *machine = NULL;
    TamgaVerifyOptions options;

    if (!attempted) {
        attempted = true;
        keys = fuzz_key_set_of(FUZZ_SERVER_MACHINE_KEY_B64, FUZZ_HARDENING_OTHER_KEY_B64);
    }
    if (keys == NULL) {
        return 0;
    }
    /* A fixed clock -- the seeds' own `iat` -- so an input that verifies must
     * do so on every run. */
    tamga_verify_options_init(&options);
    options.now_unix = 1796083200;
    (void)tamga_machine_file_verify_ex(
        (const char *)data, (uintptr_t)size, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, NULL, 0u, keys,
        "TAMGA-FIXTURE-LICENSE-KEY-0001", "fixture-fingerprint-a1b2c3", &options, &machine);
    tamga_machine_file_free(machine);
    return 0;
}
