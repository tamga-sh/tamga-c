/* The machine-file path through a single raw key: the envelope, the pinned
 * alg, the ML-DSA-87 signature under the machine-file context, decryption and
 * the signed claims. It runs once with the ML-DSA-87 scheme and once with no
 * scheme stated, the two a caller may pass; every retired scheme is refused by
 * name before a byte of `data` is read, so fuzzing them reaches nothing. */
#include <stdbool.h>
#include <stdint.h>

#include "crypto/ml_dsa.h"
#include "fuzz_keys.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint32_t schemes[] = {(uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN,
                                       (uint32_t)TAMGA_SCHEME_NONE};
    static unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
    static bool loaded;
    size_t i;

    if (!loaded) {
        if (tamga_ml_dsa_decode_public_key(FUZZ_SERVER_MACHINE_KEY_B64,
                                           sizeof(FUZZ_SERVER_MACHINE_KEY_B64) - 1u,
                                           spki) != TAMGA_OK) {
            return 0;
        }
        loaded = true;
    }
    for (i = 0u; i < (sizeof(schemes) / sizeof(schemes[0])); i++) {
        TamgaMachineFile *machine = NULL;
        TamgaVerifyOptions options;

        /* The server seeds' own `iat`, so an input that verifies does so on
         * every run rather than until the wall clock passes its exp. */
        tamga_verify_options_init(&options);
        options.now_unix = 1796083200;
        (void)tamga_machine_file_verify_ex(
            (const char *)data, (uintptr_t)size, schemes[i], spki, (uintptr_t)sizeof(spki), NULL,
            "TAMGA-FIXTURE-LICENSE-KEY-0001", "fixture-fingerprint-a1b2c3", &options, &machine);
        tamga_machine_file_free(machine);
    }
    return 0;
}
