/* tamga_machine_file_verify_ex(), and the licence + machine pair above it.
 * Seeds under corpus/machine_file_ex/ are signed by the hardening key; the
 * first byte picks the options and whether the fingerprint matches. */
#include <stdbool.h>
#include <stdint.h>

#include "fuzz_keys.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static TamgaSigningKeySet *fuzz_key_set(void) {
    static TamgaSigningKeySet *set;
    static bool attempted;

    if (!attempted) {
        attempted = true;
        set = fuzz_key_set_of(FUZZ_HARDENING_KEY_B64, NULL);
    }
    return set;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *const policies[] = {"01936f3e-0000-7000-8000-00000000c001"};
    TamgaSigningKeySet *keys = fuzz_key_set();
    TamgaVerifyOptions options;
    TamgaMachineFile *handle = NULL;
    uint8_t flags;

    if (keys == NULL || size < 2u) {
        return 0;
    }
    flags = data[0];
    tamga_verify_options_init(&options);
    options.now_unix = 1764464400;
    options.require_encrypted = (flags & 0x01u) != 0u;
    options.require_expiry = (flags & 0x02u) != 0u;
    options.expected_license_id =
        ((flags & 0x04u) != 0u) ? "01936f3e-0000-7000-8000-00000000b001" : NULL;
    if ((flags & 0x08u) != 0u) {
        options.expected_policy_ids = policies;
        options.expected_policy_id_count = 1u;
    }
    (void)tamga_machine_file_verify_ex(
        (const char *)&data[1], size - 1u, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, NULL, 0u, keys,
        "HARDENING-LICENSE-KEY-0001", ((flags & 0x10u) != 0u) ? "fp-hardening-0001" : "fp-other",
        &options, &handle);
    if (handle != NULL) {
        (void)tamga_machine_file_license_id(handle);
        tamga_machine_file_free(handle);
    }
    return 0;
}
