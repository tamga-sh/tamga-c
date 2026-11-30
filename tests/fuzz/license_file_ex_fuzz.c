/* tamga_license_file_verify_ex(): the options-taking entry point, which adds
 * the shape, key-compare, time, product/policy, state and entitlement checks
 * on top of the verify-first path license_file_keyset_fuzz.c already drives.
 * The key set holds the key that signs the seeds under
 * corpus/license_file_ex/ (the golden-vector key), so the seeds verify and the
 * fuzzer works on the checks that only run AFTER a signature has passed. The
 * first input bytes also choose which options are on, so one corpus exercises
 * every branch of the check chain. */
#include <stdbool.h>
#include <stdint.h>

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
    static const char *const policies[] = {"01936f3e-0000-7000-8000-00000000c001"};
    static const char *const entitlements[] = {"alpha"};
    TamgaSigningKeySet *keys = fuzz_key_set();
    TamgaVerifyOptions options;
    TamgaLicenseFile *handle = NULL;
    uint8_t flags;

    if (keys == NULL || size < 2u) {
        return 0;
    }
    flags = data[0];
    tamga_verify_options_init(&options);
    options.now_unix = 1764464400;
    options.require_encrypted = (flags & 0x01u) != 0u;
    options.require_expiry = (flags & 0x02u) != 0u;
    options.skip_license_state = (flags & 0x04u) != 0u;
    options.expected_product_id =
        ((flags & 0x08u) != 0u) ? "01936f3e-0000-7000-8000-00000000d001" : NULL;
    if ((flags & 0x10u) != 0u) {
        options.expected_policy_ids = policies;
        options.expected_policy_id_count = 1u;
    }
    if ((flags & 0x20u) != 0u) {
        options.required_entitlements = entitlements;
        options.required_entitlement_count = 1u;
    }
    (void)tamga_license_file_verify_ex(
        (const char *)&data[1], size - 1u, NULL, keys,
        ((flags & 0x40u) != 0u) ? "HARDENING-LICENSE-KEY-0001" : "another-key", &options, &handle);
    /* Whatever the verdict, a handle is either NULL or fully formed: reading
     * through it is what proves the payload stayed intact. */
    if (handle != NULL) {
        (void)tamga_license_file_product_id(handle);
        (void)tamga_license_file_entitlement_count(handle);
        tamga_license_file_free(handle);
    }
    return 0;
}
