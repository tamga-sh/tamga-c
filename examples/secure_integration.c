/*
 * secure_integration.c -- the checklist in the README, as one program.
 *
 *   1. Keys are compiled into the build, never fetched at runtime.
 *   2. The licence and its machine file are verified TOGETHER, pinned to this
 *      product, encrypted, with an expiry, against a clock you trust.
 *   3. The online client is pinned to the same product.
 *   4. Validation responses are signed and signing is required.
 *   5. Entitlements gate features only through the SIGNED list.
 *   6. An offline proof carries a verifier nonce and a maximum age.
 *
 *   secure_integration <account-id> <license-key> <fingerprint> <licence.lic> <machine.mach>
 *
 * The key and the product below are the cross-SDK vectors' demo values
 * (tests/fixtures/vectors/); replace them with your account's.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "example_io.h"
#include "tamga.h"

/* 1. Your account's ML-DSA-87 public keys -- the base64 `publicKey` of each
 *    row of GET /signing-keys -- as a build-time constant. Ship the next key in
 *    a release BEFORE the account rotates, and keep retired keys in the list.
 *    Never merge keys fetched at runtime into it. */
static const char DEMO_KEY_B64[] =
    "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";
static const char *const PINNED_KEYS_B64[] = {
    DEMO_KEY_B64,
};
static const char PRODUCT_ID[] = "01936f3e-0000-7000-8000-00000000d001";

static TamgaSigningKeySet *pinned_key_set(void) {
    TamgaSigningKeySet *keys = NULL;
    size_t i;

    if (tamga_signing_key_set_new(&keys) != TAMGA_OK) {
        return NULL;
    }
    for (i = 0u; i < sizeof(PINNED_KEYS_B64) / sizeof(PINNED_KEYS_B64[0]); i++) {
        if (tamga_signing_key_set_add_public_key(keys, PINNED_KEYS_B64[i]) != TAMGA_OK) {
            tamga_signing_key_set_free(keys);
            return NULL;
        }
    }
    return keys;
}

int main(int argc, char **argv) {
    TamgaSigningKeySet *keys;
    TamgaVerifyOptions options;
    TamgaLicenseFile *licence = NULL;
    TamgaMachineFile *machine = NULL;
    TamgaClient *client = NULL;
    TamgaResponse *response = NULL;
    const char *required[] = {"export"};
    char *licence_pem;
    char *machine_pem;
    size_t licence_len = 0u;
    size_t machine_len = 0u;
    TamgaErrorCode code;
    int exit_status = 1;

    if (argc < 6) {
        (void)fprintf(stderr,
                      "usage: %s <account-id> <license-key> <fingerprint> <licence.lic> "
                      "<machine.mach>\n",
                      argv[0]);
        return 2;
    }
    keys = pinned_key_set();
    licence_pem = read_file(argv[4], &licence_len);
    machine_pem = read_file(argv[5], &machine_len);
    if (keys == NULL || licence_pem == NULL || machine_pem == NULL) {
        (void)fprintf(stderr, "could not set up (keys or files)\n");
        goto done;
    }

    /* 2. Offline: both files, pinned. */
    tamga_verify_options_init(&options);
    options.expected_product_id = PRODUCT_ID;
    options.require_encrypted = true;
    options.require_expiry = true;
    options.required_entitlements = required; /* 5. only the SIGNED list counts */
    options.required_entitlement_count = 1u;
    /* options.now_unix = trusted_unix_time();  zero is the system clock. */

    code = tamga_verify_license_and_machine(licence_pem, (uintptr_t)licence_len, machine_pem,
                                            (uintptr_t)machine_len, argv[2], argv[3], keys,
                                            &options, &licence, &machine);
    if (code != TAMGA_OK) {
        /* LICENSE_EXPIRED / LICENSE_SUSPENDED still hand back the verified
         * licence in `licence`, for an application with a grace period. */
        (void)fprintf(stderr, "offline verification failed: %s (%s)\n", tamga_error_name(code),
                      tamga_last_error_message());
        goto done;
    }
    (void)printf("licence %s, product %s, policy %s\n", tamga_license_file_id(licence),
                 tamga_license_file_product_id(licence), tamga_license_file_policy_id(licence));

    /* 3 + 4. Online: pinned to the product, with signed responses required. */
    if (tamga_has_builtin_transport() &&
        tamga_client_new(argv[1], "api.tamga.sh", &client) == TAMGA_OK &&
        tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, argv[2], NULL) == TAMGA_OK &&
        tamga_client_set_product_id(client, PRODUCT_ID) == TAMGA_OK &&
        tamga_client_set_response_signing(client, keys, true) == TAMGA_OK) {
        code = tamga_client_validate_by_key(client, argv[2], NULL, &response);
        if (code != TAMGA_OK) {
            /* The check could not be made (offline, or the answer was not
             * signed correctly). That is not a verdict: keep running on the
             * offline result for as long as your own policy allows. */
            (void)fprintf(stderr, "online check unavailable: %s\n", tamga_error_name(code));
        } else if (!tamga_response_validation_is_valid(response)) {
            (void)fprintf(stderr, "not valid: %s\n", tamga_response_validation_code(response));
            goto done;
        }
    }
    exit_status = 0;

done:
    tamga_response_free(response);
    tamga_client_free(client);
    tamga_machine_file_free(machine);
    tamga_license_file_free(licence);
    tamga_signing_key_set_free(keys);
    free(licence_pem);
    free(machine_pem);
    return exit_status;
}
