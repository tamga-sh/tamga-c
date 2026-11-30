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
 * The key and the product below are the golden-vector demo values; replace
 * them with your account's.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tamga.h"

/* 1. Your account's Ed25519 public keys, as a build-time constant. Ship the
 *    next key in a release BEFORE the account rotates, and keep retired keys
 *    in the list. Never merge keys fetched from GET /signing-keys into it. */
static const char *const PINNED_KEYS_B64[] = {
    "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=",
};
static const char PRODUCT_ID[] = "01936f3e-0000-7000-8000-00000000d001";

static char *read_file(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    char *data;
    long size;

    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    data = (char *)malloc((size_t)size + 1u);
    if (data == NULL || fread(data, 1u, (size_t)size, file) != (size_t)size) {
        free(data);
        (void)fclose(file);
        return NULL;
    }
    (void)fclose(file);
    data[size] = '\0';
    *out_len = (size_t)size;
    return data;
}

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
