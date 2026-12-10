/**
 * verify_license.c
 *
 * Minimal end-to-end example: read a `.lic` file from disk, verify it with
 * tamga_license_file_verify_ex, print the decoded LicenseResource JSON, then
 * free the handle.
 *
 * The key is the account's ML-DSA-87 public key as the server publishes it:
 * the base64 SubjectPublicKeyInfo from `publicKey` on GET /signing-keys
 * (about 3.5 KB of text), read here from a file. A real application compiles
 * it into its build instead -- see secure_integration.c.
 *
 * A valid signature is not enough. An account has one signing key for every
 * product it sells, so a licence file of another product verifies here too
 * unless the application says which product it is -- which is what
 * expected_product_id is for. The options below also refuse a plain file and a
 * file that never expires, and the licence's own signed suspension or expiry
 * is enforced by default.
 *
 * Usage: verify_license <path-to-.lic-file> <public-key-file> <product-id> [license-key]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "example_io.h"
#include "tamga.h"

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
                "usage: %s <path-to-.lic-file> <public-key-file> <product-id> [license-key]\n",
                argv[0]);
        return 1;
    }

    size_t size = 0u;
    char *pem = read_file(argv[1], &size);
    if (pem == NULL) {
        fprintf(stderr, "verify_license: failed to read %s\n", argv[1]);
        return 1;
    }
    TamgaSigningKeySet *keys = key_set_from_file(argv[2]);
    if (keys == NULL) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_license: %s is not an ML-DSA-87 public key: %s\n", argv[2],
                err ? err : "(unreadable)");
        free(pem);
        return 1;
    }

    const char *license_key = argc >= 5 ? argv[4] : NULL;

    TamgaVerifyOptions options;
    tamga_verify_options_init(&options);
    options.expected_product_id = argv[3];
    options.require_encrypted = true;
    options.require_expiry = true;
    /* options.now_unix = <a trusted time>;  zero is the system clock, which the
       user of an installed application controls. */

    TamgaLicenseFile *handle = NULL;
    TamgaErrorCode code = tamga_license_file_verify_ex(pem, (uintptr_t)size, NULL, keys,
                                                       license_key, &options, &handle);
    free(pem);
    tamga_signing_key_set_free(keys);

    if (code == TAMGA_ERR_LICENSE_EXPIRED || code == TAMGA_ERR_LICENSE_SUSPENDED ||
        code == TAMGA_ERR_EXPIRED) {
        /* Authentic, but not usable as-is. The verified file still comes back:
           an application with a grace period can keep reading its signed limits. */
        fprintf(stderr, "verify_license: %s\n", tamga_last_error_message());
        tamga_license_file_free(handle);
        return 1;
    }
    if (code != TAMGA_OK) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_license: verification failed (code=%d): %s\n", (int)code,
                err ? err : "(no detail)");
        return 1;
    }

    char *json = NULL;
    uintptr_t json_len = 0;
    code = tamga_license_file_get_json(handle, &json, &json_len);
    tamga_license_file_free(handle);
    if (code != TAMGA_OK) {
        fprintf(stderr, "verify_license: get_json failed (code=%d)\n", (int)code);
        return 1;
    }

    printf("%s\n", json);
    tamga_string_free(json);
    return 0;
}
