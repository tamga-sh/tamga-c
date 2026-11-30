/**
 * verify_license.c
 *
 * Minimal end-to-end example: read a `.lic` file from disk, verify it with
 * tamga_license_file_verify_ex, print the decoded LicenseResource JSON, then
 * free the handle.
 *
 * A valid signature is not enough. An account has one signing key for every
 * product it sells, so a licence file of another product verifies here too
 * unless the application says which product it is -- which is what
 * expected_product_id is for. The options below also refuse a plain file and a
 * file that never expires, and the licence's own signed suspension or expiry
 * is enforced by default.
 *
 * Usage: verify_license <path-to-.lic-file> <ed25519-pubkey-hex> <product-id> [license-key]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tamga.h"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) {
            return -1;
        }
        out[i] = (uint8_t)byte;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
                "usage: %s <path-to-.lic-file> <ed25519-pubkey-hex> <product-id> [license-key]\n",
                argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        fprintf(stderr, "verify_license: failed to open %s\n", argv[1]);
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 0) {
        fprintf(stderr, "verify_license: failed to determine file size\n");
        fclose(f);
        return 1;
    }
    char *pem = malloc((size_t)size);
    if (!pem || fread(pem, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "verify_license: failed to read %s\n", argv[1]);
        fclose(f);
        free(pem);
        return 1;
    }
    fclose(f);

    uint8_t pubkey[32];
    if (hex_to_bytes(argv[2], pubkey, sizeof(pubkey)) != 0) {
        fprintf(stderr, "verify_license: pubkey must be exactly 64 hex characters (32 bytes)\n");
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
    TamgaErrorCode code = tamga_license_file_verify_ex(pem, (uintptr_t)size, pubkey, NULL,
                                                       license_key, &options, &handle);
    free(pem);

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
