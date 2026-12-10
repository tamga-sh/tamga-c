/**
 * verify_machine.c
 *
 * Same shape as verify_license.c, for machine files. The key is the account's
 * ML-DSA-87 public key (the base64 `publicKey` from GET /signing-keys) read
 * from a file; the scheme is the licence's `scheme`, which is ML-DSA-87 or
 * unset -- every other value is refused by name.
 *
 * The fingerprint is what binds the file to this machine: without one, a
 * machine file copied from another machine of the same licence verifies too.
 *
 * Usage: verify_machine <path-to-machine-file> <public-key-file> [license-key] [fingerprint]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "example_io.h"
#include "tamga.h"

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <path-to-machine-file> <public-key-file> [license-key] [fingerprint]\n",
                argv[0]);
        return 1;
    }

    size_t size = 0u;
    char *pem = read_file(argv[1], &size);
    if (pem == NULL) {
        fprintf(stderr, "verify_machine: failed to read %s\n", argv[1]);
        return 1;
    }
    TamgaSigningKeySet *keys = key_set_from_file(argv[2]);
    if (keys == NULL) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_machine: %s is not an ML-DSA-87 public key: %s\n", argv[2],
                err ? err : "(unreadable)");
        free(pem);
        return 1;
    }

    const char *license_key = argc >= 4 ? argv[3] : NULL;
    const char *fingerprint = argc >= 5 ? argv[4] : NULL;

    TamgaVerifyOptions options;
    tamga_verify_options_init(&options);
    /* options.now_unix = <a trusted time>;  zero is the system clock. */

    TamgaMachineFile *handle = NULL;
    TamgaErrorCode code =
        tamga_machine_file_verify_ex(pem, (uintptr_t)size, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN,
                                     NULL, 0u, keys, license_key, fingerprint, &options, &handle);
    free(pem);
    tamga_signing_key_set_free(keys);

    if (code != TAMGA_OK) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_machine: verification failed (code=%d): %s\n", (int)code,
                err ? err : "(no detail)");
        tamga_machine_file_free(handle); /* an EXPIRED file still comes back */
        return 1;
    }

    char *json = NULL;
    uintptr_t json_len = 0;
    code = tamga_machine_file_get_json(handle, &json, &json_len);
    tamga_machine_file_free(handle);
    if (code != TAMGA_OK) {
        fprintf(stderr, "verify_machine: get_json failed (code=%d)\n", (int)code);
        return 1;
    }

    printf("%s\n", json);
    tamga_string_free(json);
    return 0;
}
