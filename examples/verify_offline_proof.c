/**
 * verify_offline_proof.c
 *
 * Air-gapped proof verification: a `v3.` offline proof, issued by the server
 * and carried to a machine with no network, checked with
 * tamga_offline_proof_v3_verify() against the account's ML-DSA-87 public key
 * (the base64 `publicKey` from GET /signing-keys, read from a file).
 *
 * The proof is signed under the context `tamga/offline-proof/v3`, so no other
 * Tamga signature verifies as one. Every expected id is compared with the
 * signed payload, the dataset must match byte for byte (put a fresh nonce of
 * your own in it, so an old proof cannot be replayed), and a maximum age is
 * required.
 *
 * Usage: verify_offline_proof <proof-string> <public-key-file> <account-id>
 *                             <machine-id> <fingerprint> <dataset-json> [max-age-seconds]
 */
#include <stdio.h>
#include <stdlib.h>

#include "example_io.h"
#include "tamga.h"

int main(int argc, char **argv) {
    if (argc < 7) {
        fprintf(stderr,
                "usage: %s <proof-string> <public-key-file> <account-id> <machine-id> "
                "<fingerprint> <dataset-json> [max-age-seconds]\n",
                argv[0]);
        return 1;
    }

    TamgaSigningKeySet *keys = key_set_from_file(argv[2]);
    if (keys == NULL) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_offline_proof: %s is not an ML-DSA-87 public key: %s\n", argv[2],
                err ? err : "(unreadable)");
        return 1;
    }

    TamgaProofOptions options;
    tamga_proof_options_init(&options);
    options.expected_account_id = argv[3];
    options.expected_machine_id = argv[4];
    options.expected_fingerprint = argv[5];
    options.expected_dataset_json = argv[6];
    options.max_age_seconds = (argc >= 8) ? strtoll(argv[7], NULL, 10) : 300;
    /* options.now_unix = <a trusted time>;  zero is the system clock. */

    char *payload = NULL;
    TamgaErrorCode code = tamga_offline_proof_v3_verify(argv[1], keys, &options, &payload);
    tamga_signing_key_set_free(keys);

    if (code != TAMGA_OK) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "verify_offline_proof: refused (code=%d): %s\n", (int)code,
                err ? err : "(no detail)");
        return 1;
    }

    printf("proof valid. signed payload:\n%s\n", payload);
    tamga_string_free(payload);
    return 0;
}
