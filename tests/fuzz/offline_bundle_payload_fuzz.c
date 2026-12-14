/* The offline bundle's payload reader on its own: the JSON:API document the issuer
 * signs, read without the armour, the envelope or the signature in front of it. The
 * entry point exists only in the fuzz library (TAMGA_FUZZ_ENTRY). The seeds
 * (corpus/offline_bundle_payload/) are the payloads of the shared vectors. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "offline/bundle.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
TamgaErrorCode tamga_offline_bundle_read_payload_unsigned(const char *json, size_t len,
                                                          TamgaOfflineBundle **out);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TamgaOfflineBundle *bundle = NULL;
    TamgaErrorCode code =
        tamga_offline_bundle_read_payload_unsigned((const char *)data, size, &bundle);

    /* One answer for every failure, and nothing returned with it. */
    if ((code == TAMGA_OK) != (bundle != NULL)) {
        abort();
    }
    if (bundle != NULL) {
        /* What the reader accepted must satisfy the shape the activator relies on. */
        if (strlen(bundle->jti) != TAMGA_UUID_STRING_SIZE - 1u || bundle->iat < 0 ||
            bundle->kid == NULL || bundle->fingerprint == NULL || bundle->license_file == NULL ||
            bundle->machine_file == NULL || (bundle->has_exp && bundle->exp <= bundle->iat) ||
            strlen(bundle->request_nonce) != TAMGA_OFFLINE_NONCE_LEN ||
            strlen(bundle->request_digest) != TAMGA_OFFLINE_DIGEST_LEN) {
            abort();
        }
    }
    tamga_offline_bundle_free(bundle);
    return 0;
}
