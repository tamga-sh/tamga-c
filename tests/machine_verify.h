/*
 * machine_verify.h -- the one way the tests verify a machine file at a chosen
 * clock.
 *
 * It goes through the PUBLIC tamga_machine_file_verify_ex(), so a test can only
 * open a file the shipped library would open: the signed license_id,
 * policy_id, iat and attributes are required here exactly as they are for an
 * application. There is no internal entry point that relaxes any of that.
 *
 * Exactly one of `pubkey` and `keys` is non-NULL. `*out` is the handle on
 * success and, as for the public call, alongside TAMGA_ERR_EXPIRED; release it
 * with tamga_machine_file_free().
 */
#ifndef TAMGA_TESTS_MACHINE_VERIFY_H
#define TAMGA_TESTS_MACHINE_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#include "tamga.h"

static inline TamgaErrorCode tt_machine_verify(const char *pem, size_t pem_len, uint32_t scheme,
                                               const unsigned char *pubkey, size_t pubkey_len,
                                               const TamgaSigningKeySet *keys,
                                               const char *license_key, const char *fingerprint,
                                               int64_t now_unix, TamgaMachineFile **out) {
    TamgaVerifyOptions options;

    tamga_verify_options_init(&options);
    options.now_unix = now_unix;
    return tamga_machine_file_verify_ex(pem, (uintptr_t)pem_len, scheme, pubkey,
                                        (uintptr_t)pubkey_len, keys, license_key, fingerprint,
                                        &options, out);
}

#endif /* TAMGA_TESTS_MACHINE_VERIFY_H */
