/**
 * test_offline_proof.c
 *
 * CTest harness for the offline-proof FFI, purely through the public C ABI in
 * tamga.h.
 *
 * tamga_offline_proof_verify() verified the RSA "v1x0" proof. RSA is gone,
 * so the entry point keeps its signature -- the ABI is frozen -- and refuses
 * every call with TAMGA_ERR_UNSUPPORTED_SCHEME and *out_valid false. The
 * server's ML-DSA-87 "v3." proof verifies through
 * tamga_offline_proof_v3_verify(), exercised here on
 * tests/fixtures/hardening/proof_valid.txt.
 * `tamga_offline_proof_generate` is deliberately unimplemented: generation is
 * a server-side operation.
 */
#include <stdio.h>
#include <string.h>

#include "tamga.h"

#include "abi_fixture.h"

static char g_proof[16384];
static char g_key[4096];

int main(void) {
    bool valid = true;
    TamgaErrorCode code = tamga_offline_proof_verify(
        "v1x0.AAAA", (const uint8_t *)"key", 3u, "00000000-0000-0000-0000-000000000000",
        "00000000-0000-0000-0000-000000000001", "fp-abc", "{\"cores\":4}", &valid);
    if (code != TAMGA_ERR_UNSUPPORTED_SCHEME || valid) {
        fprintf(stderr, "test_offline_proof: the retired v1x0 verifier did not refuse\n");
        return 1;
    }

    if (abi_read_fixture("hardening/proof_valid.txt", g_proof, sizeof(g_proof)) == 0u ||
        !abi_fixture_value("hardening/constants.txt", "public_key_b64", g_key, sizeof(g_key))) {
        fprintf(stderr, "test_offline_proof: could not read the fixtures\n");
        return 1;
    }
    TamgaSigningKeySet *keys = NULL;
    if (tamga_signing_key_set_new(&keys) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(keys, g_key) != TAMGA_OK) {
        fprintf(stderr, "test_offline_proof: could not build the key set\n");
        return 1;
    }
    TamgaProofOptions options;
    tamga_proof_options_init(&options);
    options.expected_account_id = "01936f3e-0000-7000-8000-00000000a001";
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e001";
    options.expected_fingerprint =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
    code = tamga_offline_proof_v3_verify(g_proof, keys, &options, NULL);
    if (code != TAMGA_OK) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "test_offline_proof: v3 verify failed, code=%d, err=%s\n", (int)code,
                err ? err : "(none)");
        return 1;
    }

    /* A different machine must fail the binding, not pass. */
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e999";
    code = tamga_offline_proof_v3_verify(g_proof, keys, &options, NULL);
    if (code != TAMGA_ERR_PROOF_MISMATCH) {
        fprintf(stderr, "test_offline_proof: another machine was not refused, code=%d\n",
                (int)code);
        return 1;
    }
    tamga_signing_key_set_free(keys);

    /* _generate is a documented non-implementation, not a crash. */
    char *generated = NULL;
    code = tamga_offline_proof_generate("key", "00000000-0000-0000-0000-000000000000",
                                        "00000000-0000-0000-0000-000000000001", "fp-abc",
                                        "{\"cores\":4}", &generated);
    if (code != TAMGA_ERR_UNKNOWN || generated != NULL) {
        fprintf(stderr, "test_offline_proof: _generate did not report its documented "
                        "non-implementation as expected\n");
        return 1;
    }

    printf("test_offline_proof: OK\n");
    return 0;
}
