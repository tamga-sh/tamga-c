/**
 * test_machine_file.c
 *
 * CTest harness for the machine-file FFI. Drives
 * tamga_machine_file_verify/_free purely through the public C ABI in tamga.h,
 * from a real C translation unit -- this is the ABI gate, not the place that
 * duplicates the format coverage in tests/integration/.
 *
 * Machine files are signed with ML-DSA-87: the key is the 2614-byte SPKI DER
 * and the scheme is TAMGA_SCHEME_ML_DSA_87_SIGN (or NONE). Every retired
 * scheme value is refused. The fixture is tests/fixtures/hardening/
 * mach_plain.mach, whose signed exp passed in 2025, so its verdict against
 * the wall clock this entry point reads is always TAMGA_ERR_EXPIRED -- which
 * is reachable only after the PEM, the certificate, the alg, the signature,
 * the payload and the signed claims have all been handled correctly.
 */
#include <stdio.h>
#include <string.h>

#include "tamga.h"

#include "abi_fixture.h"

static char g_pem[32768];
static char g_b64[4096];
static unsigned char g_key[TAMGA_ML_DSA_87_PUBLIC_KEY_LEN];
static unsigned char g_other_key[TAMGA_ML_DSA_87_PUBLIC_KEY_LEN];

static int load_key(const char *constant, unsigned char *out) {
    return abi_fixture_value("hardening/constants.txt", constant, g_b64, sizeof(g_b64)) &&
           abi_base64_decode(g_b64, out, TAMGA_ML_DSA_87_PUBLIC_KEY_LEN) ==
               TAMGA_ML_DSA_87_PUBLIC_KEY_LEN;
}

static TamgaErrorCode verify(uint32_t scheme, const unsigned char *key, size_t key_len) {
    TamgaMachineFile *handle = NULL;
    TamgaErrorCode code =
        tamga_machine_file_verify(g_pem, strlen(g_pem), scheme, key, key_len, NULL, NULL, &handle);
    if (handle != NULL) {
        fprintf(stderr, "test_machine_file: a refused file handed a handle back\n");
        tamga_machine_file_free(handle);
        return TAMGA_ERR_UNKNOWN;
    }
    return code;
}

int main(void) {
    if (abi_read_fixture("hardening/mach_plain.mach", g_pem, sizeof(g_pem)) == 0u ||
        !load_key("public_key_b64", g_key) || !load_key("other_public_key_b64", g_other_key)) {
        fprintf(stderr, "test_machine_file: could not read the fixtures\n");
        return 1;
    }

    /* Authentic and expired: EXPIRED rather than SIGNATURE_INVALID. */
    TamgaErrorCode code = verify(TAMGA_SCHEME_ML_DSA_87_SIGN, g_key, sizeof(g_key));
    if (code != TAMGA_ERR_EXPIRED) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "test_machine_file: expected TAMGA_ERR_EXPIRED, code=%d, err=%s\n",
                (int)code, err ? err : "(none)");
        return 1;
    }
    if (verify(TAMGA_SCHEME_NONE, g_key, sizeof(g_key)) != TAMGA_ERR_EXPIRED) {
        fprintf(stderr, "test_machine_file: TAMGA_SCHEME_NONE is not ML-DSA-87\n");
        return 1;
    }

    /* Under another key it fails on the signature instead -- so the EXPIRED
     * above really did come after a successful verification. */
    if (verify(TAMGA_SCHEME_ML_DSA_87_SIGN, g_other_key, sizeof(g_other_key)) !=
        TAMGA_ERR_SIGNATURE_INVALID) {
        fprintf(stderr, "test_machine_file: another key was not refused on the signature\n");
        return 1;
    }

    /* Every retired scheme, and an out-of-range raw value, is refused. */
    static const uint32_t refused[] = {
        TAMGA_SCHEME_ED25519_SIGN,
        TAMGA_SCHEME_RSA_2048_PKCS1_SIGN,
        TAMGA_SCHEME_RSA_2048_PKCS1_PSS_SIGN,
        TAMGA_SCHEME_ECDSA_P256_SIGN,
        TAMGA_SCHEME_RSA_2048_JWT_RS256,
        999u,
    };
    for (size_t i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
        if (verify(refused[i], g_key, sizeof(g_key)) != TAMGA_ERR_UNSUPPORTED_SCHEME) {
            fprintf(stderr, "test_machine_file: scheme %u was not refused\n", (unsigned)refused[i]);
            return 1;
        }
    }

    /* A 32-byte key, as a caller of the retired schemes passed, is the wrong
     * length for ML-DSA-87. */
    if (verify(TAMGA_SCHEME_ML_DSA_87_SIGN, g_key, 32u) != TAMGA_ERR_LENGTH_INVALID) {
        fprintf(stderr, "test_machine_file: a 32-byte key was not refused\n");
        return 1;
    }

    /* Null is a documented no-op for the free function. */
    tamga_machine_file_free(NULL);

    printf("test_machine_file: OK\n");
    return 0;
}
