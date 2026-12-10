/**
 * test_license_file.c
 *
 * CTest harness for the license-file FFI. Drives
 * tamga_license_file_verify/_get_json/_free and the key-set entry point
 * purely through the public C ABI in tamga.h.
 *
 * Licence files are signed with ML-DSA-87, whose 2614-byte public key cannot
 * pass through tamga_license_file_verify()'s length-less pointer. That entry
 * point keeps its signature -- the ABI is frozen -- and now refuses every call
 * with TAMGA_ERR_UNSUPPORTED_SCHEME; the file verifies through a key set.
 * The fixture is tests/fixtures/hardening/lic_no_exp.lic, which carries no
 * `exp` and so verifies against whatever today's wall clock is.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "tamga.h"

#include "abi_fixture.h"

static char g_pem[32768];
static char g_key[4096];

int main(void) {
    size_t pem_len = abi_read_fixture("hardening/lic_no_exp.lic", g_pem, sizeof(g_pem));
    if (pem_len == 0u ||
        !abi_fixture_value("hardening/constants.txt", "public_key_b64", g_key, sizeof(g_key))) {
        fprintf(stderr, "test_license_file: could not read the fixtures\n");
        return 1;
    }

    /* The retired single-key entry point refuses, and hands nothing back. */
    static const uint8_t old_key[32] = {0};
    TamgaLicenseFile *handle = (TamgaLicenseFile *)&handle;
    TamgaErrorCode code = tamga_license_file_verify(g_pem, pem_len, old_key, NULL, &handle);
    if (code != TAMGA_ERR_UNSUPPORTED_SCHEME || handle != NULL ||
        tamga_last_error_message() == NULL) {
        fprintf(stderr, "test_license_file: the retired entry point did not refuse, code=%d\n",
                (int)code);
        return 1;
    }

    TamgaSigningKeySet *keys = NULL;
    if (tamga_signing_key_set_new(&keys) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(keys, g_key) != TAMGA_OK) {
        fprintf(stderr, "test_license_file: could not build the key set\n");
        return 1;
    }
    code = tamga_license_file_verify_with_key_set(g_pem, pem_len, keys, NULL, &handle);
    if (code != TAMGA_OK) {
        const char *err = tamga_last_error_message();
        fprintf(stderr, "test_license_file: verify failed, code=%d, err=%s\n", (int)code,
                err ? err : "(none)");
        return 1;
    }
    assert(handle != NULL);

    char *json = NULL;
    uintptr_t json_len = 0;
    code = tamga_license_file_get_json(handle, &json, &json_len);
    if (code != TAMGA_OK) {
        fprintf(stderr, "test_license_file: get_json failed, code=%d\n", (int)code);
        return 1;
    }
    assert(json != NULL);
    assert(json_len == strlen(json));
    if (strstr(json, "Hardening licence") == NULL) {
        fprintf(stderr, "test_license_file: decoded JSON missing expected name: %s\n", json);
        return 1;
    }
    tamga_string_free(json);
    tamga_license_file_free(handle);

    /* Negative cases: malformed PEM, and a body altered after signing. */
    TamgaLicenseFile *bad_handle = NULL;
    code = tamga_license_file_verify_with_key_set("not a pem file", 14, keys, NULL, &bad_handle);
    if (code != TAMGA_ERR_INVALID_PEM || bad_handle != NULL) {
        fprintf(stderr, "test_license_file: malformed PEM not rejected as expected\n");
        return 1;
    }

    char *body = strchr(g_pem, '\n');
    assert(body != NULL);
    body[40] = (body[40] == 'A') ? 'B' : 'A';
    code = tamga_license_file_verify_with_key_set(g_pem, pem_len, keys, NULL, &bad_handle);
    if (code == TAMGA_OK || bad_handle != NULL) {
        fprintf(stderr, "test_license_file: a tampered file was not rejected\n");
        return 1;
    }
    tamga_signing_key_set_free(keys);

    printf("test_license_file: OK\n");
    return 0;
}
