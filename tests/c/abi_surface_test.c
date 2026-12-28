/*
 * ABI surface assertions.
 *
 * Two things a compiler will not tell you on its own:
 *
 *   1. that an enum value still has the number it shipped with. Appending is
 *      safe; renumbering silently changes what a binary compiled against the
 *      old header means by TAMGA_ERR_EXPIRED. Every frozen value is pinned
 *      here as a compile-time assertion, so the check cannot be skipped by
 *      not running the test;
 *   2. that every exported entry point is still exported. Taking each
 *      function's address forces the link, so a symbol dropped from the
 *      library fails the build rather than surfacing as a runtime error in
 *      somebody's application.
 *
 * This file uses ONLY tamga.h -- no internal headers -- because that is the
 * whole surface a consumer has.
 */
#include <stddef.h>
#include <stdio.h>

#include "tamga.h"

/* --- frozen error codes (v1.0 through v1.2) ---------------------------- */
_Static_assert(TAMGA_OK == 0, "TAMGA_OK must stay 0");
_Static_assert(TAMGA_ERR_INVALID_PEM == 1, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_INVALID_BASE64 == 2, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_INVALID_JSON == 3, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_SIGNATURE_INVALID == 4, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_DECRYPTION_FAILED == 5, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_UNSUPPORTED_SCHEME == 6, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_NULL_ARGUMENT == 7, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_PANIC == 8, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_UNKNOWN == 9, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_LENGTH_INVALID == 10, "frozen ABI value changed");
_Static_assert(TAMGA_ERR_EXPIRED == 11, "frozen ABI value changed");
/* Appended in 1.3. New codes go after this one, never in front of it. */
_Static_assert(TAMGA_ERR_OUT_OF_MEMORY == 12, "appended ABI value changed");
/*
 * The HTTP block shipped in 1.3.0 ends here. Pinning its last value catches
 * an insertion into the middle of the block, which renumbers everything after
 * it -- the failure mode appending is supposed to avoid, and the one a
 * compiler is happy to accept.
 */
_Static_assert(TAMGA_ERR_PID_TAKEN == 28, "appended ABI value changed");
/* The limit and licence-state block, appended in 1.3.1. */
_Static_assert(TAMGA_ERR_MACHINE_LIMIT_EXCEEDED == 29, "appended ABI value changed");
_Static_assert(TAMGA_ERR_LICENSE_NOT_ALLOWED == 36, "appended ABI value changed");
/*
 * The offline signing-key rotation block, appended in 1.3.3. Both ends pinned,
 * for the same reason the block above pins both of its ends: an insertion into
 * the middle renumbers everything after it, and a compiler is perfectly happy
 * to accept that.
 */
_Static_assert(TAMGA_ERR_UNKNOWN_SIGNING_KEY == 37, "appended ABI value changed");
_Static_assert(TAMGA_ERR_KEY_ID_NOT_APPLICABLE == 39, "appended ABI value changed");
/*
 * The fingerprint block, appended in 1.3.3. One value so far, so both ends of
 * the block are the same assertion; a second one goes after it, never in front.
 */
_Static_assert(TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT == 40, "appended ABI value changed");
/*
 * The server-side signing-material block, appended in 1.3.4. Both ends
 * pinned, for the same reason every block above pins its ends.
 */
_Static_assert(TAMGA_ERR_SIGNING_KEY_MISSING == 41, "appended ABI value changed");
_Static_assert(TAMGA_ERR_SECRET_KEY_MISSING == 42, "appended ABI value changed");

/*
 * The entitlement metering block, added for the uses/max_uses -> metered
 * entitlements migration (docs/entitlement-metering-migration.md). One value
 * so far, so both ends of the block are the same assertion; a second one
 * goes after it, never in front.
 */
_Static_assert(TAMGA_ERR_METER_LIMIT_EXCEEDED == 43, "appended ABI value changed");

/*
 * The hardware-fingerprint block, appended in 1.6.0 after the proof block
 * (which ends at TAMGA_ERR_PROOF_MISMATCH == 59). Both ends pinned, for the
 * same reason every block above pins its ends.
 */
_Static_assert(TAMGA_ERR_PROOF_MISMATCH == 59, "appended ABI value changed");
_Static_assert(TAMGA_ERR_HW_INVALID_NAMESPACE == 60, "appended ABI value changed");
_Static_assert(TAMGA_ERR_HW_NO_USABLE_SOURCE == 61, "appended ABI value changed");
_Static_assert(TAMGA_ERR_HW_INVALID_OPTIONS == 62, "appended ABI value changed");
_Static_assert(TAMGA_ERR_HW_RESERVED_METADATA_KEY == 63, "appended ABI value changed");

/*
 * The offline-activation block, appended in 1.9.0 after the hardware block.
 * Both ends pinned, for the same reason every block above pins its ends.
 */
_Static_assert(TAMGA_ERR_OFFLINE_BUNDLE_INVALID == 64, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST == 65, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_NONCE_MISMATCH == 66, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_BUNDLE_OUTDATED == 67, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_BUNDLE_REVOKED == 68, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_ALREADY_INSTALLED == 69, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_RECEIPT_LIMIT == 70, "appended ABI value changed");
_Static_assert(TAMGA_ERR_CLOCK_ROLLBACK == 71, "appended ABI value changed");
_Static_assert(TAMGA_ERR_STATE_TAMPERED == 72, "appended ABI value changed");
_Static_assert(TAMGA_ERR_STATE_MISSING == 73, "appended ABI value changed");
_Static_assert(TAMGA_ERR_STATE_BACKEND == 74, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_REQUEST_INVALID == 75, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_CONFIG_INVALID == 76, "appended ABI value changed");
_Static_assert(TAMGA_ERR_OFFLINE_REQUEST_TOO_LARGE == 77, "appended ABI value changed");
_Static_assert(TAMGA_ERR_CHECKSUM_MISMATCH == 78, "appended ABI value changed");
_Static_assert(TAMGA_ERR_DOWNLOAD_WRITE == 81, "appended ABI value changed");
_Static_assert(TAMGA_ERR_ARTIFACT_NOT_READY == 82, "appended ABI value changed");
_Static_assert(TAMGA_VALIDATION_UNKNOWN == 24, "frozen ABI value changed");
_Static_assert(TAMGA_VALIDATION_CLONE_DETECTED == 25, "appended ABI value changed");

/*
 * The source, strength and reason numbers are wire-adjacent: the labels are the
 * contract, but a binary compiled against an older header passes these numbers
 * across the ABI.
 */
_Static_assert(TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID == 1, "appended ABI value changed");
_Static_assert(TAMGA_HW_SOURCE_OS_MACHINE_ID == 6, "appended ABI value changed");
_Static_assert(TAMGA_HW_STRENGTH_HARDWARE == 1, "appended ABI value changed");
_Static_assert(TAMGA_HW_STRENGTH_OS_INSTALL == 3, "appended ABI value changed");
_Static_assert(TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM == 1, "appended ABI value changed");
_Static_assert(TAMGA_HW_REASON_IO_ERROR == 5, "appended ABI value changed");
_Static_assert(TAMGA_HW_MAX_SOURCES == 6, "the report array is sized by this");
_Static_assert(TAMGA_HW_REASON_NONE == 0, "appended ABI value changed");

/*
 * The layout of the three structs the library WRITES into the caller's memory (and
 * of the options it reads), pinned for the 64-bit ABIs: a field added, moved or
 * resized changes what an already-built binary means. `struct_size` is first so
 * that a later library can tell a smaller, older struct from its own, and the
 * reserved bytes are the room to grow into. On 32-bit targets only the
 * size-independent relations hold, so only those are asserted there.
 */
_Static_assert(offsetof(tamga_hw_options, struct_size) == 0, "struct_size comes first");
_Static_assert(offsetof(tamga_hw_report, struct_size) == 0, "struct_size comes first");
_Static_assert(offsetof(tamga_hw_fingerprint, struct_size) == 0, "struct_size comes first");
_Static_assert(offsetof(tamga_hw_fingerprint, value) == sizeof(size_t),
               "value follows struct_size");
_Static_assert(sizeof(((tamga_hw_fingerprint *)0)->value) == TAMGA_FINGERPRINT_SIZE,
               "the value holds a fingerprint and its NUL");
_Static_assert(sizeof(((tamga_hw_fingerprint *)0)->binding) == 8, "the binding is 8 bytes");
_Static_assert(sizeof(((tamga_hw_fingerprint *)0)->reserved) == 32, "32 reserved bytes");
_Static_assert(sizeof(((tamga_hw_report *)0)->reserved) == 32, "32 reserved bytes");
_Static_assert(sizeof(((tamga_hw_report *)0)->attempts) ==
                   TAMGA_HW_MAX_SOURCES * sizeof(tamga_hw_attempt),
               "one attempt per source");
_Static_assert(sizeof(void *) != 8 || sizeof(tamga_hw_attempt) == 12, "tamga_hw_attempt layout");
_Static_assert(sizeof(void *) != 8 || sizeof(tamga_hw_options) == 32, "tamga_hw_options layout");
_Static_assert(sizeof(void *) != 8 || sizeof(tamga_hw_report) == 120, "tamga_hw_report layout");
_Static_assert(sizeof(void *) != 8 || offsetof(tamga_hw_report, attempts) == 16,
               "tamga_hw_report layout");
_Static_assert(sizeof(void *) != 8 || sizeof(tamga_hw_fingerprint) == 128,
               "tamga_hw_fingerprint layout");
_Static_assert(sizeof(void *) != 8 || offsetof(tamga_hw_fingerprint, source) == 76,
               "tamga_hw_fingerprint layout");
_Static_assert(sizeof(void *) != 8 || offsetof(tamga_hw_fingerprint, binding) == 84,
               "tamga_hw_fingerprint layout");

/* --- the fingerprint shape ---------------------------------------------- */
/*
 * 64 hex characters, being the whole SHA-256 digest -- unlike a `kid`, which
 * is sixteen characters from the first eight bytes. A build that changed
 * either would compute fingerprints matching nothing the other seven SDKs
 * produce, so the same machine would consume a second seat, and a caller
 * sizing a buffer from these constants would overflow it.
 */
_Static_assert(TAMGA_FINGERPRINT_LENGTH == 64, "a fingerprint is 64 hex characters");
_Static_assert(TAMGA_FINGERPRINT_SIZE == TAMGA_FINGERPRINT_LENGTH + 1, "room for the NUL");

/* --- the key-id shape --------------------------------------------------- */
/*
 * Sixteen characters, from the first EIGHT digest bytes. A build that widened
 * either would compute ids matching nothing the server issues, and a caller
 * sizing a buffer from these constants would overflow it.
 */
_Static_assert(TAMGA_KEY_ID_LENGTH == 16, "a kid is 16 hex characters");
_Static_assert(TAMGA_KEY_ID_SIZE == TAMGA_KEY_ID_LENGTH + 1, "room for the NUL");
/* Retired, but still defined so existing code compiles. */
_Static_assert(sizeof(TAMGA_UNPUBLISHED_KEY_ID) == TAMGA_KEY_ID_SIZE,
               "the retired unpublished-account sentinel keeps its shape");

/* --- frozen scheme values ---------------------------------------------- */
_Static_assert(TAMGA_SCHEME_NONE == 0, "frozen ABI value changed");
_Static_assert(TAMGA_SCHEME_ED25519_SIGN == 1, "frozen ABI value changed");
_Static_assert(TAMGA_SCHEME_RSA_2048_PKCS1_SIGN == 2, "frozen ABI value changed");
_Static_assert(TAMGA_SCHEME_RSA_2048_PKCS1_PSS_SIGN == 3, "frozen ABI value changed");
_Static_assert(TAMGA_SCHEME_ECDSA_P256_SIGN == 4, "frozen ABI value changed");
_Static_assert(TAMGA_SCHEME_RSA_2048_JWT_RS256 == 5, "frozen ABI value changed");
/* Appended in 1.8.0, the only scheme a file may be signed with now. */
_Static_assert(TAMGA_SCHEME_ML_DSA_87_SIGN == 6, "frozen ABI value changed");

/* --- the ML-DSA-87 sizes ----------------------------------------------- */
_Static_assert(TAMGA_ML_DSA_87_PUBLIC_KEY_LEN == 2614u, "an ML-DSA-87 SPKI is 2614 bytes");
_Static_assert(TAMGA_ML_DSA_87_SIGNATURE_LEN == 4627u, "an ML-DSA-87 signature is 4627 bytes");

int main(void) {
    /*
     * Taking each address forces the linker to resolve it. A dropped export
     * becomes a link failure here instead of a consumer's runtime crash.
     *
     * They are held as a generic FUNCTION pointer, not as void *. Converting
     * a function pointer to an object pointer is a GNU extension that ISO C
     * forbids outright, so the void * array this used to be compiled on Apple
     * clang and was rejected by GCC under -Wpedantic -- which is how this
     * file, whose whole job is to be the portable ABI gate, failed to build
     * on the platform it most needed to guard.
     */
    typedef void (*AnyFn)(void);
    AnyFn exports[] = {
        (AnyFn)tamga_last_error_message,
        (AnyFn)tamga_error_name,
        (AnyFn)tamga_string_free,
        (AnyFn)tamga_hkdf_derive_machine_file_key,
        (AnyFn)tamga_hkdf_derive_license_file_key,
        (AnyFn)tamga_license_file_verify,
        (AnyFn)tamga_license_file_get_json,
        (AnyFn)tamga_license_file_free,
        (AnyFn)tamga_machine_file_verify,
        (AnyFn)tamga_machine_file_get_json,
        (AnyFn)tamga_machine_file_free,
        (AnyFn)tamga_offline_proof_verify,
        (AnyFn)tamga_offline_proof_generate,
        /* Appended in 1.3.3. Purely additive: nothing above changed, and this
         * harness is otherwise the v1.2.2 one. */
        (AnyFn)tamga_signing_key_id,
        (AnyFn)tamga_signing_key_set_new,
        (AnyFn)tamga_signing_key_set_free,
        (AnyFn)tamga_signing_key_set_add_public_key,
        (AnyFn)tamga_signing_key_set_add_json,
        (AnyFn)tamga_signing_key_set_find,
        (AnyFn)tamga_signing_key_set_count,
        (AnyFn)tamga_license_file_verify_with_key_set,
        (AnyFn)tamga_machine_file_verify_with_key_set,
        /* Appended in 1.6.0: hardware fingerprint detection. */
        (AnyFn)tamga_hw_options_init,
        (AnyFn)tamga_hw_fingerprint_init,
        (AnyFn)tamga_hw_report_init,
        (AnyFn)tamga_hw_fingerprint_detect,
        (AnyFn)tamga_hw_source_label,
        (AnyFn)tamga_hw_source_from_label,
        (AnyFn)tamga_hw_source_strength,
        (AnyFn)tamga_hw_strength_label,
        (AnyFn)tamga_hw_reason_label,
        (AnyFn)tamga_hw_fingerprint_describe,
        (AnyFn)tamga_hw_report_describe,
        (AnyFn)tamga_hw_activation_options,
        (AnyFn)tamga_client_detect_fingerprint,
        (AnyFn)tamga_client_activate_machine_hw,
        /* Appended in 1.8.0: the ML-DSA-87 offline proof. */
        (AnyFn)tamga_proof_options_init,
        (AnyFn)tamga_offline_proof_v3_verify,
        /* Appended with offline activation (module 21). */
        (AnyFn)tamga_offline_activator_clear_deactivation_receipt,
        (AnyFn)tamga_offline_activator_create_deactivation_receipt,
        (AnyFn)tamga_offline_activator_create_request,
        (AnyFn)tamga_offline_activator_discard_pending,
        (AnyFn)tamga_offline_activator_free,
        (AnyFn)tamga_offline_activator_import_bundle,
        (AnyFn)tamga_offline_activator_new,
        (AnyFn)tamga_offline_activator_pending_receipts,
        (AnyFn)tamga_offline_activator_pending_request,
        (AnyFn)tamga_offline_activator_status,
        (AnyFn)tamga_offline_activator_trusted_now,
        (AnyFn)tamga_offline_activator_verify_installed,
        (AnyFn)tamga_offline_config_init,
        (AnyFn)tamga_offline_default_state_dir,
        (AnyFn)tamga_offline_machine_info_init,
        (AnyFn)tamga_offline_receipt_created_at,
        (AnyFn)tamga_offline_receipt_free,
        (AnyFn)tamga_offline_receipt_jti,
        (AnyFn)tamga_offline_receipt_list_at,
        (AnyFn)tamga_offline_receipt_list_count,
        (AnyFn)tamga_offline_receipt_list_free,
        (AnyFn)tamga_offline_receipt_request,
        (AnyFn)tamga_offline_request_digest,
        (AnyFn)tamga_offline_request_file_bytes,
        (AnyFn)tamga_offline_request_file_name,
        (AnyFn)tamga_offline_request_free,
        (AnyFn)tamga_offline_request_kind,
        (AnyFn)tamga_offline_request_nonce,
        (AnyFn)tamga_offline_request_text,
        (AnyFn)tamga_offline_request_url,
        (AnyFn)tamga_offline_state_backend_init,
        (AnyFn)tamga_client_set_environment,
        (AnyFn)tamga_client_set_download_transport,
        (AnyFn)tamga_client_download_artifact,
        (AnyFn)tamga_client_download_artifact_to_file,
        /* Appended with release reads. */
        (AnyFn)tamga_response_error_detail,
        (AnyFn)tamga_client_check_upgrade_for_package,
        (AnyFn)tamga_client_list_releases,
        (AnyFn)tamga_client_get_release,
        (AnyFn)tamga_response_release_count,
        (AnyFn)tamga_response_release_at,
        (AnyFn)tamga_response_release_details_at,
        (AnyFn)tamga_response_release_metadata_at,
        (AnyFn)tamga_response_artifact_release_id_at,
        (AnyFn)tamga_installation_identity_open,
        (AnyFn)tamga_installation_identity_open_dir,
        (AnyFn)tamga_installation_identity_free,
        (AnyFn)tamga_installation_identity_id,
        (AnyFn)tamga_installation_identity_fingerprint,
        (AnyFn)tamga_installation_fingerprint,
        (AnyFn)tamga_client_activate_machine_installation,
        (AnyFn)tamga_client_ping_heartbeat_sequence,
        (AnyFn)tamga_response_heartbeat_sequence_status,
        (AnyFn)tamga_offline_state_result_set_bytes,
        (AnyFn)tamga_offline_state_result_set_message,
        (AnyFn)tamga_offline_verified_expires_at,
        (AnyFn)tamga_offline_verified_free,
        (AnyFn)tamga_offline_verified_issued_at,
        (AnyFn)tamga_offline_verified_jti,
        (AnyFn)tamga_offline_verified_kid,
        (AnyFn)tamga_offline_verified_kind,
        (AnyFn)tamga_offline_verified_license,
        (AnyFn)tamga_offline_verified_machine,
        (AnyFn)tamga_offline_verified_trusted_now,
        (AnyFn)tamga_signing_key_set_add_retired_public_key,
    };
    size_t i;
    int failures = 0;

    for (i = 0u; i < (sizeof(exports) / sizeof(exports[0])); i++) {
        if (exports[i] == NULL) {
            (void)fprintf(stderr, "export %zu is null\n", i);
            failures++;
        }
    }

    /* The free functions accept null as a documented no-op. */
    tamga_string_free(NULL);
    tamga_license_file_free(NULL);
    tamga_machine_file_free(NULL);

    /* Nothing has failed yet on this thread, so there must be no message. */
    if (tamga_last_error_message() != NULL) {
        (void)fprintf(stderr, "a fresh thread reported an error message\n");
        failures++;
    }

    /* A failing call must set one, and a subsequent successful call must
     * clear it -- the contract every consumer's error handling is built on. */
    {
        TamgaErrorCode code = tamga_hkdf_derive_license_file_key(NULL, NULL);
        if (code == TAMGA_OK || tamga_last_error_message() == NULL) {
            (void)fprintf(stderr, "a failing call did not record an error\n");
            failures++;
        }
    }
    {
        uint8_t key[32];
        TamgaErrorCode code = tamga_hkdf_derive_license_file_key("k", key);
        if (code != TAMGA_OK || tamga_last_error_message() != NULL) {
            (void)fprintf(stderr, "a successful call did not clear the error\n");
            failures++;
        }
    }

    /* Local proof generation is a documented non-implementation. It must
     * report that rather than crash or pretend to succeed. */
    {
        char *proof = (char *)0x1;
        TamgaErrorCode code =
            tamga_offline_proof_generate("key", "account", "machine", "fp", "{}", &proof);
        if (code != TAMGA_ERR_UNKNOWN || proof != NULL) {
            (void)fprintf(stderr, "offline_proof_generate did not report its own absence\n");
            failures++;
        }
    }

    if (failures != 0) {
        (void)fprintf(stderr, "FAILED: %d ABI surface problem(s)\n", failures);
        return 1;
    }
    (void)fprintf(stderr, "ok: ABI surface intact\n");
    return 0;
}
