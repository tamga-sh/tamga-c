/*
 * hardware_endpoints.c -- the two client conveniences around hardware
 * fingerprint detection.
 *
 * Kept out of endpoints.c on purpose: nothing here is a server endpoint of its
 * own. It reads the client's account id, and it routes the creation request's
 * options through tamga_hw_activation_options() before handing the lot to the
 * shared activation core (the one tamga_client_activate_machine() also uses), so the limits, the
 * rollback and the error model stay in exactly one place.
 */
#include <string.h>

#include "http/client.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/hw_internal.h"

TamgaErrorCode tamga_client_detect_fingerprint(const TamgaClient *client,
                                               const tamga_hw_options *opt,
                                               tamga_hw_fingerprint *out, tamga_hw_report *report) {
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    status = tamga_hw_fingerprint_detect(client->account_id, opt, out, report);
    if (status == TAMGA_ERR_HW_INVALID_NAMESPACE) {
        return tamga_error_set(TAMGA_ERR_HW_INVALID_NAMESPACE,
                               "the client's account id is not the account UUID in lowercase "
                               "hyphenated form (a slug, probably); call "
                               "tamga_hw_fingerprint_detect() with the UUID instead");
    }
    return status;
}

TamgaErrorCode tamga_client_activate_machine_hw(TamgaClient *client, const char *license_id,
                                                const tamga_hw_fingerprint *fingerprint,
                                                const char *options_json, const char *scope_json,
                                                bool auto_delete_on_overage,
                                                TamgaResponse **out_response) {
    char *merged = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    if (fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "fingerprint is required");
    }
    /* The same argument checks, in the same order, as the plain activation. */
    status = tamga_activate_precheck(client, license_id, fingerprint->value);
    if (status != TAMGA_OK) {
        return status;
    }
    /* A value that is not a detected fingerprint's 64 hex characters, or a struct
     * detect did not produce, is refused with the same code: sending it would
     * register a machine under a value the claim is not about. */
    if (memchr(fingerprint->value, '\0', sizeof(fingerprint->value)) !=
        &fingerprint->value[TAMGA_FINGERPRINT_LENGTH]) {
        return tamga_error_set(TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT,
                               "the fingerprint was not filled by tamga_hw_fingerprint_detect()");
    }
    status = tamga_hw_activation_options(options_json, fingerprint, &merged);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_activate_machine_with_options(client, license_id, fingerprint->value, merged,
                                                 scope_json, auto_delete_on_overage, out_response);
    tamga_string_free(merged);
    return status;
}
