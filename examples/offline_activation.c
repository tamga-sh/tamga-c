/**
 * offline_activation.c
 *
 * Activating, checking and releasing a licence on a device that never touches
 * the network: the device writes a request file, the customer carries it to the
 * Tamga activation page on any connected machine, and carries the `.tamga`
 * bundle it returns back.
 *
 * Usage:
 *   offline_activation <account-id> <product-id> <public-key-file> <command> [file]
 *
 *   start               what is installed or waiting, and the request to carry
 *   import <bundle>     install the bundle the page returned
 *   verify              check the installed bundle (call this at every start)
 *   deactivate          hand the seat back; writes the receipt to carry
 *   receipts            list the receipts still to be carried
 *
 * The licence key is read from the TAMGA_LICENSE_KEY environment variable, or
 * from the first line of standard input. It is never a command-line argument:
 * those are visible to every user of the machine.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "example_io.h"
#include "tamga.h"

static int fail(const char *what, TamgaErrorCode code) {
    (void)fprintf(stderr, "offline_activation: %s: %s (%s)\n", what, tamga_last_error_message(),
                  tamga_error_name(code));
    return 1;
}

static char *read_licence_key(void) {
    const char *env = getenv("TAMGA_LICENSE_KEY");
    static char line[512];
    size_t len;

    if (env != NULL && env[0] != '\0') {
        return (char *)env;
    }
    if (fgets(line, sizeof(line), stdin) == NULL) {
        return NULL;
    }
    len = strlen(line);
    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
        line[--len] = '\0';
    }
    return len > 0u ? line : NULL;
}

/* Writes the request where the customer can pick it up and says where to take it. */
static int show_request(const TamgaOfflineRequest *request) {
    size_t len = 0u;
    const unsigned char *bytes = tamga_offline_request_file_bytes(request, &len);
    const char *name = tamga_offline_request_file_name(request);
    FILE *file = fopen(name, "wb");

    if (file == NULL || fwrite(bytes, 1u, len, file) != len) {
        (void)fprintf(stderr, "offline_activation: cannot write %s\n", name);
        if (file != NULL) {
            (void)fclose(file);
        }
        return 1;
    }
    (void)fclose(file);
    (void)printf("Request written to %s.\n", name);
    if (tamga_offline_request_url(request) != NULL) {
        (void)printf("Open this on a connected machine:\n%s\n", tamga_offline_request_url(request));
    } else {
        (void)printf("Upload that file on the offline activation page.\n");
    }
    return 0;
}

/* The one deliberate reset: a record that cannot be opened (damaged, edited, or
 * sealed under another licence key or device) is replaced by a new activation.
 * It forgets the rollback mark and any receipt not yet carried to the page. */
static int start_over(TamgaOfflineActivator *activator) {
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code =
        tamga_offline_activator_create_request(activator, TAMGA_OFFLINE_ACTIVATE, NULL, &request);
    int rc;

    if (code != TAMGA_OK) {
        return fail("could not start a new activation", code);
    }
    rc = show_request(request);
    tamga_offline_request_free(request);
    return rc;
}

static int cmd_start(TamgaOfflineActivator *activator) {
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code = tamga_offline_activator_status(activator, &status);

    if (code == TAMGA_ERR_STATE_TAMPERED) {
        (void)printf("The stored activation cannot be opened; starting over.\n");
        return start_over(activator);
    }
    if (code != TAMGA_OK) {
        return fail("cannot read the activation state", code);
    }
    if (status.receipt_outstanding) {
        (void)printf("A deactivation receipt is waiting to be carried to the page "
                     "(run: receipts).\n");
    }
    switch (status.state) {
    case TAMGA_OFFLINE_STATE_INSTALLED:
        (void)printf("A bundle is installed%s.\n", status.has_expiry ? ", and it expires" : "");
        return 0;
    case TAMGA_OFFLINE_STATE_PENDING:
        /* Idempotent: this hands back the request the customer may already be carrying. */
        code = tamga_offline_activator_pending_request(activator, &request);
        if (code != TAMGA_OK) {
            return fail("cannot read the waiting request", code);
        }
        code = (TamgaErrorCode)show_request(request);
        tamga_offline_request_free(request);
        return (int)code;
    default:
        return start_over(activator);
    }
}

static int cmd_import(TamgaOfflineActivator *activator, const char *path) {
    size_t len = 0u;
    char *bundle = read_file(path, &len);
    TamgaOfflineVerified *verified = NULL;
    TamgaErrorCode code;

    if (bundle == NULL) {
        (void)fprintf(stderr, "offline_activation: cannot read %s\n", path);
        return 1;
    }
    code = tamga_offline_activator_import_bundle(activator, bundle, len, &verified);
    free(bundle);
    if (code != TAMGA_OK) {
        return fail("the bundle was refused", code);
    }
    (void)printf("Installed bundle %s.\n", tamga_offline_verified_jti(verified));
    tamga_offline_verified_free(verified);
    return 0;
}

static int cmd_verify(TamgaOfflineActivator *activator) {
    TamgaOfflineVerified *verified = NULL;
    TamgaErrorCode code = tamga_offline_activator_verify_installed(activator, &verified);

    if (code == TAMGA_ERR_STATE_TAMPERED) {
        (void)printf("The stored activation cannot be opened; starting over.\n");
        return start_over(activator);
    }
    if (code == TAMGA_ERR_CLOCK_ROLLBACK) {
        (void)fprintf(stderr,
                      "The clock is behind the latest time this device has seen. Correct it, or "
                      "import a renewal.\n");
        return 1;
    }
    if (code != TAMGA_OK) {
        return fail("the licence is not usable", code);
    }
    (void)printf("The licence is valid (bundle %s).\n", tamga_offline_verified_jti(verified));
    tamga_offline_verified_free(verified);
    return 0;
}

static int cmd_deactivate(TamgaOfflineActivator *activator) {
    TamgaOfflineReceipt *receipt = NULL;
    TamgaErrorCode code = tamga_offline_activator_create_deactivation_receipt(activator, &receipt);
    int rc;

    if (code != TAMGA_OK) {
        return fail("cannot hand the seat back", code);
    }
    rc = show_request(tamga_offline_receipt_request(receipt));
    tamga_offline_receipt_free(receipt);
    return rc;
}

static int cmd_receipts(TamgaOfflineActivator *activator) {
    TamgaOfflineReceiptList *list = NULL;
    TamgaErrorCode code = tamga_offline_activator_pending_receipts(activator, &list);
    size_t i;
    int rc = 0;

    if (code != TAMGA_OK) {
        return fail("cannot list the receipts", code);
    }
    (void)printf("%zu receipt(s) waiting.\n", tamga_offline_receipt_list_count(list));
    for (i = 0u; i < tamga_offline_receipt_list_count(list) && rc == 0; i++) {
        rc = show_request(tamga_offline_receipt_request(tamga_offline_receipt_list_at(list, i)));
    }
    tamga_offline_receipt_list_free(list);
    return rc;
}

int main(int argc, char **argv) {
    TamgaSigningKeySet *keys;
    tamga_hw_options hw_options;
    tamga_hw_fingerprint fingerprint;
    tamga_hw_report report;
    TamgaOfflineConfig config;
    TamgaOfflineActivator *activator = NULL;
    const char *command;
    char *licence_key;
    TamgaErrorCode code;
    int rc;

    if (argc < 5) {
        (void)fprintf(stderr,
                      "usage: %s <account-id> <product-id> <public-key-file> "
                      "start|import <bundle>|verify|deactivate|receipts\n",
                      argv[0]);
        return 2;
    }
    command = argv[4];
    licence_key = read_licence_key();
    if (licence_key == NULL) {
        (void)fprintf(stderr, "Set TAMGA_LICENSE_KEY or pipe the licence key on stdin.\n");
        return 2;
    }
    keys = key_set_from_file(argv[3]);
    if (keys == NULL) {
        (void)fprintf(stderr, "offline_activation: %s is not an ML-DSA-87 public key\n", argv[3]);
        return 1;
    }
    tamga_hw_options_init(&hw_options);
    tamga_hw_fingerprint_init(&fingerprint);
    tamga_hw_report_init(&report);
    code = tamga_hw_fingerprint_detect(argv[1], &hw_options, &fingerprint, &report);
    if (code != TAMGA_OK) {
        tamga_signing_key_set_free(keys);
        return fail("cannot fingerprint this machine", code);
    }

    tamga_offline_config_init(&config);
    config.account_id = argv[1];
    config.product_id = argv[2];
    config.license_key = licence_key;
    config.hw_fingerprint = &fingerprint;
    config.trusted_keys = keys;
    code = tamga_offline_activator_new(&config, &activator);
    tamga_signing_key_set_free(keys);
    if (code != TAMGA_OK) {
        return fail("cannot set up offline activation", code);
    }

    if (strcmp(command, "start") == 0) {
        rc = cmd_start(activator);
    } else if (strcmp(command, "import") == 0 && argc >= 6) {
        rc = cmd_import(activator, argv[5]);
    } else if (strcmp(command, "verify") == 0) {
        rc = cmd_verify(activator);
    } else if (strcmp(command, "deactivate") == 0) {
        rc = cmd_deactivate(activator);
    } else if (strcmp(command, "receipts") == 0) {
        rc = cmd_receipts(activator);
    } else {
        (void)fprintf(stderr, "offline_activation: unknown command %s\n", command);
        rc = 2;
    }
    tamga_offline_activator_free(activator);
    return rc;
}
