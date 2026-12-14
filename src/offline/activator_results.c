/*
 * activator_results.c -- the handles the activator returns: a verified bundle,
 * a deactivation receipt and a list of receipts.
 */
#include "offline/activator.h"

#include "tamga_mem.h"

void tamga_offline_verified_free(TamgaOfflineVerified *verified) {
    if (verified == NULL) {
        return;
    }
    tamga_license_file_free(verified->license);
    tamga_machine_file_free(verified->machine);
    tamga_free(verified->kid);
    tamga_free(verified);
}

const struct TamgaLicenseFile *
tamga_offline_verified_license(const TamgaOfflineVerified *verified) {
    return verified->license;
}

const struct TamgaMachineFile *
tamga_offline_verified_machine(const TamgaOfflineVerified *verified) {
    return verified->machine;
}

TamgaOfflineKind tamga_offline_verified_kind(const TamgaOfflineVerified *verified) {
    return verified->kind;
}

const char *tamga_offline_verified_jti(const TamgaOfflineVerified *verified) {
    return verified->jti;
}

const char *tamga_offline_verified_kid(const TamgaOfflineVerified *verified) {
    return verified->kid;
}

int64_t tamga_offline_verified_issued_at(const TamgaOfflineVerified *verified) {
    return verified->iat;
}

bool tamga_offline_verified_expires_at(const TamgaOfflineVerified *verified, int64_t *out) {
    if (!verified->has_exp) {
        return false;
    }
    if (out != NULL) {
        *out = verified->exp;
    }
    return true;
}

int64_t tamga_offline_verified_trusted_now(const TamgaOfflineVerified *verified) {
    return verified->trusted_now;
}

void tamga_offline_receipt_free(TamgaOfflineReceipt *receipt) {
    if (receipt == NULL) {
        return;
    }
    tamga_offline_request_free(receipt->request);
    tamga_free(receipt);
}

const char *tamga_offline_receipt_jti(const TamgaOfflineReceipt *receipt) {
    return receipt->jti;
}

const TamgaOfflineRequest *tamga_offline_receipt_request(const TamgaOfflineReceipt *receipt) {
    return receipt->request;
}

int64_t tamga_offline_receipt_created_at(const TamgaOfflineReceipt *receipt) {
    return receipt->created;
}

void tamga_offline_receipt_list_free(TamgaOfflineReceiptList *list) {
    size_t i;

    if (list == NULL) {
        return;
    }
    for (i = 0u; i < list->count; i++) {
        tamga_offline_receipt_free(list->items[i]);
    }
    tamga_free((void *)list->items);
    tamga_free(list);
}

size_t tamga_offline_receipt_list_count(const TamgaOfflineReceiptList *list) {
    return list->count;
}

const TamgaOfflineReceipt *tamga_offline_receipt_list_at(const TamgaOfflineReceiptList *list,
                                                         size_t index) {
    return (index < list->count) ? list->items[index] : NULL;
}
