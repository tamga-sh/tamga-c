/*
 * bundle.h -- the offline bundle (`.tamga`): a signed envelope around an
 * encrypted licence file and machine file (module 21, section 19.3).
 *
 * The envelope is {enc, sig, alg} like a `.lic`, signed under its own FIPS 204
 * context so a licence file, machine file or offline proof can never be
 * replayed as a bundle. The signature covers the base64 STRING `enc` and is
 * checked before a byte of `enc` is decoded.
 */
#ifndef TAMGA_OFFLINE_BUNDLE_H
#define TAMGA_OFFLINE_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "offline/request.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/uuid.h"

#define TAMGA_OFFLINE_BUNDLE_PEM_HEADER "-----BEGIN TAMGA OFFLINE BUNDLE-----"
#define TAMGA_OFFLINE_BUNDLE_PEM_FOOTER "-----END TAMGA OFFLINE BUNDLE-----"
/* A bundle is about 30 KB; anything near this is not one. */
#define TAMGA_OFFLINE_MAX_BUNDLE_BYTES ((size_t)1024u * 1024u)

/* The one message every failure up to the signature check, and every shape
 * failure after it, carries. */
#define TAMGA_OFFLINE_BUNDLE_INVALID_MESSAGE "the offline bundle is not valid"

typedef enum TamgaOfflineKeyUse {
    /* A fresh bundle being imported: only keys that are still published as
     * active may vouch for it. */
    TAMGA_OFFLINE_KEYS_IMPORT = 0,
    /* A bundle already installed: any key in the set, so rotating a key in a
     * later release cannot brick it. */
    TAMGA_OFFLINE_KEYS_INSTALLED = 1
} TamgaOfflineKeyUse;

/* A bundle whose signature verified and whose payload decoded. */
typedef struct TamgaOfflineBundle {
    TamgaOfflineKind kind; /* ACTIVATE or RENEW */
    char jti[TAMGA_UUID_STRING_SIZE];
    int64_t iat;
    bool has_exp;
    int64_t exp;
    char *kid;
    char account_id[TAMGA_UUID_STRING_SIZE];
    char product_id[TAMGA_UUID_STRING_SIZE];
    char license_id[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
    char *fingerprint;
    char request_nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    char request_digest[TAMGA_OFFLINE_DIGEST_LEN + 1u];
    char *license_file;
    size_t license_file_len;
    char *machine_file;
    size_t machine_file_len;
    /* The bundle re-armoured from its signed members only; this is what the
     * activator stores, never the text that was imported. */
    char *canonical;
    size_t canonical_len;
} TamgaOfflineBundle;

/**
 * Steps 1-3 of the import order: size, envelope, signature, then the payload's
 * shape. Every failure up to and including the signature is one
 * TAMGA_ERR_OFFLINE_BUNDLE_INVALID with one fixed message; so is a payload that
 * is signed but malformed. Only an allocation failure is reported as itself.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_bundle_open(const char *text, size_t len,
                                                         const TamgaSigningKeySet *keys,
                                                         TamgaOfflineKeyUse key_use,
                                                         TamgaOfflineBundle **out);

void tamga_offline_bundle_free(TamgaOfflineBundle *bundle);

#endif /* TAMGA_OFFLINE_BUNDLE_H */
