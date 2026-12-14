/*
 * state.h -- the sealed local state of an offline activation: the pending
 * request, the installed bundle, the trusted-time high-water mark, the
 * deactivation receipts and tombstones.
 *
 * One record per (account, product), sealed with AES-256-GCM under a key
 * derived from the licence key and the device fingerprint. The plaintext layout
 * is this SDK's own, not a cross-SDK format. Sealing makes the record
 * tamper-evident to anybody without the licence key and fingerprint; it cannot
 * stop someone who restores an older copy of the whole file (see the README).
 */
#ifndef TAMGA_OFFLINE_STATE_H
#define TAMGA_OFFLINE_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto/hkdf.h"
#include "offline/request.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/uuid.h"

#define TAMGA_OFFLINE_STATE_VERSION 1
#define TAMGA_OFFLINE_MAX_TOMBSTONES 16u
#define TAMGA_OFFLINE_MAX_RECEIPTS 16u
/* The sealed record's own bound; the file backend refuses anything larger. */
#define TAMGA_OFFLINE_MAX_STATE_BYTES ((size_t)2u * 1024u * 1024u)
#define TAMGA_OFFLINE_SEAL_NONCE_LEN 12u
#define TAMGA_OFFLINE_SEAL_TAG_LEN 16u

/* An activation or renewal request waiting for its bundle. */
typedef struct TamgaOfflinePending {
    TamgaOfflineKind kind;
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    char digest[TAMGA_OFFLINE_DIGEST_LEN + 1u];
    int64_t created;
    /* The full request text, so a request lost on its way to the page can be
     * shown again instead of minting a new one. */
    char *text;
    bool has_license_id;
    char license_id[TAMGA_UUID_STRING_SIZE];
    bool has_machine_id;
    char machine_id[TAMGA_UUID_STRING_SIZE];
} TamgaOfflinePending;

/* A deactivation request handed out when the seat was given back. It lives
 * apart from the pending request so a later activation can never overwrite it:
 * only an explicit clear removes it. */
typedef struct TamgaOfflineStoredReceipt {
    char jti[TAMGA_UUID_STRING_SIZE];
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    char digest[TAMGA_OFFLINE_DIGEST_LEN + 1u];
    int64_t created;
    char *text;
    char license_id[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
} TamgaOfflineStoredReceipt;

/* The bundle in force. */
typedef struct TamgaOfflineInstalled {
    char *bundle;
    size_t bundle_len;
    char jti[TAMGA_UUID_STRING_SIZE];
    int64_t iat;
    bool has_exp;
    int64_t exp;
    char license_id[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
} TamgaOfflineInstalled;

typedef struct TamgaOfflineState {
    bool has_pending;
    TamgaOfflinePending pending;
    /* Outstanding receipts, oldest first. */
    TamgaOfflineStoredReceipt receipts[TAMGA_OFFLINE_MAX_RECEIPTS];
    size_t receipt_count;
    bool has_installed;
    TamgaOfflineInstalled installed;
    int64_t high_water;
    /* The last TAMGA_OFFLINE_MAX_TOMBSTONES deactivated bundle ids, oldest
     * first, without duplicates. */
    char tombstones[TAMGA_OFFLINE_MAX_TOMBSTONES][TAMGA_UUID_STRING_SIZE];
    size_t tombstone_count;
    uint64_t writes;
} TamgaOfflineState;

/** An empty record. */
void tamga_offline_state_init(TamgaOfflineState *state);
/** Frees everything the record owns and leaves it empty. */
void tamga_offline_state_clear(TamgaOfflineState *state);

/** Drops the pending request. */
void tamga_offline_state_clear_pending(TamgaOfflineState *state);
/** Drops the installed bundle. */
void tamga_offline_state_clear_installed(TamgaOfflineState *state);
/** Removes receipt `index`, keeping the order of the others. */
void tamga_offline_state_remove_receipt(TamgaOfflineState *state, size_t index);
/** Remembers a handed-back bundle id (once; the oldest is forgotten past 16). */
void tamga_offline_state_tombstone(TamgaOfflineState *state, const char *jti);
bool tamga_offline_state_is_tombstoned(const TamgaOfflineState *state, const char *jti);

/** Copies `text` into the pending slot; the rest of `pending` is the caller's.
 *  The slot owns the copy. False on allocation failure. */
TAMGA_NODISCARD bool tamga_offline_state_set_pending(TamgaOfflineState *state,
                                                     const TamgaOfflinePending *pending,
                                                     const char *text);
/** Appends a receipt (copying `text`); false when full or out of memory. */
TAMGA_NODISCARD bool tamga_offline_state_add_receipt(TamgaOfflineState *state,
                                                     const TamgaOfflineStoredReceipt *receipt,
                                                     const char *text);
/** Takes a copy of `bundle_text` as the installed bundle. */
TAMGA_NODISCARD bool tamga_offline_state_set_installed(TamgaOfflineState *state,
                                                       const TamgaOfflineInstalled *installed,
                                                       const char *bundle_text, size_t bundle_len);

/* --- sealing ---------------------------------------------------------------- */

typedef struct TamgaOfflineSealer {
    unsigned char key[TAMGA_FILE_KEY_LEN];
} TamgaOfflineSealer;

/** Derives the sealing key. Identifiers are canonical UUID strings. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_sealer_init(TamgaOfflineSealer *sealer,
                                                         const char *license_key,
                                                         const char *account_id,
                                                         const char *product_id,
                                                         const char *fingerprint);
void tamga_offline_sealer_wipe(TamgaOfflineSealer *sealer);

/**
 * Encrypts `plaintext` as `nonce(12) || ciphertext || tag(16)` under the given
 * nonce. Production code goes through tamga_offline_seal(), which draws a fresh
 * random nonce; a fixed one exists so the format can be pinned against another
 * implementation.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_seal_bytes(const TamgaOfflineSealer *sealer,
                                                        const unsigned char *nonce,
                                                        const unsigned char *plaintext,
                                                        size_t plaintext_len, unsigned char **out,
                                                        size_t *out_len);

/** Serialises and seals the record with a fresh random nonce. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_seal(const TamgaOfflineSealer *sealer,
                                                  const TamgaOfflineState *state,
                                                  unsigned char **out, size_t *out_len);

/** Decrypts and parses. Every failure -- authentication, size, shape, version --
 *  is TAMGA_ERR_STATE_TAMPERED, except an allocation failure. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_unseal(const TamgaOfflineSealer *sealer,
                                                    const unsigned char *bytes, size_t len,
                                                    TamgaOfflineState *out);

/** The plaintext JSON of a record (exposed for the tests). */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_state_encode(const TamgaOfflineState *state,
                                                          char **out, size_t *out_len);
TAMGA_NODISCARD TamgaErrorCode tamga_offline_state_decode(const char *json, size_t len,
                                                          TamgaOfflineState *out);

#endif /* TAMGA_OFFLINE_STATE_H */
