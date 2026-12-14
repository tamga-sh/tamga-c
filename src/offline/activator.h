/*
 * activator.h -- the offline activator's private layout, shared by the file that
 * owns its lifecycle (activator.c) and the one that implements its operations
 * (activator_flow.c).
 */
#ifndef TAMGA_OFFLINE_ACTIVATOR_H
#define TAMGA_OFFLINE_ACTIVATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "offline/backend.h"
#include "offline/state.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/uuid.h"

#define TAMGA_OFFLINE_DEFAULT_TOLERANCE_SECS 300
#define TAMGA_OFFLINE_MIN_TOLERANCE_SECS 60
#define TAMGA_OFFLINE_MAX_TOLERANCE_SECS 3600
/* A pending request older than this is gone; one made this far ahead of now was
 * made while the clock ran fast and is not live either (A23). */
#define TAMGA_OFFLINE_PENDING_TTL_SECS ((int64_t)30 * 24 * 60 * 60)
#define TAMGA_OFFLINE_PENDING_AHEAD_SECS ((int64_t)300)
/* A bundle's iat may trail its request's creation by this much (clock slack). */
#define TAMGA_OFFLINE_PENDING_CLOCK_SLACK_SECS 300
/* A bundle issued this far ahead of the trusted time is "not yet valid". */
#define TAMGA_OFFLINE_ISSUED_AT_SKEW_SECS 60
#define TAMGA_OFFLINE_PERSIST_INTERVAL_SECS 60
/* The page refuses requests older than 30 days; a receipt is re-minted at 7 (A21). */
#define TAMGA_OFFLINE_RECEIPT_REMINT_SECS ((int64_t)7 * 24 * 60 * 60)

#define TAMGA_OFFLINE_SCHEME_MAX 32u

struct TamgaOfflineActivator {
    char account_id[TAMGA_UUID_STRING_SIZE];
    char product_id[TAMGA_UUID_STRING_SIZE];
    char *license_key;
    size_t license_key_len;
    char *fingerprint;
    char scheme[TAMGA_OFFLINE_SCHEME_MAX];
    char source[TAMGA_OFFLINE_SCHEME_MAX];
    bool has_source;
    bool has_license_id;
    char license_id[TAMGA_UUID_STRING_SIZE];
    TamgaSigningKeySet *keys;
    TamgaOfflineStateLoadFn load;
    TamgaOfflineStateStoreFn store;
    void *backend_user;
    TamgaOfflineFileBackend *file;
    char *page_base_url;
    int64_t tolerance;
    TamgaOfflineClockFn clock;
    void *clock_user;
    TamgaVerifyOptions verify;
    TamgaOfflineSealer sealer;
};

/* a + b clamped to the int64 range, for either sign of `b`: a clock value is the
 * caller's, and adding a tolerance to the largest one must not be undefined behaviour. */
int64_t tamga_offline_sat_add(int64_t a, int64_t b);

/* The clock reading; fails when it cannot be read. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_now(const TamgaOfflineActivator *activator,
                                                   int64_t *out);

/* Loads and authenticates the record. An absent record is an empty one with
 * *present == false. STATE_TAMPERED, STATE_BACKEND on failure. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_load(const TamgaOfflineActivator *activator,
                                                    TamgaOfflineState *state, bool *present);

/* The exclusive lock every read-modify-write holds from its load to its store
 * (A27). The built-in file backend takes the directory's advisory lock; a custom
 * backend serialises itself (the lock is then a no-op). Wait is bounded. With `create_dir`
 * false a state directory that does not exist yet is not made (nothing to protect). */
typedef struct TamgaActivatorLock {
    TamgaOfflineFsLock *fs;
} TamgaActivatorLock;

TAMGA_NODISCARD TamgaErrorCode tamga_activator_lock(const TamgaOfflineActivator *activator,
                                                    bool create_dir, TamgaActivatorLock *lock);
void tamga_activator_unlock(TamgaActivatorLock *lock);

/* Counts the write, seals and stores. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_save(const TamgaOfflineActivator *activator,
                                                    TamgaOfflineState *state);

/* max(system_now, high_water), or CLOCK_ROLLBACK when the clock trails the
 * high-water mark by more than the tolerance. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_trusted(const TamgaOfflineActivator *activator,
                                                       const TamgaOfflineState *state,
                                                       int64_t system_now, int64_t *out);

/* The pending request when it is live at `now` (neither expired nor made in the
 * future); NULL otherwise. */
const TamgaOfflinePending *tamga_offline_live_pending(const TamgaOfflineState *state, int64_t now);

/* A request built from the activator's identity. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_build_request(
    const TamgaOfflineActivator *activator, TamgaOfflineKind kind, const char *license_id,
    const char *machine_id, const TamgaOfflineMachineInfo *machine, int64_t iat,
    TamgaOfflineRequest **out);

/* A stored request text shown again. */
TAMGA_NODISCARD TamgaErrorCode tamga_activator_rewrap(const TamgaOfflineActivator *activator,
                                                      TamgaOfflineKind kind, const char *text,
                                                      const char *nonce, TamgaOfflineRequest **out);

/* --- result handles ---------------------------------------------------------- */

struct TamgaOfflineVerified {
    struct TamgaLicenseFile *license;
    struct TamgaMachineFile *machine;
    TamgaOfflineKind kind;
    char jti[TAMGA_UUID_STRING_SIZE];
    char *kid;
    int64_t iat;
    bool has_exp;
    int64_t exp;
    int64_t trusted_now;
};

struct TamgaOfflineReceipt {
    char jti[TAMGA_UUID_STRING_SIZE];
    TamgaOfflineRequest *request;
    int64_t created;
};

struct TamgaOfflineReceiptList {
    size_t count;
    TamgaOfflineReceipt **items;
};

#endif /* TAMGA_OFFLINE_ACTIVATOR_H */
