/*
 * activator_flow.c -- the activator's operations: requests, import, the start-up
 * check, deactivation receipts and status.
 *
 * Every operation loads the record, decides, and writes it back before it
 * returns anything the caller will act on, so a crash in between leaves the
 * state on the safe side.
 */
#include <stdint.h>
#include <string.h>

#include "crypto/ct.h"
#include "offline/activator.h"
#include "offline/bundle.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/uuid.h"

/* What a read pass found out about writing (A36b). Every mutating call first runs
 * without the state lock and without creating anything; only a pass that says a
 * write is due takes the lock, and runs again on a freshly loaded record. */
typedef enum WriteNeed {
    WRITE_NONE = 0,
    /* The answer is complete without it (a re-minted receipt not yet persisted). */
    WRITE_OPTIONAL = 1,
    /* The call is not done until it has written. */
    WRITE_REQUIRED = 2
} WriteNeed;

static TamgaErrorCode null_argument(void) {
    return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
}

static TamgaErrorCode bundle_invalid(void) {
    return tamga_error_set(TAMGA_ERR_OFFLINE_BUNDLE_INVALID, "%s",
                           TAMGA_OFFLINE_BUNDLE_INVALID_MESSAGE);
}

static TamgaErrorCode oom(void) {
    return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the offline state");
}

static int64_t max_i64(int64_t a, int64_t b) {
    return (a > b) ? a : b;
}

static bool secrets_equal(const char *a, const char *b) {
    size_t len = strlen(a);

    return len == strlen(b) && tamga_ct_memeq(a, b, len);
}

/* The time pending requests are judged at: ahead of the clock only by what the
 * high-water mark says, never behind it. Unlike trusted time it never fails. */
static int64_t live_now(const TamgaOfflineState *state, int64_t system_now) {
    return max_i64(system_now, state->high_water);
}

/* --- creating requests ---------------------------------------------------------- */

static bool same_ids(const TamgaOfflinePending *p, const char *license_id, const char *machine_id) {
    if (p->has_license_id != (license_id != NULL) || p->has_machine_id != (machine_id != NULL)) {
        return false;
    }
    return (license_id == NULL || strcmp(p->license_id, license_id) == 0) &&
           (machine_id == NULL || strcmp(p->machine_id, machine_id) == 0);
}

static TamgaErrorCode store_pending(const TamgaOfflineActivator *a, TamgaOfflineState *state,
                                    const TamgaOfflineRequest *request, int64_t created,
                                    const char *license_id, const char *machine_id) {
    TamgaOfflinePending pending;

    memset(&pending, 0, sizeof(pending));
    pending.kind = request->kind;
    memcpy(pending.nonce, request->nonce, sizeof(pending.nonce));
    memcpy(pending.digest, request->digest, sizeof(pending.digest));
    pending.created = created;
    if (license_id != NULL) {
        pending.has_license_id = true;
        memcpy(pending.license_id, license_id, TAMGA_UUID_STRING_SIZE);
    }
    if (machine_id != NULL) {
        pending.has_machine_id = true;
        memcpy(pending.machine_id, machine_id, TAMGA_UUID_STRING_SIZE);
    }
    if (!tamga_offline_state_set_pending(state, &pending, request->text)) {
        return oom();
    }
    return tamga_activator_save(a, state);
}

static TamgaErrorCode create_request_locked(TamgaOfflineActivator *a, TamgaOfflineKind kind,
                                            const TamgaOfflineMachineInfo *machine,
                                            TamgaOfflineRequest **out, bool write,
                                            WriteNeed *need) {
    TamgaOfflineState state;
    TamgaOfflineRequest *request = NULL;
    const TamgaOfflinePending *live;
    const char *license_id = NULL;
    const char *machine_id = NULL;
    bool present = false;
    int64_t now = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    if (kind != TAMGA_OFFLINE_ACTIVATE && kind != TAMGA_OFFLINE_RENEW) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID,
                               "ask for an activation or a renewal; a deactivation goes through "
                               "create_deactivation_receipt");
    }
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code == TAMGA_ERR_STATE_TAMPERED && kind == TAMGA_OFFLINE_ACTIVATE) {
        if (!write) {
            *need = WRITE_REQUIRED;
            return TAMGA_OK;
        }
        /* The deliberate reset: see the header. */
        tamga_offline_state_clear(&state);
        tamga_offline_state_init(&state);
        code = TAMGA_OK;
    }
    if (code != TAMGA_OK) {
        tamga_offline_state_clear(&state);
        return code;
    }
    if (kind == TAMGA_OFFLINE_ACTIVATE && state.has_installed) {
        code = tamga_error_set(TAMGA_ERR_OFFLINE_ALREADY_INSTALLED,
                               "a bundle is already installed; renew it or deactivate it first");
        goto done;
    }
    if (kind == TAMGA_OFFLINE_RENEW) {
        if (!state.has_installed) {
            code = tamga_error_set(TAMGA_ERR_STATE_MISSING, "nothing is installed to renew");
            goto done;
        }
        license_id = state.installed.license_id;
        machine_id = state.installed.machine_id;
    } else if (a->has_license_id) {
        license_id = a->license_id;
    }
    live = tamga_offline_live_pending(&state, live_now(&state, now));
    if (live != NULL && live->kind == kind && same_ids(live, license_id, machine_id)) {
        code = tamga_activator_rewrap(a, live->kind, live->text, live->nonce, out);
        goto done;
    }
    if (!write) {
        *need = WRITE_REQUIRED;
        goto done;
    }
    code = tamga_activator_build_request(a, kind, license_id, machine_id, machine, now, &request);
    if (code != TAMGA_OK) {
        goto done;
    }
    code = store_pending(a, &state, request, now, license_id, machine_id);
    if (code != TAMGA_OK) {
        goto done;
    }
    *out = request;
    request = NULL;
done:
    tamga_offline_request_free(request);
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_create_request(TamgaOfflineActivator *a,
                                                      TamgaOfflineKind kind,
                                                      const TamgaOfflineMachineInfo *machine,
                                                      TamgaOfflineRequest **out) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = create_request_locked(a, kind, machine, out, false, &need);
    if (code != TAMGA_OK || need == WRITE_NONE) {
        return code;
    }
    /* Only an activation starts a record; every other call finds one or fails. */
    code = tamga_activator_lock(a, kind == TAMGA_OFFLINE_ACTIVATE, &lock);
    if (code != TAMGA_OK) {
        return code;
    }
    code = create_request_locked(a, kind, machine, out, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

TamgaErrorCode tamga_offline_activator_pending_request(TamgaOfflineActivator *a,
                                                       TamgaOfflineRequest **out) {
    TamgaOfflineState state;
    const TamgaOfflinePending *live;
    bool present = false;
    int64_t now = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code != TAMGA_OK) {
        tamga_offline_state_clear(&state);
        return code;
    }
    live = tamga_offline_live_pending(&state, live_now(&state, now));
    if (live == NULL) {
        code = tamga_error_set(TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST, "no request is waiting");
    } else {
        code = tamga_activator_rewrap(a, live->kind, live->text, live->nonce, out);
    }
    tamga_offline_state_clear(&state);
    return code;
}

static TamgaErrorCode discard_pending_locked(TamgaOfflineActivator *a, bool write,
                                             WriteNeed *need) {
    TamgaOfflineState state;
    bool present = false;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL) {
        return null_argument();
    }
    code = tamga_activator_load(a, &state, &present);
    if (code == TAMGA_OK && state.has_pending) {
        if (!write) {
            *need = WRITE_REQUIRED;
        } else {
            tamga_offline_state_clear_pending(&state);
            code = tamga_activator_save(a, &state);
        }
    }
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_discard_pending(TamgaOfflineActivator *a) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL) {
        return null_argument();
    }
    code = discard_pending_locked(a, false, &need);
    if (code != TAMGA_OK || need == WRITE_NONE) {
        return code;
    }
    code = tamga_activator_lock(a, false, &lock);
    if (code != TAMGA_OK) {
        return code;
    }
    code = discard_pending_locked(a, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

/* --- verifying bundles ------------------------------------------------------------ */

static TamgaErrorCode check_identity(const TamgaOfflineActivator *a, const TamgaOfflineBundle *b) {
    if (strcmp(b->account_id, a->account_id) != 0) {
        return bundle_invalid();
    }
    if (strcmp(b->product_id, a->product_id) != 0) {
        /* A37: a signed bundle for another product is as unusable as one for
         * another account, and answers the same way. */
        return bundle_invalid();
    }
    if (!secrets_equal(b->fingerprint, a->fingerprint)) {
        return tamga_error_set(TAMGA_ERR_FINGERPRINT_MISMATCH,
                               "the bundle was issued for another device");
    }
    return TAMGA_OK;
}

/* The files in a bundle at the trusted time, tied back to the signed envelope
 * that carries them (A8). */
static TamgaErrorCode verify_files(const TamgaOfflineActivator *a, const TamgaOfflineBundle *b,
                                   int64_t trusted_now, TamgaOfflineVerified **out) {
    TamgaVerifyOptions options = a->verify;
    TamgaOfflineVerified *v;
    char license_id[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
    int64_t exp = 0;
    bool has_exp;
    TamgaErrorCode code;

    options.now_unix = trusted_now;
    options.require_encrypted = true;
    options.expected_product_id = a->product_id;
    v = (TamgaOfflineVerified *)tamga_calloc(1u, sizeof(*v));
    if (v == NULL) {
        return oom();
    }
    code = tamga_verify_license_and_machine(b->license_file, b->license_file_len, b->machine_file,
                                            b->machine_file_len, a->license_key, a->fingerprint,
                                            a->keys, &options, &v->license, &v->machine);
    if (code != TAMGA_OK) {
        tamga_offline_verified_free(v);
        return code;
    }
    has_exp = tamga_machine_file_expires_at(v->machine, &exp);
    if (!tamga_uuid_normalize(tamga_license_file_id(v->license), license_id) ||
        !tamga_uuid_normalize(tamga_machine_file_id(v->machine), machine_id) ||
        strcmp(license_id, b->license_id) != 0 || strcmp(machine_id, b->machine_id) != 0 ||
        has_exp != b->has_exp || (has_exp && exp != b->exp)) {
        tamga_offline_verified_free(v);
        return bundle_invalid();
    }
    v->kind = b->kind;
    memcpy(v->jti, b->jti, sizeof(v->jti));
    v->kid = tamga_strdup(b->kid);
    v->iat = b->iat;
    v->has_exp = b->has_exp;
    v->exp = b->exp;
    v->trusted_now = trusted_now;
    if (v->kid == NULL) {
        tamga_offline_verified_free(v);
        return oom();
    }
    *out = v;
    return TAMGA_OK;
}

static TamgaErrorCode check_answers_pending(const TamgaOfflineState *state,
                                            const TamgaOfflineBundle *b, int64_t now) {
    const TamgaOfflinePending *pending;

    /* Ahead of the pending check so a bundle handed back through a receipt says
     * "revoked" instead of being pre-empted by the receipt being the pending request. */
    if (tamga_offline_state_is_tombstoned(state, b->jti)) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_BUNDLE_REVOKED,
                               "this bundle was handed back and cannot be installed again");
    }
    pending = tamga_offline_live_pending(state, live_now(state, now));
    if (pending == NULL) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST,
                               "no request is waiting for a bundle");
    }
    if (pending->kind != b->kind || !secrets_equal(pending->nonce, b->request_nonce) ||
        !secrets_equal(pending->digest, b->request_digest) ||
        b->iat < pending->created - TAMGA_OFFLINE_PENDING_CLOCK_SLACK_SECS) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_NONCE_MISMATCH,
                               "this bundle does not answer the waiting request");
    }
    return TAMGA_OK;
}

/* Defence in depth (A26): an installed bundle that was handed back is never
 * trusted, whatever restored it. */
static TamgaErrorCode check_not_revoked(const TamgaOfflineState *state) {
    if (state->has_installed && tamga_offline_state_is_tombstoned(state, state->installed.jti)) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_BUNDLE_REVOKED,
                               "the installed bundle was handed back");
    }
    return TAMGA_OK;
}

static TamgaErrorCode check_continuity(const TamgaOfflineActivator *a,
                                       const TamgaOfflineState *state,
                                       const TamgaOfflineBundle *b) {
    if (b->kind == TAMGA_OFFLINE_RENEW) {
        if (!state->has_installed || strcmp(state->installed.license_id, b->license_id) != 0 ||
            strcmp(state->installed.machine_id, b->machine_id) != 0 ||
            b->iat <= state->installed.iat) {
            return tamga_error_set(TAMGA_ERR_OFFLINE_BUNDLE_OUTDATED,
                                   "this renewal is not newer than the installed bundle");
        }
    }
    if (a->has_license_id && strcmp(a->license_id, b->license_id) != 0) {
        return tamga_error_set(TAMGA_ERR_LICENSE_MISMATCH,
                               "the bundle is for another licence than the configured one");
    }
    return TAMGA_OK;
}

static TamgaErrorCode not_yet_valid(void) {
    return tamga_error_set(TAMGA_ERR_FILE_NOT_YET_VALID,
                           "the bundle was issued in this device's future; check the clock");
}

static TamgaErrorCode install(const TamgaOfflineActivator *a, TamgaOfflineState *state,
                              const TamgaOfflineBundle *b, int64_t trusted) {
    TamgaOfflineInstalled installed;
    size_t i;

    memset(&installed, 0, sizeof(installed));
    memcpy(installed.jti, b->jti, sizeof(installed.jti));
    installed.iat = b->iat;
    installed.has_exp = b->has_exp;
    installed.exp = b->exp;
    memcpy(installed.license_id, b->license_id, sizeof(installed.license_id));
    memcpy(installed.machine_id, b->machine_id, sizeof(installed.machine_id));
    if (!tamga_offline_state_set_installed(state, &installed, b->canonical, b->canonical_len)) {
        return oom();
    }
    tamga_offline_state_clear_pending(state);
    /* A40: a receipt says "this device disabled itself". An activation or renewal
     * for the same machine makes that false, so it must not stay submittable. The
     * removal rides the same locked write as the install; other machines' receipts
     * stay. */
    for (i = state->receipt_count; i > 0u; i--) {
        if (strcmp(state->receipts[i - 1u].machine_id, b->machine_id) == 0) {
            tamga_offline_state_remove_receipt(state, i - 1u);
        }
    }
    /* May go down: a fresh bundle is better evidence of the time than a mark a
     * wrong clock may have inflated, and importing one is how a device recovers
     * from a stuck CLOCK_ROLLBACK. */
    state->high_water = trusted;
    return tamga_activator_save(a, state);
}

static TamgaErrorCode import_bundle_locked(TamgaOfflineActivator *a, const char *text, size_t len,
                                           TamgaOfflineVerified **out, bool write,
                                           WriteNeed *need) {
    TamgaOfflineState state;
    TamgaOfflineBundle *bundle = NULL;
    TamgaOfflineVerified *verified = NULL;
    bool present = false;
    int64_t now = 0;
    int64_t trusted;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = tamga_offline_bundle_open(text, len, a->keys, TAMGA_OFFLINE_KEYS_IMPORT, &bundle);
    if (code != TAMGA_OK) {
        return code;
    }
    code = check_identity(a, bundle);
    if (code != TAMGA_OK) {
        goto bundle_only;
    }
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        goto bundle_only;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code != TAMGA_OK) {
        tamga_offline_state_clear(&state);
        goto bundle_only;
    }
    code = check_answers_pending(&state, bundle, now);
    if (code == TAMGA_OK && bundle->kind == TAMGA_OFFLINE_ACTIVATE && state.has_installed) {
        code = tamga_error_set(TAMGA_ERR_OFFLINE_ALREADY_INSTALLED,
                               "a bundle is already installed; renew it or deactivate it first");
    }
    if (code == TAMGA_OK) {
        code = check_continuity(a, &state, bundle);
    }
    if (code == TAMGA_OK &&
        bundle->iat > tamga_offline_sat_add(now, TAMGA_OFFLINE_ISSUED_AT_SKEW_SECS)) {
        code = not_yet_valid();
    }
    if (code == TAMGA_OK) {
        trusted = max_i64(now, bundle->iat);
        code = verify_files(a, bundle, trusted, &verified);
        if (code == TAMGA_OK && !write) {
            /* Only reachable when a request appeared after the peek: do it again under the lock. */
            *need = WRITE_REQUIRED;
            tamga_offline_verified_free(verified);
            verified = NULL;
        } else if (code == TAMGA_OK) {
            code = install(a, &state, bundle, trusted);
        }
    }
    tamga_offline_state_clear(&state);
    if (code != TAMGA_OK) {
        tamga_offline_verified_free(verified);
        verified = NULL;
    }
    *out = verified;
bundle_only:
    tamga_offline_bundle_free(bundle);
    return code;
}

/* Whether an unlocked read of the record finds a request still waiting. Any
 * trouble reads as "no": the unlocked pass then reports the real error. */
static bool has_live_pending(TamgaOfflineActivator *a) {
    TamgaOfflineState state;
    bool present = false;
    int64_t now = 0;
    bool live = false;

    if (tamga_activator_now(a, &now) != TAMGA_OK) {
        return false;
    }
    if (tamga_activator_load(a, &state, &present) == TAMGA_OK) {
        live = tamga_offline_live_pending(&state, live_now(&state, now)) != NULL;
    }
    tamga_offline_state_clear(&state);
    tamga_error_clear();
    return live;
}

TamgaErrorCode tamga_offline_activator_import_bundle(TamgaOfflineActivator *a, const char *text,
                                                     size_t len, TamgaOfflineVerified **out) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    /* A35: with no live pending request the import can only refuse, so it runs
     * without the lock and without touching the disk; the refusal keeps its place
     * in the documented order of errors. */
    if (!has_live_pending(a)) {
        code = import_bundle_locked(a, text, len, out, false, &need);
        if (need == WRITE_NONE) {
            return code;
        }
        *out = NULL;
    }
    code = tamga_activator_lock(a, false, &lock);
    if (code != TAMGA_OK) {
        return code;
    }
    code = import_bundle_locked(a, text, len, out, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

/* Raises the stored high-water mark to `now` (A27). Under the lock the record
 * is read again and only the mark is raised on that fresh copy: the record
 * verify_installed loaded may be minutes of verification old, and writing it
 * back would undo whatever another process saved since. */
static TamgaErrorCode raise_high_water(const TamgaOfflineActivator *a, int64_t now,
                                       const char *verified_jti, bool *overtaken) {
    TamgaActivatorLock lock;
    TamgaOfflineState fresh;
    bool present = false;
    TamgaErrorCode code = tamga_activator_lock(a, false, &lock);

    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &fresh, &present);
    if (code == TAMGA_OK && (!present || !fresh.has_installed)) {
        code = tamga_error_set(TAMGA_ERR_STATE_MISSING, "no offline bundle is installed");
    }
    if (code == TAMGA_OK) {
        code = check_not_revoked(&fresh);
    }
    if (code == TAMGA_OK && strcmp(fresh.installed.jti, verified_jti) != 0) {
        /* A34: success is never reported for a bundle that is no longer the
         * installed one. A34b: the caller verifies what is installed now, once. */
        *overtaken = true;
        code = tamga_error_set(TAMGA_ERR_STATE_MISSING,
                               "the installed bundle changed while it was being verified");
    }
    if (code == TAMGA_OK && now > fresh.high_water) {
        fresh.high_water = now;
        code = tamga_activator_save(a, &fresh);
    }
    tamga_offline_state_clear(&fresh);
    tamga_activator_unlock(&lock);
    return code;
}

static TamgaErrorCode verify_installed_once(TamgaOfflineActivator *a, TamgaOfflineVerified **out,
                                            bool *overtaken) {
    TamgaOfflineState state;
    TamgaOfflineBundle *bundle = NULL;
    TamgaOfflineVerified *verified = NULL;
    bool present = false;
    int64_t now = 0;
    int64_t trusted = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    /* One reading of the clock for the whole call (A20). */
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code == TAMGA_OK && (!present || !state.has_installed)) {
        code = tamga_error_set(TAMGA_ERR_STATE_MISSING, "no offline bundle is installed");
    }
    if (code == TAMGA_OK) {
        code = check_not_revoked(&state);
    }
    if (code == TAMGA_OK) {
        code = tamga_activator_trusted(a, &state, now, &trusted);
    }
    if (code == TAMGA_OK) {
        /* Any key in the set: a key retired in a later release must not brick a
         * bundle that was good when it was installed. */
        code = tamga_offline_bundle_open(state.installed.bundle, state.installed.bundle_len,
                                         a->keys, TAMGA_OFFLINE_KEYS_INSTALLED, &bundle);
    }
    if (code == TAMGA_OK) {
        code = check_identity(a, bundle);
    }
    if (code == TAMGA_OK &&
        bundle->iat > tamga_offline_sat_add(trusted, TAMGA_OFFLINE_ISSUED_AT_SKEW_SECS)) {
        code = not_yet_valid();
    }
    if (code == TAMGA_OK) {
        code = verify_files(a, bundle, trusted, &verified);
    }
    if (code == TAMGA_OK &&
        now >= tamga_offline_sat_add(state.high_water, TAMGA_OFFLINE_PERSIST_INTERVAL_SECS)) {
        code = raise_high_water(a, now, state.installed.jti, overtaken);
    }
    if (code != TAMGA_OK) {
        tamga_offline_verified_free(verified);
        verified = NULL;
    }
    *out = verified;
    tamga_offline_bundle_free(bundle);
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_verify_installed(TamgaOfflineActivator *a,
                                                        TamgaOfflineVerified **out) {
    bool overtaken = false;
    TamgaErrorCode code = verify_installed_once(a, out, &overtaken);

    if (overtaken) {
        /* A renewal landed while this call verified the old bundle: verify the
         * new one from the fresh record. One retry, never a loop. */
        overtaken = false;
        code = verify_installed_once(a, out, &overtaken);
        if (overtaken) {
            /* A34c: overtaken again. The record is not missing; it keeps changing
             * under this call, and the answer to that is another call. */
            code =
                tamga_error_set(TAMGA_ERR_STATE_BACKEND, "offline state changed again; call again");
        }
    }
    return code;
}

/* --- deactivation receipts ---------------------------------------------------------- */

static TamgaErrorCode make_receipt(const TamgaOfflineActivator *a,
                                   const TamgaOfflineStoredReceipt *stored,
                                   TamgaOfflineReceipt **out) {
    TamgaOfflineReceipt *receipt;
    TamgaErrorCode code;

    receipt = (TamgaOfflineReceipt *)tamga_calloc(1u, sizeof(*receipt));
    if (receipt == NULL) {
        return oom();
    }
    code = tamga_activator_rewrap(a, TAMGA_OFFLINE_DEACTIVATE, stored->text, stored->nonce,
                                  &receipt->request);
    if (code != TAMGA_OK) {
        tamga_free(receipt);
        return code;
    }
    memcpy(receipt->jti, stored->jti, sizeof(receipt->jti));
    receipt->created = stored->created;
    if (out == NULL) {
        tamga_offline_receipt_free(receipt);
        return null_argument();
    }
    *out = receipt;
    return TAMGA_OK;
}

/* A receipt shown again after seven days, or dated more than 300 s ahead of the
 * clock (A28), is made anew (A21): same bundle, licence
 * and machine, fresh nonce and time. The page refuses requests older than 30 days,
 * and a receipt that outlived that would strand the seat it frees. */
static TamgaErrorCode remint_if_stale(const TamgaOfflineActivator *a,
                                      TamgaOfflineStoredReceipt *stored, int64_t now,
                                      bool *changed) {
    TamgaOfflineRequest *request = NULL;
    char *text;
    TamgaErrorCode code;

    if (now - stored->created <= TAMGA_OFFLINE_RECEIPT_REMINT_SECS &&
        stored->created - now <= TAMGA_OFFLINE_PENDING_AHEAD_SECS) {
        return TAMGA_OK;
    }
    code = tamga_activator_build_request(a, TAMGA_OFFLINE_DEACTIVATE, stored->license_id,
                                         stored->machine_id, NULL, now, &request);
    if (code != TAMGA_OK) {
        return code;
    }
    text = tamga_strdup(request->text);
    if (text == NULL) {
        tamga_offline_request_free(request);
        return oom();
    }
    tamga_free(stored->text);
    stored->text = text;
    memcpy(stored->nonce, request->nonce, sizeof(stored->nonce));
    memcpy(stored->digest, request->digest, sizeof(stored->digest));
    stored->created = now;
    *changed = true;
    tamga_offline_request_free(request);
    return TAMGA_OK;
}

/* A36: a receipt must always be readable, so a re-mint that cannot be written
 * is shown anyway; the next call that can write keeps it. */
static void persist_reminted(const TamgaOfflineActivator *a, TamgaOfflineState *state) {
    if (tamga_activator_save(a, state) != TAMGA_OK) {
        tamga_error_clear();
    }
}

static TamgaErrorCode hand_back(const TamgaOfflineActivator *a, TamgaOfflineState *state,
                                int64_t now, TamgaOfflineReceipt **out) {
    TamgaOfflineStoredReceipt stored;
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code;

    if (state->receipt_count >= TAMGA_OFFLINE_MAX_RECEIPTS) {
        return tamga_error_set(
            TAMGA_ERR_OFFLINE_RECEIPT_LIMIT,
            "too many deactivation receipts are waiting; deliver and clear some");
    }
    code = tamga_activator_build_request(a, TAMGA_OFFLINE_DEACTIVATE, state->installed.license_id,
                                         state->installed.machine_id, NULL, now, &request);
    if (code != TAMGA_OK) {
        return code;
    }
    memset(&stored, 0, sizeof(stored));
    memcpy(stored.jti, state->installed.jti, sizeof(stored.jti));
    memcpy(stored.nonce, request->nonce, sizeof(stored.nonce));
    memcpy(stored.digest, request->digest, sizeof(stored.digest));
    stored.created = now;
    memcpy(stored.license_id, state->installed.license_id, sizeof(stored.license_id));
    memcpy(stored.machine_id, state->installed.machine_id, sizeof(stored.machine_id));
    if (!tamga_offline_state_add_receipt(state, &stored, request->text)) {
        tamga_offline_request_free(request);
        return oom();
    }
    tamga_offline_request_free(request);
    tamga_offline_state_tombstone(state, state->installed.jti);
    tamga_offline_state_clear_installed(state);
    /* A renewal waiting for the seat just handed back can never complete. */
    if (state->has_pending && state->pending.kind == TAMGA_OFFLINE_RENEW) {
        tamga_offline_state_clear_pending(state);
    }
    /* Stored first, shown after: a crash in between leaves the licence disabled
     * locally, the safe direction. */
    code = tamga_activator_save(a, state);
    if (code != TAMGA_OK) {
        return code;
    }
    return make_receipt(a, &state->receipts[state->receipt_count - 1u], out);
}

static TamgaErrorCode create_deactivation_receipt_locked(TamgaOfflineActivator *a,
                                                         TamgaOfflineReceipt **out, bool write,
                                                         WriteNeed *need) {
    TamgaOfflineState state;
    bool present = false;
    bool changed = false;
    int64_t now = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code == TAMGA_OK && !present) {
        code = tamga_error_set(TAMGA_ERR_STATE_MISSING, "nothing is installed to hand back");
    }
    if (code == TAMGA_OK && state.has_installed) {
        if (write) {
            code = hand_back(a, &state, now, out);
        } else {
            *need = WRITE_REQUIRED;
        }
    } else if (code == TAMGA_OK) {
        TamgaOfflineStoredReceipt *last;

        if (state.receipt_count == 0u) {
            code = tamga_error_set(TAMGA_ERR_STATE_MISSING, "nothing is installed to hand back");
        } else {
            last = &state.receipts[state.receipt_count - 1u];
            code = remint_if_stale(a, last, live_now(&state, now), &changed);
            if (code == TAMGA_OK && changed) {
                if (write) {
                    persist_reminted(a, &state);
                } else {
                    *need = WRITE_OPTIONAL;
                }
            }
            if (code == TAMGA_OK) {
                code = make_receipt(a, last, out);
            }
        }
    }
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_create_deactivation_receipt(TamgaOfflineActivator *a,
                                                                   TamgaOfflineReceipt **out) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = create_deactivation_receipt_locked(a, out, false, &need);
    if (code != TAMGA_OK || need == WRITE_NONE) {
        return code;
    }
    code = tamga_activator_lock(a, false, &lock);
    if (code != TAMGA_OK) {
        if (need == WRITE_OPTIONAL) {
            /* A36b: the re-minted receipt is shown even when it cannot be kept. */
            tamga_error_clear();
            return TAMGA_OK;
        }
        return code;
    }
    tamga_offline_receipt_free(*out);
    *out = NULL;
    code = create_deactivation_receipt_locked(a, out, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

static TamgaErrorCode pending_receipts_locked(TamgaOfflineActivator *a,
                                              TamgaOfflineReceiptList **out, bool write,
                                              WriteNeed *need) {
    TamgaOfflineState state;
    TamgaOfflineReceiptList *list = NULL;
    bool present = false;
    bool changed = false;
    int64_t now = 0;
    size_t i;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    for (i = 0u; code == TAMGA_OK && i < state.receipt_count; i++) {
        code = remint_if_stale(a, &state.receipts[i], live_now(&state, now), &changed);
    }
    if (code == TAMGA_OK && changed) {
        if (write) {
            persist_reminted(a, &state);
        } else {
            *need = WRITE_OPTIONAL;
        }
    }
    if (code == TAMGA_OK) {
        list = (TamgaOfflineReceiptList *)tamga_calloc(1u, sizeof(*list));
        if (list == NULL) {
            tamga_offline_state_clear(&state);
            return oom();
        }
    }
    if (code == TAMGA_OK && list != NULL && state.receipt_count > 0u) {
        list->items =
            (TamgaOfflineReceipt **)tamga_calloc(state.receipt_count, sizeof(*list->items));
        if (list->items == NULL) {
            code = oom();
        }
    }
    for (i = 0u; code == TAMGA_OK && i < state.receipt_count; i++) {
        code = make_receipt(a, &state.receipts[i], &list->items[i]);
        if (code == TAMGA_OK) {
            list->count++;
        }
    }
    if (code == TAMGA_OK) {
        *out = list;
    } else {
        tamga_offline_receipt_list_free(list);
    }
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_pending_receipts(TamgaOfflineActivator *a,
                                                        TamgaOfflineReceiptList **out) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    *out = NULL;
    code = pending_receipts_locked(a, out, false, &need);
    if (code != TAMGA_OK || need == WRITE_NONE) {
        return code;
    }
    code = tamga_activator_lock(a, false, &lock);
    if (code != TAMGA_OK) {
        /* A36b: listing never fails for want of a lock; the re-made receipts are
         * returned and nothing is persisted. */
        tamga_error_clear();
        return TAMGA_OK;
    }
    tamga_offline_receipt_list_free(*out);
    *out = NULL;
    code = pending_receipts_locked(a, out, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

static TamgaErrorCode clear_deactivation_receipt_locked(TamgaOfflineActivator *a, const char *jti,
                                                        bool write, WriteNeed *need) {
    TamgaOfflineState state;
    char id[TAMGA_UUID_STRING_SIZE];
    bool present = false;
    size_t i;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || jti == NULL) {
        return null_argument();
    }
    if (!tamga_uuid_normalize(jti, id)) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID, "the bundle id is not a UUID");
    }
    code = tamga_activator_load(a, &state, &present);
    for (i = 0u; code == TAMGA_OK && i < state.receipt_count; i++) {
        if (strcmp(state.receipts[i].jti, id) == 0) {
            if (!write) {
                *need = WRITE_REQUIRED;
            } else {
                tamga_offline_state_remove_receipt(&state, i);
                code = tamga_activator_save(a, &state);
            }
            break;
        }
    }
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_clear_deactivation_receipt(TamgaOfflineActivator *a,
                                                                  const char *jti) {
    TamgaActivatorLock lock;
    WriteNeed need = WRITE_NONE;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || jti == NULL) {
        return null_argument();
    }
    code = clear_deactivation_receipt_locked(a, jti, false, &need);
    if (code != TAMGA_OK || need == WRITE_NONE) {
        return code;
    }
    code = tamga_activator_lock(a, false, &lock);
    if (code != TAMGA_OK) {
        return code;
    }
    code = clear_deactivation_receipt_locked(a, jti, true, &need);
    tamga_activator_unlock(&lock);
    return code;
}

/* --- time and status ------------------------------------------------------------------ */

TamgaErrorCode tamga_offline_activator_trusted_now(TamgaOfflineActivator *a, int64_t *out) {
    TamgaOfflineState state;
    bool present = false;
    int64_t now = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || out == NULL) {
        return null_argument();
    }
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code == TAMGA_OK) {
        if (present) {
            code = tamga_activator_trusted(a, &state, now, out);
        } else {
            *out = now;
        }
    }
    tamga_offline_state_clear(&state);
    return code;
}

TamgaErrorCode tamga_offline_activator_status(TamgaOfflineActivator *a,
                                              TamgaOfflineStatus *status) {
    TamgaOfflineState state;
    const TamgaOfflinePending *live;
    bool present = false;
    int64_t now = 0;
    TamgaErrorCode code;

    tamga_error_clear();
    if (a == NULL || status == NULL) {
        return null_argument();
    }
    if (status->struct_size < sizeof(*status)) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "status->struct_size must be sizeof(TamgaOfflineStatus)");
    }
    memset(status, 0, sizeof(*status));
    status->struct_size = sizeof(*status);
    code = tamga_activator_now(a, &now);
    if (code != TAMGA_OK) {
        return code;
    }
    code = tamga_activator_load(a, &state, &present);
    if (code != TAMGA_OK) {
        tamga_offline_state_clear(&state);
        return code;
    }
    code = check_not_revoked(&state);
    if (code != TAMGA_OK) {
        tamga_offline_state_clear(&state);
        return code;
    }
    live = tamga_offline_live_pending(&state, live_now(&state, now));
    status->receipt_outstanding = state.receipt_count > 0u;
    if (state.has_installed) {
        status->state = TAMGA_OFFLINE_STATE_INSTALLED;
        status->has_expiry = state.installed.has_exp;
        status->expiry = state.installed.exp;
    } else if (live != NULL) {
        status->state = TAMGA_OFFLINE_STATE_PENDING;
        status->pending_kind = live->kind;
    } else if (state.receipt_count > 0u || state.tombstone_count > 0u) {
        status->state = TAMGA_OFFLINE_STATE_TOMBSTONED;
    } else {
        status->state = TAMGA_OFFLINE_STATE_NONE;
    }
    tamga_offline_state_clear(&state);
    return TAMGA_OK;
}
