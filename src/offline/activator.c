/*
 * activator.c -- building an activator, and the state I/O every operation shares.
 */
#include "offline/activator.h"

#include <stddef.h>
#include <string.h>

#include "checkout/key_set.h"
#include "checkout/verify_options.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/hw_internal.h"
#include "util/rfc3339.h"

#define SDK_ID "tamga-c/" TAMGA_VERSION_STRING

/* --- configuration ----------------------------------------------------------- */

void tamga_offline_config_init(TamgaOfflineConfig *config) {
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
}

static TamgaErrorCode config_error(const char *what) {
    return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID, "offline configuration: %s", what);
}

static bool is_plain_http_url(const char *url) {
    size_t i;
    bool http = strncmp(url, "http://", 7u) == 0 || strncmp(url, "https://", 8u) == 0;

    if (!http) {
        return false;
    }
    for (i = 0u; url[i] != '\0'; i++) {
        unsigned char c = (unsigned char)url[i];

        if (c == '#' || c == '?' || c <= 0x20u || c == 0x7fu) {
            return false;
        }
    }
    return true;
}

static void copy_label(char *dst, size_t cap, const char *src) {
    size_t len = strlen(src);

    if (len >= cap) {
        len = cap - 1u;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static TamgaErrorCode take_fingerprint(TamgaOfflineActivator *a, const TamgaOfflineConfig *c) {
    const char *value;

    if ((c->fingerprint != NULL) == (c->hw_fingerprint != NULL)) {
        return config_error("set exactly one of fingerprint and hw_fingerprint");
    }
    if (c->hw_fingerprint != NULL) {
        const char *source;

        if (c->hw_fingerprint->struct_size < TAMGA_HW_FINGERPRINT_MIN_SIZE ||
            !tamga_hw_fingerprint_is_bound(c->hw_fingerprint)) {
            return config_error("hw_fingerprint was not produced by tamga_hw_fingerprint_detect()");
        }
        source = tamga_hw_source_label(c->hw_fingerprint->source);
        if (source == NULL) {
            return config_error("hw_fingerprint has an unknown source");
        }
        value = c->hw_fingerprint->value;
        copy_label(a->scheme, sizeof(a->scheme), "tamga-hw-v1");
        copy_label(a->source, sizeof(a->source), source);
        a->has_source = true;
    } else {
        value = c->fingerprint;
        copy_label(a->scheme, sizeof(a->scheme), "custom");
    }
    if (!tamga_offline_fingerprint_is_acceptable(value)) {
        return config_error("the fingerprint is empty, longer than 255 bytes or not UTF-8");
    }
    a->fingerprint = tamga_strdup(value);
    if (a->fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the activator");
    }
    return TAMGA_OK;
}

static TamgaErrorCode take_backend(TamgaOfflineActivator *a, const TamgaOfflineConfig *c) {
    if (c->state_backend != NULL) {
        const TamgaOfflineStateBackend *b = c->state_backend;

        if (b->struct_size < sizeof(*b) || b->load == NULL || b->store == NULL) {
            return config_error("the state backend needs struct_size, load and store");
        }
        a->load = b->load;
        a->store = b->store;
        a->backend_user = b->user_data;
        return TAMGA_OK;
    }
    {
        char *dir = NULL;
        TamgaErrorCode code;

        if (c->state_dir != NULL) {
            code = tamga_offline_file_backend_new(c->state_dir, &a->file);
        } else {
            code = tamga_offline_default_state_dir(a->account_id, a->product_id, &dir);
            if (code == TAMGA_OK) {
                code = tamga_offline_file_backend_new(dir, &a->file);
            }
            tamga_free(dir);
        }
        if (code != TAMGA_OK) {
            return code;
        }
    }
    a->load = tamga_offline_file_backend_load;
    a->store = tamga_offline_file_backend_store;
    a->backend_user = a->file;
    return TAMGA_OK;
}

static TamgaErrorCode take_config(TamgaOfflineActivator *a, const TamgaOfflineConfig *c) {
    TamgaErrorCode code;
    int64_t tolerance = c->rollback_tolerance_secs;

    if (c->account_id == NULL || !tamga_uuid_normalize(c->account_id, a->account_id)) {
        return config_error("account_id is missing or not a UUID");
    }
    if (c->product_id == NULL || !tamga_uuid_normalize(c->product_id, a->product_id)) {
        return config_error("product_id is missing or not a UUID");
    }
    if (c->license_key == NULL || c->license_key[0] == '\0') {
        return config_error("license_key is missing or empty");
    }
    if (c->trusted_keys == NULL || tamga_key_set_count(c->trusted_keys) == 0u) {
        return config_error("trusted_keys is missing or empty");
    }
    if (c->license_id != NULL) {
        if (!tamga_uuid_normalize(c->license_id, a->license_id)) {
            return config_error("license_id is not a UUID");
        }
        a->has_license_id = true;
    }
    if (tolerance == 0) {
        tolerance = TAMGA_OFFLINE_DEFAULT_TOLERANCE_SECS;
    }
    if (tolerance < TAMGA_OFFLINE_MIN_TOLERANCE_SECS ||
        tolerance > TAMGA_OFFLINE_MAX_TOLERANCE_SECS) {
        return config_error("rollback_tolerance_secs must be between 60 and 3600");
    }
    a->tolerance = tolerance;
    if (c->page_base_url != NULL && !is_plain_http_url(c->page_base_url)) {
        return config_error("page_base_url must be an http(s) URL without query or fragment");
    }
    tamga_verify_options_defaults(&a->verify, 0);
    if (c->verify_options != NULL) {
        code = tamga_verify_options_resolve(c->verify_options, &a->verify);
        if (code != TAMGA_OK) {
            return code;
        }
        if (a->verify.expected_product_id != NULL) {
            char expected[TAMGA_UUID_STRING_SIZE];

            if (!tamga_uuid_normalize(a->verify.expected_product_id, expected) ||
                strcmp(expected, a->product_id) != 0) {
                return config_error("verify_options expect a different product");
            }
        }
    }
    code = take_fingerprint(a, c);
    if (code != TAMGA_OK) {
        return code;
    }
    a->license_key_len = strlen(c->license_key);
    a->license_key = tamga_strdup(c->license_key);
    a->page_base_url = (c->page_base_url != NULL) ? tamga_strdup(c->page_base_url) : NULL;
    if (a->license_key == NULL || (c->page_base_url != NULL && a->page_base_url == NULL)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the activator");
    }
    code = tamga_key_set_clone(c->trusted_keys, &a->keys);
    if (code != TAMGA_OK) {
        return code;
    }
    a->clock = c->clock;
    a->clock_user = c->clock_user_data;
    code = take_backend(a, c);
    if (code != TAMGA_OK) {
        return code;
    }
    return tamga_offline_sealer_init(&a->sealer, a->license_key, a->account_id, a->product_id,
                                     a->fingerprint);
}

TamgaErrorCode tamga_offline_activator_new(const TamgaOfflineConfig *config,
                                           TamgaOfflineActivator **out) {
    TamgaOfflineActivator *activator;
    TamgaOfflineConfig local;
    TamgaErrorCode code;

    tamga_error_clear();
    if (out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (config == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    if (!tamga_options_size_is_valid(config->struct_size, sizeof(void *)) ||
        config->struct_size < offsetof(TamgaOfflineConfig, clock_user_data)) {
        return config_error("struct_size is not set; call tamga_offline_config_init() first");
    }
    /* Read only what the caller's build knew about; later members default. */
    memset(&local, 0, sizeof(local));
    memcpy(&local, config,
           (config->struct_size < sizeof(local)) ? config->struct_size : sizeof(local));
    activator = (TamgaOfflineActivator *)tamga_calloc(1u, sizeof(*activator));
    if (activator == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the activator");
    }
    code = take_config(activator, &local);
    if (code != TAMGA_OK) {
        tamga_offline_activator_free(activator);
        return code;
    }
    *out = activator;
    return TAMGA_OK;
}

void tamga_offline_activator_free(TamgaOfflineActivator *activator) {
    if (activator == NULL) {
        return;
    }
    if (activator->license_key != NULL) {
        tamga_secure_free(activator->license_key, activator->license_key_len);
    }
    tamga_offline_sealer_wipe(&activator->sealer);
    if (activator->fingerprint != NULL) {
        tamga_secure_free(activator->fingerprint, strlen(activator->fingerprint));
    }
    tamga_free(activator->page_base_url);
    tamga_signing_key_set_free(activator->keys);
    tamga_offline_file_backend_free(activator->file);
    tamga_free(activator);
}

/* --- state I/O ---------------------------------------------------------------- */

TamgaErrorCode tamga_activator_now(const TamgaOfflineActivator *activator, int64_t *out) {
    int64_t now = 0;

    if (activator->clock != NULL) {
        now = activator->clock(activator->clock_user);
        if (now < 0) {
            return tamga_error_set(TAMGA_ERR_UNKNOWN, "the configured clock could not be read");
        }
    } else if (!tamga_time_now_unix(&now)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "the system clock could not be read");
    }
    *out = now;
    return TAMGA_OK;
}

static TamgaErrorCode backend_error(const TamgaOfflineStateResult *result, const char *what) {
    return tamga_error_set(TAMGA_ERR_STATE_BACKEND, "the offline state %s failed%s%s", what,
                           (result->message[0] != '\0') ? ": " : "", result->message);
}

TamgaErrorCode tamga_activator_load(const TamgaOfflineActivator *activator,
                                    TamgaOfflineState *state, bool *present) {
    TamgaOfflineStateResult result;
    TamgaOfflineStateStatus status;
    TamgaErrorCode code = TAMGA_OK;

    tamga_offline_state_init(state);
    *present = false;
    tamga_offline_state_result_init(&result);
    status = activator->load(activator->backend_user, &result);
    switch (status) {
    case TAMGA_OFFLINE_STATE_OK:
        if (!result.has_bytes) {
            code = tamga_error_set(TAMGA_ERR_STATE_BACKEND,
                                   "the offline state backend reported success without a record");
            break;
        }
        code = tamga_offline_unseal(&activator->sealer, result.bytes, result.len, state);
        *present = (code == TAMGA_OK);
        break;
    case TAMGA_OFFLINE_STATE_EMPTY:
        break;
    case TAMGA_OFFLINE_STATE_INVALID:
        code =
            tamga_error_set(TAMGA_ERR_STATE_TAMPERED, "the offline state is not a valid record%s%s",
                            (result.message[0] != '\0') ? ": " : "", result.message);
        break;
    case TAMGA_OFFLINE_STATE_ERROR:
    default:
        code = backend_error(&result, "read");
        break;
    }
    tamga_offline_state_result_clear(&result);
    return code;
}

#define LOCK_WAIT_MS 10000

TamgaErrorCode tamga_activator_lock(const TamgaOfflineActivator *activator, bool create_dir,
                                    TamgaActivatorLock *lock) {
    char message[TAMGA_OFFLINE_STATE_MESSAGE_CAP];

    lock->fs = NULL;
    if (activator->file == NULL) {
        return TAMGA_OK;
    }
    message[0] = '\0';
    if (tamga_offline_fs_lock(activator->file->dir, create_dir, LOCK_WAIT_MS, &lock->fs, message,
                              sizeof(message)) != TAMGA_OFFLINE_STATE_OK) {
        return tamga_error_set(TAMGA_ERR_STATE_BACKEND, "the offline state lock failed%s%s",
                               (message[0] != '\0') ? ": " : "", message);
    }
    if (lock->fs == NULL) {
        /* No directory and none was to be created: there is nothing to protect and
         * nothing a caller could safely write, so it must not believe it holds a lock. */
        return tamga_error_set(TAMGA_ERR_STATE_MISSING,
                               "the offline state directory does not exist");
    }
    return TAMGA_OK;
}

void tamga_activator_unlock(TamgaActivatorLock *lock) {
    tamga_offline_fs_unlock(lock->fs);
    lock->fs = NULL;
}

TamgaErrorCode tamga_activator_save(const TamgaOfflineActivator *activator,
                                    TamgaOfflineState *state) {
    TamgaOfflineStateResult result;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    TamgaErrorCode code;

    state->writes++;
    code = tamga_offline_seal(&activator->sealer, state, &sealed, &sealed_len);
    if (code != TAMGA_OK) {
        return code;
    }
    tamga_offline_state_result_init(&result);
    if (activator->store(activator->backend_user, sealed, sealed_len, &result) !=
        TAMGA_OFFLINE_STATE_OK) {
        code = backend_error(&result, "write");
    }
    tamga_offline_state_result_clear(&result);
    tamga_secure_free(sealed, sealed_len);
    return code;
}

int64_t tamga_offline_sat_add(int64_t a, int64_t b) {
    if (b >= 0) {
        return (a > INT64_MAX - b) ? INT64_MAX : a + b;
    }
    return (a < INT64_MIN - b) ? INT64_MIN : a + b;
}

TamgaErrorCode tamga_activator_trusted(const TamgaOfflineActivator *activator,
                                       const TamgaOfflineState *state, int64_t system_now,
                                       int64_t *out) {
    if (tamga_offline_sat_add(system_now, activator->tolerance) < state->high_water) {
        return tamga_error_set(TAMGA_ERR_CLOCK_ROLLBACK,
                               "the system clock is behind the latest time this device has seen "
                               "by more than %lld seconds; correct the clock, or import a renewal",
                               (long long)activator->tolerance);
    }
    *out = (system_now > state->high_water) ? system_now : state->high_water;
    return TAMGA_OK;
}

const TamgaOfflinePending *tamga_offline_live_pending(const TamgaOfflineState *state, int64_t now) {
    if (!state->has_pending) {
        return NULL;
    }
    if (now - state->pending.created > TAMGA_OFFLINE_PENDING_TTL_SECS ||
        state->pending.created - now > TAMGA_OFFLINE_PENDING_AHEAD_SECS) {
        return NULL;
    }
    return &state->pending;
}

/* --- requests -------------------------------------------------------------------- */

TamgaErrorCode tamga_activator_build_request(const TamgaOfflineActivator *activator,
                                             TamgaOfflineKind kind, const char *license_id,
                                             const char *machine_id,
                                             const TamgaOfflineMachineInfo *machine, int64_t iat,
                                             TamgaOfflineRequest **out) {
    TamgaOfflineRequestInputs in;
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    TamgaErrorCode code = tamga_offline_new_nonce(nonce);

    if (code != TAMGA_OK) {
        return code;
    }
    memset(&in, 0, sizeof(in));
    in.kind = kind;
    in.account_id = activator->account_id;
    in.product_id = activator->product_id;
    in.license_id = license_id;
    in.machine_id = machine_id;
    in.fingerprint = activator->fingerprint;
    in.scheme = activator->scheme;
    in.source = activator->has_source ? activator->source : NULL;
    in.machine = machine;
    in.nonce = nonce;
    in.iat = iat;
    in.sdk = SDK_ID;
    return tamga_offline_request_encode(&in, activator->page_base_url, out);
}

TamgaErrorCode tamga_activator_rewrap(const TamgaOfflineActivator *activator, TamgaOfflineKind kind,
                                      const char *text, const char *nonce,
                                      TamgaOfflineRequest **out) {
    return tamga_offline_request_wrap(kind, text, nonce, activator->account_id,
                                      activator->fingerprint, activator->page_base_url, out);
}
