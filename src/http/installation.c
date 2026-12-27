/*
 * installation.c -- the installation identity and the sequenced heartbeat.
 *
 * The identity and the latest heartbeat sequence live in ONE caller-stored
 * record, so a copied data directory carries both and the server can see the
 * copy. The boot nonce is the opposite: it belongs to the running process and
 * is never stored.
 */
#include <string.h>

#if !defined(_WIN32)
#include <sys/types.h>
#include <unistd.h>
#endif

#include "crypto/sha256.h"
#include "http/client.h"
#include "offline/backend.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/buf.h"
#include "util/hex.h"
#include "util/hw_internal.h"
#include "util/lock.h"
#include "util/random.h"
#include "util/uuid.h"

#define IDENTITY_FILE_NAME "installation-identity-c-v1.bin"
#define FINGERPRINT_PREFIX "tamga-install-v1:"
#define SEQUENCE_MAX 128u
#define BOOT_BYTES 16u
#define BOOT_SIZE ((2u * BOOT_BYTES) + 1u)
/* The lock is held across a heartbeat request, so a sharer has to outwait a
 * slow one and its retries. */
#define LOCK_WAIT_MS 120000

struct TamgaInstallationIdentity {
    char id[TAMGA_UUID_STRING_SIZE];
    char fingerprint[TAMGA_FINGERPRINT_SIZE];
    TamgaOfflineStateBackend backend;
    TamgaOfflineFileBackend *file; /* NULL for a caller's backend */
    TamgaLock lock;
};

/* What the record holds beside the id. The sequence belongs to one machine: a
 * sequence sent for another one would look like a forged value to the server. */
typedef struct IdentityRecord {
    char id[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
    char sequence[SEQUENCE_MAX + 1u];
} IdentityRecord;

/* --- the boot nonce ------------------------------------------------------ */

static bool boot_nonce(char out[BOOT_SIZE]) {
    static TamgaLock lock = TAMGA_LOCK_INIT;
    static char nonce[BOOT_SIZE];
    static unsigned long owner;
    unsigned char bytes[BOOT_BYTES];
    unsigned long pid;
    bool ok = true;

#if defined(_WIN32)
    pid = (unsigned long)GetCurrentProcessId();
#else
    pid = (unsigned long)getpid();
#endif
    tamga_lock_acquire(&lock);
    /* A forked child is another process and must not share the parent's. */
    if (nonce[0] == '\0' || owner != pid) {
        ok = tamga_os_random(bytes, sizeof(bytes));
        if (ok) {
            tamga_hex_encode(bytes, sizeof(bytes), nonce);
            owner = pid;
        }
    }
    if (ok) {
        memcpy(out, nonce, BOOT_SIZE);
    }
    tamga_lock_release(&lock);
    return ok;
}

/* --- the record ---------------------------------------------------------- */

static TamgaErrorCode backend_failed(const TamgaOfflineStateResult *result, const char *verb) {
    return tamga_error_set(TAMGA_ERR_STATE_BACKEND, "could not %s the installation identity%s%s",
                           verb, (result->message[0] != '\0') ? ": " : "", result->message);
}

static bool copy_bounded(char *out, size_t cap, const TamgaJson *value) {
    size_t len = 0u;
    const char *text = tamga_json_as_string(value, &len);

    if (text == NULL || len >= cap || strlen(text) != len) {
        return false;
    }
    memcpy(out, text, len + 1u);
    return true;
}

static TamgaErrorCode parse_record(const unsigned char *bytes, size_t len, IdentityRecord *out) {
    const char *parse_error = NULL;
    TamgaJson *root = tamga_json_parse((const char *)bytes, len, &parse_error);
    const TamgaJson *sequence;
    char id[TAMGA_UUID_STRING_SIZE + 1u];
    int64_t version = 0;
    bool ok;

    memset(out, 0, sizeof(*out));
    if (root == NULL && tamga_json_error_is_out_of_memory(parse_error)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not read the installation identity");
    }
    ok = tamga_json_as_int(tamga_json_object_get(root, "v"), &version) && version == 1 &&
         copy_bounded(id, sizeof(id), tamga_json_object_get(root, "installation_id")) &&
         tamga_uuid_normalize(id, out->id);
    sequence = tamga_json_object_get(root, "sequence");
    if (ok && sequence != NULL && !tamga_json_is_null(sequence)) {
        ok = copy_bounded(out->sequence, sizeof(out->sequence), sequence) &&
             copy_bounded(out->machine_id, sizeof(out->machine_id),
                          tamga_json_object_get(root, "machine_id"));
    }
    tamga_json_free(root);
    if (!ok) {
        return tamga_error_set(TAMGA_ERR_STATE_TAMPERED,
                               "the stored record is not an installation identity");
    }
    return TAMGA_OK;
}

/* TAMGA_OK with `*out_found` false when nothing is stored. */
static TamgaErrorCode load_record(const TamgaInstallationIdentity *identity, IdentityRecord *out,
                                  bool *out_found) {
    TamgaOfflineStateResult result;
    TamgaErrorCode code = TAMGA_OK;

    *out_found = false;
    tamga_offline_state_result_init(&result);
    switch (identity->backend.load(identity->backend.user_data, &result)) {
    case TAMGA_OFFLINE_STATE_EMPTY:
        break;
    case TAMGA_OFFLINE_STATE_OK:
        if (!result.has_bytes) {
            code = tamga_error_set(TAMGA_ERR_STATE_BACKEND,
                                   "the state backend reported a record and handed over none");
            break;
        }
        code = parse_record(result.bytes, result.len, out);
        *out_found = code == TAMGA_OK;
        break;
    case TAMGA_OFFLINE_STATE_INVALID:
        code = tamga_error_set(TAMGA_ERR_STATE_TAMPERED,
                               "the stored record is not an installation identity");
        break;
    case TAMGA_OFFLINE_STATE_ERROR:
    default:
        code = backend_failed(&result, "read");
        break;
    }
    tamga_offline_state_result_clear(&result);
    return code;
}

static bool set_string(TamgaJson *object, const char *key, const char *value) {
    return tamga_json_object_set(object, key, tamga_json_new_string(value, strlen(value)));
}

static TamgaErrorCode store_record(const TamgaInstallationIdentity *identity,
                                   const IdentityRecord *record) {
    TamgaOfflineStateResult result;
    TamgaErrorCode code = TAMGA_OK;
    TamgaJson *root = tamga_json_new_object();
    char *text = NULL;
    size_t len = 0u;

    if (root != NULL && tamga_json_object_set(root, "v", tamga_json_new_int(1)) &&
        set_string(root, "installation_id", record->id) &&
        (record->sequence[0] == '\0' || (set_string(root, "machine_id", record->machine_id) &&
                                         set_string(root, "sequence", record->sequence)))) {
        text = tamga_json_write(root, &len);
    }
    tamga_json_free(root);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY,
                               "could not write the installation identity");
    }
    tamga_offline_state_result_init(&result);
    if (identity->backend.store(identity->backend.user_data, (const unsigned char *)text, len,
                                &result) != TAMGA_OFFLINE_STATE_OK) {
        code = backend_failed(&result, "write");
    }
    tamga_offline_state_result_clear(&result);
    tamga_string_free(text);
    return code;
}

/* --- the handle ---------------------------------------------------------- */

TamgaErrorCode tamga_installation_fingerprint(const char *installation_id, char *out_fingerprint) {
    TamgaSha256 hash;
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char canonical[TAMGA_UUID_STRING_SIZE];

    tamga_error_clear();
    if (installation_id == NULL || out_fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    if (!tamga_uuid_normalize(installation_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "installation_id must be a UUID");
    }
    tamga_sha256_init(&hash);
    tamga_sha256_update(&hash, FINGERPRINT_PREFIX, sizeof(FINGERPRINT_PREFIX) - 1u);
    tamga_sha256_update(&hash, canonical, strlen(canonical));
    tamga_sha256_final(&hash, digest);
    tamga_hex_encode(digest, sizeof(digest), out_fingerprint);
    return TAMGA_OK;
}

static TamgaErrorCode new_installation_id(char out[TAMGA_UUID_STRING_SIZE]) {
    TamgaUuid uuid;

    if (!tamga_os_random(uuid.bytes, sizeof(uuid.bytes))) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "no operating-system entropy was available");
    }
    uuid.bytes[6] = (unsigned char)((uuid.bytes[6] & 0x0Fu) | 0x40u);
    uuid.bytes[8] = (unsigned char)((uuid.bytes[8] & 0x3Fu) | 0x80u);
    tamga_uuid_format(&uuid, out);
    return TAMGA_OK;
}

/* The file backend's cross-process lock; a caller's backend has none. */
static TamgaErrorCode lock_record(const TamgaInstallationIdentity *identity,
                                  TamgaOfflineFsLock **out) {
    char message[TAMGA_OFFLINE_STATE_MESSAGE_CAP] = "";

    *out = NULL;
    if (identity->file != NULL &&
        tamga_offline_fs_lock(identity->file->dir, true, LOCK_WAIT_MS, out, message,
                              sizeof(message)) != TAMGA_OFFLINE_STATE_OK) {
        return tamga_error_set(TAMGA_ERR_STATE_BACKEND, "the state directory lock failed%s%s",
                               (message[0] != '\0') ? ": " : "", message);
    }
    return TAMGA_OK;
}

/* Loads the record or creates it. The directory lock keeps two processes
 * starting together from minting two identities. */
static TamgaErrorCode load_or_create(TamgaInstallationIdentity *identity) {
    TamgaOfflineFsLock *fs = NULL;
    IdentityRecord record;
    bool found = false;
    TamgaErrorCode code = lock_record(identity, &fs);

    if (code != TAMGA_OK) {
        return code;
    }
    code = load_record(identity, &record, &found);
    if (code == TAMGA_OK && !found) {
        memset(&record, 0, sizeof(record));
        code = new_installation_id(record.id);
        if (code == TAMGA_OK) {
            code = store_record(identity, &record);
        }
        /* A caller's backend has no lock: adopt whatever is stored now, which
         * is another process's id if it wrote after this one. */
        if (code == TAMGA_OK) {
            code = load_record(identity, &record, &found);
        }
        if (code == TAMGA_OK && !found) {
            code = tamga_error_set(TAMGA_ERR_STATE_BACKEND,
                                   "the state backend did not keep the installation identity");
        }
    }
    if (code == TAMGA_OK) {
        memcpy(identity->id, record.id, sizeof(identity->id));
        code = tamga_installation_fingerprint(identity->id, identity->fingerprint);
    }
    tamga_offline_fs_unlock(fs);
    return code;
}

/* Takes ownership of `file` on every path. */
static TamgaErrorCode open_identity(const TamgaOfflineStateBackend *backend,
                                    TamgaOfflineFileBackend *file,
                                    TamgaInstallationIdentity **out) {
    TamgaInstallationIdentity *identity =
        (TamgaInstallationIdentity *)tamga_calloc(1u, sizeof(*identity));
    TamgaErrorCode code;

    if (identity == NULL) {
        tamga_offline_file_backend_free(file);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the identity");
    }
    tamga_lock_init(&identity->lock);
    identity->file = file;
    tamga_offline_state_backend_init(&identity->backend);
    identity->backend.user_data = backend->user_data;
    identity->backend.load = backend->load;
    identity->backend.store = backend->store;

    code = load_or_create(identity);
    if (code != TAMGA_OK) {
        tamga_installation_identity_free(identity);
        return code;
    }
    *out = identity;
    return TAMGA_OK;
}

TamgaErrorCode tamga_installation_identity_open(const TamgaOfflineStateBackend *backend,
                                                TamgaInstallationIdentity **out) {
    tamga_error_clear();
    if (backend == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (backend->struct_size < sizeof(*backend) || backend->load == NULL ||
        backend->store == NULL) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the state backend needs tamga_offline_state_backend_init() and "
                               "both callbacks");
    }
    return open_identity(backend, NULL, out);
}

TamgaErrorCode tamga_installation_identity_open_dir(const char *state_dir,
                                                    TamgaInstallationIdentity **out) {
    TamgaOfflineStateBackend backend;
    TamgaOfflineFileBackend *file = NULL;
    TamgaErrorCode code;

    tamga_error_clear();
    if (state_dir == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    code = tamga_offline_file_backend_new_named(state_dir, IDENTITY_FILE_NAME, &file);
    if (code != TAMGA_OK) {
        return code;
    }
    tamga_offline_state_backend_init(&backend);
    backend.user_data = file;
    backend.load = tamga_offline_file_backend_load;
    backend.store = tamga_offline_file_backend_store;
    return open_identity(&backend, file, out);
}

void tamga_installation_identity_free(TamgaInstallationIdentity *identity) {
    if (identity == NULL) {
        return;
    }
    tamga_offline_file_backend_free(identity->file);
    tamga_lock_destroy(&identity->lock);
    tamga_secure_free(identity, sizeof(*identity));
}

const char *tamga_installation_identity_id(const TamgaInstallationIdentity *identity) {
    return (identity == NULL) ? NULL : identity->id;
}

const char *tamga_installation_identity_fingerprint(const TamgaInstallationIdentity *identity) {
    return (identity == NULL) ? NULL : identity->fingerprint;
}

/* --- activation ---------------------------------------------------------- */

TamgaErrorCode tamga_client_activate_machine_installation(
    TamgaClient *client, const char *license_id, const TamgaInstallationIdentity *identity,
    const char *options_json, const char *scope_json, bool auto_delete_on_overage,
    TamgaResponse **out_response) {
    TamgaJson *claim;
    char *stamped = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    if (identity == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "identity is required");
    }
    status = tamga_activate_precheck(client, license_id, identity->fingerprint);
    if (status != TAMGA_OK) {
        return status;
    }
    claim = tamga_json_new_object();
    if (claim == NULL || !set_string(claim, "scheme", "tamga-install-v1") ||
        !set_string(claim, "source", "installation-id")) {
        tamga_json_free(claim);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }
    status = tamga_stamp_fingerprint_claim(options_json, claim, &stamped);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_activate_machine_with_options(client, license_id, identity->fingerprint, stamped,
                                                 scope_json, auto_delete_on_overage, out_response);
    tamga_string_free(stamped);
    return status;
}

/* --- the sequenced heartbeat --------------------------------------------- */

static char *heartbeat_body(const char *sequence, const char *boot) {
    TamgaJson *root = tamga_json_new_object();
    TamgaJson *meta = tamga_json_new_object();
    char *text = NULL;

    if (root == NULL || meta == NULL) {
        tamga_json_free(root);
        tamga_json_free(meta);
        return NULL;
    }
    if (!tamga_json_object_set(root, "meta", meta)) {
        tamga_json_free(root);
        return NULL;
    }
    if (tamga_json_object_set(meta, "sequence",
                              (sequence[0] == '\0')
                                  ? tamga_json_new_null()
                                  : tamga_json_new_string(sequence, strlen(sequence))) &&
        set_string(meta, "boot", boot)) {
        text = tamga_json_write(root, NULL);
    }
    tamga_json_free(root);
    return text;
}

static TamgaErrorCode ping_locked(TamgaClient *client, const char *machine_id, const char *path,
                                  TamgaInstallationIdentity *identity,
                                  TamgaResponse **out_response) {
    IdentityRecord record;
    const TamgaJson *next;
    char boot[BOOT_SIZE];
    char *body;
    bool found = false;
    TamgaErrorCode status = load_record(identity, &record, &found);

    if (status != TAMGA_OK) {
        return status;
    }
    if (!found || strcmp(record.id, identity->id) != 0 ||
        strcmp(record.machine_id, machine_id) != 0) {
        memset(&record, 0, sizeof(record));
    }
    if (!boot_nonce(boot)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "no operating-system entropy was available");
    }
    body = heartbeat_body(record.sequence, boot);
    if (body == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "POST", path, NULL, body, NULL, true, out_response);
    tamga_string_free(body);
    if (status != TAMGA_OK) {
        return status;
    }

    /* A server without sequences answers no `meta.sequence`: keep what is stored. */
    next = tamga_json_object_get(tamga_json_object_get((*out_response)->json, "meta"), "sequence");
    if (next == NULL || tamga_json_is_null(next)) {
        return TAMGA_OK;
    }
    if (!copy_bounded(record.sequence, sizeof(record.sequence), next)) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the server returned an unusable heartbeat sequence");
    }
    memcpy(record.id, identity->id, sizeof(record.id));
    memcpy(record.machine_id, machine_id, sizeof(record.machine_id));
    return store_record(identity, &record);
}

TamgaErrorCode tamga_client_ping_heartbeat_sequence(TamgaClient *client, const char *machine_id,
                                                    TamgaInstallationIdentity *identity,
                                                    TamgaResponse **out_response) {
    char canonical[TAMGA_UUID_STRING_SIZE];
    TamgaBuf buf;
    char *path;
    TamgaOfflineFsLock *fs = NULL;
    TamgaErrorCode status;

    if (identity == NULL) {
        return tamga_client_ping_heartbeat(client, machine_id, out_response);
    }
    tamga_error_clear();
    if (client == NULL || machine_id == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_response = NULL;
    if (!tamga_uuid_normalize(machine_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "machine_id must be a UUID");
    }
    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, "/machines/");
    tamga_buf_append_str(&buf, canonical);
    tamga_buf_append_str(&buf, "/actions/ping-heartbeat");
    path = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    /* Held across the request: two concurrent pings would present one sequence.
     * The directory lock extends that to other processes sharing the record. */
    tamga_lock_acquire(&identity->lock);
    status = lock_record(identity, &fs);
    if (status == TAMGA_OK) {
        status = ping_locked(client, canonical, path, identity, out_response);
        tamga_offline_fs_unlock(fs);
    }
    tamga_lock_release(&identity->lock);
    tamga_string_free(path);
    return status;
}

const char *tamga_response_heartbeat_sequence_status(const TamgaResponse *response) {
    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    return tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(response->json, "meta"), "sequence_status"),
        NULL);
}
