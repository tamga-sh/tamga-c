/*
 * state.c -- the offline activation state record: the in-memory model, its JSON
 * plaintext and the AES-256-GCM seal around it.
 *
 * The seal's associated data is a fixed label, so a record can never be mistaken
 * for any other AES-GCM blob this library handles, and the key binds licence
 * key, account, product and fingerprint (see tamga_derive_offline_state_key()).
 */
#include "offline/state.h"

#include <string.h>

#include "crypto/gcm.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/hex.h"
#include "util/json.h"
#include "util/random.h"

static const unsigned char TAMGA_STATE_AAD[] = "tamga-offline-state/v1";
#define TAMGA_STATE_AAD_LEN (sizeof(TAMGA_STATE_AAD) - 1u)

/* --- the model ------------------------------------------------------------ */

void tamga_offline_state_init(TamgaOfflineState *state) {
    memset(state, 0, sizeof(*state));
}

void tamga_offline_state_clear_pending(TamgaOfflineState *state) {
    if (state->has_pending) {
        tamga_free(state->pending.text);
    }
    memset(&state->pending, 0, sizeof(state->pending));
    state->has_pending = false;
}

void tamga_offline_state_clear_installed(TamgaOfflineState *state) {
    if (state->has_installed) {
        tamga_secure_free(state->installed.bundle, state->installed.bundle_len);
    }
    memset(&state->installed, 0, sizeof(state->installed));
    state->has_installed = false;
}

void tamga_offline_state_remove_receipt(TamgaOfflineState *state, size_t index) {
    size_t i;

    if (index >= state->receipt_count) {
        return;
    }
    tamga_free(state->receipts[index].text);
    for (i = index; i + 1u < state->receipt_count; i++) {
        state->receipts[i] = state->receipts[i + 1u];
    }
    memset(&state->receipts[state->receipt_count - 1u], 0, sizeof(state->receipts[0]));
    state->receipt_count--;
}

void tamga_offline_state_clear(TamgaOfflineState *state) {
    tamga_offline_state_clear_pending(state);
    tamga_offline_state_clear_installed(state);
    while (state->receipt_count > 0u) {
        tamga_offline_state_remove_receipt(state, state->receipt_count - 1u);
    }
    tamga_offline_state_init(state);
}

bool tamga_offline_state_is_tombstoned(const TamgaOfflineState *state, const char *jti) {
    size_t i;

    for (i = 0u; i < state->tombstone_count; i++) {
        if (strcmp(state->tombstones[i], jti) == 0) {
            return true;
        }
    }
    return false;
}

void tamga_offline_state_tombstone(TamgaOfflineState *state, const char *jti) {
    size_t i;

    if (tamga_offline_state_is_tombstoned(state, jti)) {
        return;
    }
    if (state->tombstone_count == TAMGA_OFFLINE_MAX_TOMBSTONES) {
        for (i = 1u; i < state->tombstone_count; i++) {
            memcpy(state->tombstones[i - 1u], state->tombstones[i], TAMGA_UUID_STRING_SIZE);
        }
        state->tombstone_count--;
    }
    memcpy(state->tombstones[state->tombstone_count++], jti, TAMGA_UUID_STRING_SIZE);
}

static char *copy_string(const char *text) {
    return tamga_strdup(text);
}

bool tamga_offline_state_set_pending(TamgaOfflineState *state, const TamgaOfflinePending *pending,
                                     const char *text) {
    char *owned = copy_string(text);

    if (owned == NULL) {
        return false;
    }
    tamga_offline_state_clear_pending(state);
    state->pending = *pending;
    state->pending.text = owned;
    state->has_pending = true;
    return true;
}

bool tamga_offline_state_add_receipt(TamgaOfflineState *state,
                                     const TamgaOfflineStoredReceipt *receipt, const char *text) {
    char *owned;

    if (state->receipt_count >= TAMGA_OFFLINE_MAX_RECEIPTS) {
        return false;
    }
    owned = copy_string(text);
    if (owned == NULL) {
        return false;
    }
    state->receipts[state->receipt_count] = *receipt;
    state->receipts[state->receipt_count].text = owned;
    state->receipt_count++;
    return true;
}

bool tamga_offline_state_set_installed(TamgaOfflineState *state,
                                       const TamgaOfflineInstalled *installed,
                                       const char *bundle_text, size_t bundle_len) {
    char *owned = (char *)tamga_malloc(bundle_len + 1u);

    if (owned == NULL) {
        return false;
    }
    memcpy(owned, bundle_text, bundle_len);
    owned[bundle_len] = '\0';
    tamga_offline_state_clear_installed(state);
    state->installed = *installed;
    state->installed.bundle = owned;
    state->installed.bundle_len = bundle_len;
    state->has_installed = true;
    return true;
}

/* --- JSON plaintext --------------------------------------------------------- */

/* The object owns `item` whether or not the set succeeds (see json.h). */
static bool put(TamgaJson *object, const char *key, TamgaJson *item) {
    return tamga_json_object_set(object, key, item);
}

static bool put_str(TamgaJson *object, const char *key, const char *value) {
    return put(object, key, tamga_json_new_string(value, strlen(value)));
}

static bool put_int(TamgaJson *object, const char *key, int64_t value) {
    return put(object, key, tamga_json_new_int(value));
}

static bool put_opt_str(TamgaJson *object, const char *key, bool present, const char *value) {
    return present ? put_str(object, key, value) : put(object, key, tamga_json_new_null());
}

static TamgaJson *pending_json(const TamgaOfflinePending *p) {
    TamgaJson *o = tamga_json_new_object();

    if (o == NULL) {
        return NULL;
    }
    if (!put_str(o, "kind", tamga_offline_kind_name(p->kind)) || !put_str(o, "nonce", p->nonce) ||
        !put_str(o, "digest", p->digest) || !put_int(o, "created", p->created) ||
        !put_str(o, "text", p->text) ||
        !put_opt_str(o, "license_id", p->has_license_id, p->license_id) ||
        !put_opt_str(o, "machine_id", p->has_machine_id, p->machine_id)) {
        tamga_json_free(o);
        return NULL;
    }
    return o;
}

static TamgaJson *receipt_json(const TamgaOfflineStoredReceipt *r) {
    TamgaJson *o = tamga_json_new_object();

    if (o == NULL) {
        return NULL;
    }
    if (!put_str(o, "jti", r->jti) || !put_str(o, "nonce", r->nonce) ||
        !put_str(o, "digest", r->digest) || !put_int(o, "created", r->created) ||
        !put_str(o, "text", r->text) || !put_str(o, "license_id", r->license_id) ||
        !put_str(o, "machine_id", r->machine_id)) {
        tamga_json_free(o);
        return NULL;
    }
    return o;
}

static TamgaJson *installed_json(const TamgaOfflineInstalled *in) {
    TamgaJson *o = tamga_json_new_object();

    if (o == NULL) {
        return NULL;
    }
    if (!put_str(o, "bundle", in->bundle) || !put_str(o, "jti", in->jti) ||
        !put_int(o, "iat", in->iat) ||
        !(in->has_exp ? put_int(o, "exp", in->exp) : put(o, "exp", tamga_json_new_null())) ||
        !put_str(o, "license_id", in->license_id) || !put_str(o, "machine_id", in->machine_id)) {
        tamga_json_free(o);
        return NULL;
    }
    return o;
}

static TamgaJson *build_json(const TamgaOfflineState *s) {
    TamgaJson *root = tamga_json_new_object();
    TamgaJson *receipts = tamga_json_new_array();
    TamgaJson *tombstones = tamga_json_new_array();
    size_t i;
    bool ok = root != NULL && receipts != NULL && tombstones != NULL;

    ok = ok && put_int(root, "v", TAMGA_OFFLINE_STATE_VERSION);
    ok = ok &&
         put(root, "pending", s->has_pending ? pending_json(&s->pending) : tamga_json_new_null());
    for (i = 0u; ok && i < s->receipt_count; i++) {
        TamgaJson *item = receipt_json(&s->receipts[i]);

        /* array_append takes the item even when it fails, and NULL is refused. */
        ok = tamga_json_array_append(receipts, item);
    }
    if (ok) {
        ok = put(root, "receipts", receipts);
        receipts = NULL;
    }
    ok = ok && put(root, "installed",
                   s->has_installed ? installed_json(&s->installed) : tamga_json_new_null());
    ok = ok && put_int(root, "high_water", s->high_water);
    for (i = 0u; ok && i < s->tombstone_count; i++) {
        TamgaJson *item = tamga_json_new_string(s->tombstones[i], strlen(s->tombstones[i]));

        ok = tamga_json_array_append(tombstones, item);
    }
    if (ok) {
        ok = put(root, "tombstones", tombstones);
        tombstones = NULL;
    }
    ok = ok &&
         put_int(root, "writes", s->writes > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)s->writes);
    tamga_json_free(receipts);
    tamga_json_free(tombstones);
    if (!ok) {
        tamga_json_free(root);
        return NULL;
    }
    return root;
}

TamgaErrorCode tamga_offline_state_encode(const TamgaOfflineState *state, char **out,
                                          size_t *out_len) {
    TamgaJson *root;

    if (state == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    root = build_json(state);
    if (root == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record");
    }
    *out = tamga_json_write(root, out_len);
    tamga_json_free(root);
    if (*out == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record");
    }
    return TAMGA_OK;
}

typedef enum Decode { DEC_OK = 0, DEC_BAD, DEC_MEMORY } Decode;

static const char *str_member(const TamgaJson *o, const char *key, size_t *out_len) {
    size_t len = 0u;
    const char *v = tamga_json_as_string(tamga_json_object_get(o, key), &len);

    if (v == NULL || strlen(v) != len) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return v;
}

static bool uuid_member(const TamgaJson *o, const char *key, char out[TAMGA_UUID_STRING_SIZE]) {
    const char *v = str_member(o, key, NULL);

    return v != NULL && strlen(v) == TAMGA_UUID_STRING_SIZE - 1u && tamga_uuid_normalize(v, out) &&
           strcmp(v, out) == 0;
}

/* null or absent -> false with `*present` cleared; a valid UUID -> true. */
static bool opt_uuid_member(const TamgaJson *o, const char *key, bool *present,
                            char out[TAMGA_UUID_STRING_SIZE]) {
    const TamgaJson *v = tamga_json_object_get(o, key);

    if (v == NULL) {
        return false;
    }
    if (tamga_json_is_null(v)) {
        *present = false;
        return true;
    }
    *present = true;
    return uuid_member(o, key, out);
}

static bool nonce_digest(const TamgaJson *o, char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u],
                         char digest[TAMGA_OFFLINE_DIGEST_LEN + 1u]) {
    size_t len = 0u;
    const char *n = str_member(o, "nonce", &len);
    const char *d;
    size_t i;

    if (n == NULL || !tamga_offline_nonce_is_canonical(n, len)) {
        return false;
    }
    memcpy(nonce, n, len + 1u);
    d = str_member(o, "digest", &len);
    if (d == NULL || len != TAMGA_OFFLINE_DIGEST_LEN) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (!((d[i] >= '0' && d[i] <= '9') || (d[i] >= 'a' && d[i] <= 'f'))) {
            return false;
        }
    }
    memcpy(digest, d, len + 1u);
    return true;
}

static bool kind_member(const TamgaJson *o, TamgaOfflineKind *out) {
    const char *k = str_member(o, "kind", NULL);

    if (k == NULL) {
        return false;
    }
    if (strcmp(k, "activate") == 0) {
        *out = TAMGA_OFFLINE_ACTIVATE;
        return true;
    }
    if (strcmp(k, "renew") == 0) {
        *out = TAMGA_OFFLINE_RENEW;
        return true;
    }
    return false;
}

static Decode read_pending(const TamgaJson *o, TamgaOfflineState *s) {
    TamgaOfflinePending p;
    const char *text;
    size_t text_len = 0u;

    memset(&p, 0, sizeof(p));
    if (tamga_json_type(o) != TAMGA_JSON_OBJECT || !kind_member(o, &p.kind) ||
        !nonce_digest(o, p.nonce, p.digest) ||
        !tamga_json_int_literal(tamga_json_object_get(o, "created"), &p.created) || p.created < 0 ||
        !opt_uuid_member(o, "license_id", &p.has_license_id, p.license_id) ||
        !opt_uuid_member(o, "machine_id", &p.has_machine_id, p.machine_id)) {
        return DEC_BAD;
    }
    text = str_member(o, "text", &text_len);
    if (text == NULL || text_len == 0u || text_len > TAMGA_OFFLINE_MAX_REQUEST_BYTES) {
        return DEC_BAD;
    }
    return tamga_offline_state_set_pending(s, &p, text) ? DEC_OK : DEC_MEMORY;
}

static Decode read_receipt(const TamgaJson *o, TamgaOfflineState *s) {
    TamgaOfflineStoredReceipt r;
    const char *text;
    size_t text_len = 0u;

    memset(&r, 0, sizeof(r));
    if (tamga_json_type(o) != TAMGA_JSON_OBJECT || !uuid_member(o, "jti", r.jti) ||
        !nonce_digest(o, r.nonce, r.digest) ||
        !tamga_json_int_literal(tamga_json_object_get(o, "created"), &r.created) || r.created < 0 ||
        !uuid_member(o, "license_id", r.license_id) ||
        !uuid_member(o, "machine_id", r.machine_id)) {
        return DEC_BAD;
    }
    text = str_member(o, "text", &text_len);
    if (text == NULL || text_len == 0u || text_len > TAMGA_OFFLINE_MAX_REQUEST_BYTES) {
        return DEC_BAD;
    }
    return tamga_offline_state_add_receipt(s, &r, text) ? DEC_OK : DEC_MEMORY;
}

static Decode read_installed(const TamgaJson *o, TamgaOfflineState *s) {
    TamgaOfflineInstalled in;
    const char *bundle;
    size_t bundle_len = 0u;
    const TamgaJson *exp;

    memset(&in, 0, sizeof(in));
    if (tamga_json_type(o) != TAMGA_JSON_OBJECT || !uuid_member(o, "jti", in.jti) ||
        !tamga_json_int_literal(tamga_json_object_get(o, "iat"), &in.iat) || in.iat < 0 ||
        !uuid_member(o, "license_id", in.license_id) ||
        !uuid_member(o, "machine_id", in.machine_id)) {
        return DEC_BAD;
    }
    exp = tamga_json_object_get(o, "exp");
    if (exp == NULL) {
        return DEC_BAD;
    }
    if (!tamga_json_is_null(exp)) {
        if (!tamga_json_int_literal(exp, &in.exp)) {
            return DEC_BAD;
        }
        in.has_exp = true;
    }
    bundle = str_member(o, "bundle", &bundle_len);
    if (bundle == NULL || bundle_len == 0u || bundle_len > (size_t)1024u * 1024u) {
        return DEC_BAD;
    }
    return tamga_offline_state_set_installed(s, &in, bundle, bundle_len) ? DEC_OK : DEC_MEMORY;
}

static Decode read_root(const TamgaJson *root, TamgaOfflineState *s) {
    int64_t number = 0;
    const TamgaJson *v;
    const TamgaJson *list;
    size_t i;
    Decode d;

    if (tamga_json_type(root) != TAMGA_JSON_OBJECT ||
        !tamga_json_int_literal(tamga_json_object_get(root, "v"), &number) ||
        number != TAMGA_OFFLINE_STATE_VERSION) {
        return DEC_BAD;
    }
    v = tamga_json_object_get(root, "pending");
    if (v == NULL) {
        return DEC_BAD;
    }
    if (!tamga_json_is_null(v)) {
        d = read_pending(v, s);
        if (d != DEC_OK) {
            return d;
        }
    }
    list = tamga_json_object_get(root, "receipts");
    if (tamga_json_type(list) != TAMGA_JSON_ARRAY ||
        tamga_json_array_len(list) > TAMGA_OFFLINE_MAX_RECEIPTS) {
        return DEC_BAD;
    }
    for (i = 0u; i < tamga_json_array_len(list); i++) {
        d = read_receipt(tamga_json_array_at(list, i), s);
        if (d != DEC_OK) {
            return d;
        }
    }
    v = tamga_json_object_get(root, "installed");
    if (v == NULL) {
        return DEC_BAD;
    }
    if (!tamga_json_is_null(v)) {
        d = read_installed(v, s);
        if (d != DEC_OK) {
            return d;
        }
    }
    if (!tamga_json_int_literal(tamga_json_object_get(root, "high_water"), &s->high_water) ||
        s->high_water < 0) {
        return DEC_BAD;
    }
    list = tamga_json_object_get(root, "tombstones");
    if (tamga_json_type(list) != TAMGA_JSON_ARRAY ||
        tamga_json_array_len(list) > TAMGA_OFFLINE_MAX_TOMBSTONES) {
        return DEC_BAD;
    }
    for (i = 0u; i < tamga_json_array_len(list); i++) {
        const char *id = tamga_json_as_string(tamga_json_array_at(list, i), NULL);
        char canonical[TAMGA_UUID_STRING_SIZE];

        if (id == NULL || !tamga_uuid_normalize(id, canonical) || strcmp(id, canonical) != 0) {
            return DEC_BAD;
        }
        tamga_offline_state_tombstone(s, canonical);
    }
    if (!tamga_json_int_literal(tamga_json_object_get(root, "writes"), &number) || number < 0) {
        return DEC_BAD;
    }
    s->writes = (uint64_t)number;
    return DEC_OK;
}

TamgaErrorCode tamga_offline_state_decode(const char *json, size_t len, TamgaOfflineState *out) {
    TamgaJson *root;
    const char *parse_error = NULL;
    Decode d;

    if (json == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    tamga_offline_state_init(out);
    root = tamga_json_parse_unique(json, len, &parse_error);
    if (root == NULL) {
        /* Running out of memory is not evidence of tampering: the caller would
         * start the record over and lose the rollback mark. */
        return tamga_json_error_is_out_of_memory(parse_error)
                   ? tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record")
                   : tamga_error_set(TAMGA_ERR_STATE_TAMPERED,
                                     "the offline state record is not valid");
    }
    d = read_root(root, out);
    tamga_json_free(root);
    if (d != DEC_OK) {
        tamga_offline_state_clear(out);
        return d == DEC_MEMORY
                   ? tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record")
                   : tamga_error_set(TAMGA_ERR_STATE_TAMPERED,
                                     "the offline state record is not valid");
    }
    return TAMGA_OK;
}

/* --- sealing ----------------------------------------------------------------- */

TamgaErrorCode tamga_offline_sealer_init(TamgaOfflineSealer *sealer, const char *license_key,
                                         const char *account_id, const char *product_id,
                                         const char *fingerprint) {
    if (sealer == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    if (!tamga_derive_offline_state_key(license_key, account_id, product_id, fingerprint,
                                        sealer->key)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "could not derive the offline state key");
    }
    return TAMGA_OK;
}

void tamga_offline_sealer_wipe(TamgaOfflineSealer *sealer) {
    if (sealer != NULL) {
        tamga_secure_zero(sealer->key, sizeof(sealer->key));
    }
}

TamgaErrorCode tamga_offline_seal_bytes(const TamgaOfflineSealer *sealer,
                                        const unsigned char *nonce, const unsigned char *plaintext,
                                        size_t plaintext_len, unsigned char **out,
                                        size_t *out_len) {
    unsigned char *buf;
    size_t sealed_len = 0u;

    if (sealer == NULL || nonce == NULL || plaintext == NULL || out == NULL || out_len == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    buf = (unsigned char *)tamga_malloc(TAMGA_OFFLINE_SEAL_NONCE_LEN + plaintext_len +
                                        TAMGA_OFFLINE_SEAL_TAG_LEN);
    if (buf == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record");
    }
    memcpy(buf, nonce, TAMGA_OFFLINE_SEAL_NONCE_LEN);
    if (!tamga_gcm_seal(sealer->key, nonce, TAMGA_STATE_AAD, TAMGA_STATE_AAD_LEN, plaintext,
                        plaintext_len, buf + TAMGA_OFFLINE_SEAL_NONCE_LEN, &sealed_len)) {
        tamga_free(buf);
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "could not seal the offline state record");
    }
    *out = buf;
    *out_len = TAMGA_OFFLINE_SEAL_NONCE_LEN + sealed_len;
    return TAMGA_OK;
}

TamgaErrorCode tamga_offline_seal(const TamgaOfflineSealer *sealer, const TamgaOfflineState *state,
                                  unsigned char **out, size_t *out_len) {
    unsigned char nonce[TAMGA_OFFLINE_SEAL_NONCE_LEN];
    char *plaintext = NULL;
    size_t plaintext_len = 0u;
    TamgaErrorCode code;

    code = tamga_offline_state_encode(state, &plaintext, &plaintext_len);
    if (code != TAMGA_OK) {
        return code;
    }
    if (!tamga_os_random(nonce, sizeof(nonce))) {
        tamga_secure_free(plaintext, plaintext_len);
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the operating system's random number generator failed");
    }
    code = tamga_offline_seal_bytes(sealer, nonce, (const unsigned char *)plaintext, plaintext_len,
                                    out, out_len);
    tamga_secure_free(plaintext, plaintext_len);
    return code;
}

TamgaErrorCode tamga_offline_unseal(const TamgaOfflineSealer *sealer, const unsigned char *bytes,
                                    size_t len, TamgaOfflineState *out) {
    unsigned char *plaintext;
    size_t plaintext_len = 0u;
    TamgaErrorCode code;

    if (sealer == NULL || out == NULL || (bytes == NULL && len > 0u)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    tamga_offline_state_init(out);
    if (len < TAMGA_OFFLINE_SEAL_NONCE_LEN + TAMGA_OFFLINE_SEAL_TAG_LEN ||
        len > TAMGA_OFFLINE_MAX_STATE_BYTES) {
        return tamga_error_set(TAMGA_ERR_STATE_TAMPERED, "the offline state record is not valid");
    }
    plaintext = (unsigned char *)tamga_malloc(len - TAMGA_OFFLINE_SEAL_NONCE_LEN);
    if (plaintext == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record");
    }
    if (!tamga_gcm_open(sealer->key, bytes, TAMGA_STATE_AAD, TAMGA_STATE_AAD_LEN,
                        bytes + TAMGA_OFFLINE_SEAL_NONCE_LEN, len - TAMGA_OFFLINE_SEAL_NONCE_LEN,
                        plaintext, &plaintext_len)) {
        tamga_secure_free(plaintext, len - TAMGA_OFFLINE_SEAL_NONCE_LEN);
        return tamga_error_set(TAMGA_ERR_STATE_TAMPERED, "the offline state record is not valid");
    }
    code = tamga_offline_state_decode((const char *)plaintext, plaintext_len, out);
    tamga_secure_free(plaintext, len - TAMGA_OFFLINE_SEAL_NONCE_LEN);
    return code;
}
