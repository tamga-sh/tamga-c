/*
 * The sealed offline state record: the key derivation and seal pinned against an
 * independent implementation, the tamper-evidence of every byte, the identity
 * binding, and the shape rules of the plaintext.
 */
#include "offline_test_util.h"

#include "offline/state.h"
#include "tamga_mem.h"
#include "util/hex.h"

#define LICENSE_KEY "TAMGA-VECTOR-KEY-0001"
#define ACCOUNT "01936f3e-0000-7000-8000-00000000a001"
#define PRODUCT "01936f3e-0000-7000-8000-00000000d001"
#define LICENSE "01936f3e-0000-7000-8000-00000000b001"
#define MACHINE "01936f3e-0000-7000-8000-00000000c001"
#define JTI_A "01936f3e-0000-7000-8000-00000000f001"
#define JTI_B "01936f3e-0000-7000-8000-00000000f002"
#define NONCE "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA"
#define DIGEST "f946dfe088c04de71e433d2d59bc8889bdcc98c0ee72293cc590d56679e091a3"
#define FINGERPRINT "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

static void sealer_for(TamgaOfflineSealer *sealer, const char *key, const char *account,
                       const char *product, const char *fingerprint) {
    TT_ASSERT_EQ_INT(tamga_offline_sealer_init(sealer, key, account, product, fingerprint),
                     TAMGA_OK);
}

static TamgaOfflineState sample(void) {
    TamgaOfflineState s;
    TamgaOfflinePending p;
    TamgaOfflineStoredReceipt r;
    TamgaOfflineInstalled in;

    tamga_offline_state_init(&s);
    memset(&p, 0, sizeof(p));
    p.kind = TAMGA_OFFLINE_RENEW;
    memcpy(p.nonce, NONCE, sizeof(NONCE));
    memcpy(p.digest, DIGEST, sizeof(DIGEST));
    p.created = 1796000100;
    p.has_license_id = true;
    memcpy(p.license_id, LICENSE, sizeof(LICENSE));
    p.has_machine_id = true;
    memcpy(p.machine_id, MACHINE, sizeof(MACHINE));
    OT_CHECK(tamga_offline_state_set_pending(&s, &p, "tor1.pending-text"));

    memset(&r, 0, sizeof(r));
    memcpy(r.jti, JTI_A, sizeof(JTI_A));
    memcpy(r.nonce, NONCE, sizeof(NONCE));
    memcpy(r.digest, DIGEST, sizeof(DIGEST));
    r.created = 1796000200;
    memcpy(r.license_id, LICENSE, sizeof(LICENSE));
    memcpy(r.machine_id, MACHINE, sizeof(MACHINE));
    OT_CHECK(tamga_offline_state_add_receipt(&s, &r, "tor1.receipt-text"));

    memset(&in, 0, sizeof(in));
    memcpy(in.jti, JTI_B, sizeof(JTI_B));
    in.iat = 1796000000;
    in.has_exp = true;
    in.exp = 1796086400;
    memcpy(in.license_id, LICENSE, sizeof(LICENSE));
    memcpy(in.machine_id, MACHINE, sizeof(MACHINE));
    OT_CHECK(tamga_offline_state_set_installed(&s, &in, "BUNDLE TEXT", 11u));

    s.high_water = 1796000300;
    s.writes = 3;
    tamga_offline_state_tombstone(&s, JTI_A);
    return s;
}

static void assert_same(const TamgaOfflineState *a, const TamgaOfflineState *b) {
    TT_ASSERT_EQ_INT(a->has_pending, b->has_pending);
    if (a->has_pending && b->has_pending) {
        TT_ASSERT_EQ_INT(a->pending.kind, b->pending.kind);
        TT_ASSERT_EQ_STR(a->pending.nonce, b->pending.nonce);
        TT_ASSERT_EQ_STR(a->pending.digest, b->pending.digest);
        TT_ASSERT_EQ_INT(a->pending.created, b->pending.created);
        TT_ASSERT_EQ_STR(a->pending.text, b->pending.text);
        TT_ASSERT_EQ_INT(a->pending.has_license_id, b->pending.has_license_id);
        TT_ASSERT_EQ_INT(a->pending.has_machine_id, b->pending.has_machine_id);
    }
    TT_ASSERT_EQ_SIZE(a->receipt_count, b->receipt_count);
    if (a->receipt_count == b->receipt_count && a->receipt_count > 0u) {
        TT_ASSERT_EQ_STR(a->receipts[0].jti, b->receipts[0].jti);
        TT_ASSERT_EQ_STR(a->receipts[0].text, b->receipts[0].text);
    }
    TT_ASSERT_EQ_INT(a->has_installed, b->has_installed);
    if (a->has_installed && b->has_installed) {
        TT_ASSERT_EQ_STR(a->installed.bundle, b->installed.bundle);
        TT_ASSERT_EQ_STR(a->installed.jti, b->installed.jti);
        TT_ASSERT_EQ_INT(a->installed.iat, b->installed.iat);
        TT_ASSERT_EQ_INT(a->installed.has_exp, b->installed.has_exp);
        TT_ASSERT_EQ_INT(a->installed.exp, b->installed.exp);
    }
    TT_ASSERT_EQ_INT(a->high_water, b->high_water);
    TT_ASSERT_EQ_SIZE(a->tombstone_count, b->tombstone_count);
    TT_ASSERT_EQ_INT((long long)a->writes, (long long)b->writes);
}

TT_TEST(the_key_derivation_matches_an_independent_implementation) {
    unsigned char key[TAMGA_FILE_KEY_LEN];
    char hex[(2u * TAMGA_FILE_KEY_LEN) + 1u];

    /* HKDF-SHA256 via Python `cryptography`: salt "tamga:offline-state-v1",
     * info account 00 product 00 fingerprint. */
    TT_ASSERT(tamga_derive_offline_state_key(LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT, key));
    tamga_hex_encode(key, sizeof(key), hex);
    TT_ASSERT_EQ_STR(hex, "d2494c17898f0eb0f59276f8040d2f6468b96bc3f73c99a3235d156465c1263a");
    TT_ASSERT_FALSE(tamga_derive_offline_state_key(NULL, ACCOUNT, PRODUCT, FINGERPRINT, key));
    TT_ASSERT_FALSE(tamga_derive_offline_state_key(LICENSE_KEY, NULL, PRODUCT, FINGERPRINT, key));
    TT_ASSERT_FALSE(tamga_derive_offline_state_key(LICENSE_KEY, ACCOUNT, NULL, FINGERPRINT, key));
    TT_ASSERT_FALSE(tamga_derive_offline_state_key(LICENSE_KEY, ACCOUNT, PRODUCT, NULL, key));
}

TT_TEST(the_key_binds_every_input_and_the_separators_keep_fields_apart) {
    unsigned char base[TAMGA_FILE_KEY_LEN];
    unsigned char other[TAMGA_FILE_KEY_LEN];

    TT_ASSERT(tamga_derive_offline_state_key("lk", "acc", "prod", "fp", base));
    TT_ASSERT(tamga_derive_offline_state_key("lk2", "acc", "prod", "fp", other));
    TT_ASSERT(memcmp(base, other, sizeof(base)) != 0);
    TT_ASSERT(tamga_derive_offline_state_key("lk", "acc2", "prod", "fp", other));
    TT_ASSERT(memcmp(base, other, sizeof(base)) != 0);
    TT_ASSERT(tamga_derive_offline_state_key("lk", "acc", "prod2", "fp", other));
    TT_ASSERT(memcmp(base, other, sizeof(base)) != 0);
    TT_ASSERT(tamga_derive_offline_state_key("lk", "acc", "prod", "fp2", other));
    TT_ASSERT(memcmp(base, other, sizeof(base)) != 0);
    TT_ASSERT(tamga_derive_offline_state_key("lk", "ab", "c", "fp", base));
    TT_ASSERT(tamga_derive_offline_state_key("lk", "a", "bc", "fp", other));
    TT_ASSERT(memcmp(base, other, sizeof(base)) != 0);
}

TT_TEST(the_seal_matches_an_independent_aes_gcm_with_the_label_as_aad) {
    TamgaOfflineSealer sealer;
    unsigned char nonce[TAMGA_OFFLINE_SEAL_NONCE_LEN];
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    static const char PLAINTEXT[] = "{\"v\":1,\"high_water\":7}";
    char hex[256];
    size_t i;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    for (i = 0u; i < sizeof(nonce); i++) {
        nonce[i] = (unsigned char)(i + 1u);
    }
    TT_ASSERT_EQ_INT(tamga_offline_seal_bytes(&sealer, nonce, (const unsigned char *)PLAINTEXT,
                                              sizeof(PLAINTEXT) - 1u, &sealed, &sealed_len),
                     TAMGA_OK);
    TT_ASSERT_EQ_SIZE(sealed_len, 12u + (sizeof(PLAINTEXT) - 1u) + 16u);
    tamga_hex_encode(sealed, sealed_len, hex);
    /* Python: AESGCM(key).encrypt(nonce, plaintext, b"tamga-offline-state/v1"). */
    TT_ASSERT_EQ_STR(hex, "0102030405060708090a0b0cc742cf892538185c2407bb804533c15585dfd95a"
                          "51343ce063f35919e45f3dda2a202a7fb140");
    tamga_free(sealed);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(a_sealed_value_that_is_not_a_record_is_tampered) {
    TamgaOfflineSealer sealer;
    unsigned char nonce[TAMGA_OFFLINE_SEAL_NONCE_LEN] = {1u};
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    TamgaOfflineState out;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_seal_bytes(&sealer, nonce, (const unsigned char *)"not json", 8u,
                                              &sealed, &sealed_len),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, sealed, sealed_len, &out),
                     TAMGA_ERR_STATE_TAMPERED);
    tamga_free(sealed);
    /* Valid JSON, authentic, but not a complete record. */
    TT_ASSERT_EQ_INT(tamga_offline_seal_bytes(&sealer, nonce,
                                              (const unsigned char *)"{\"v\":1,\"high_water\":7}",
                                              22u, &sealed, &sealed_len),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, sealed, sealed_len, &out),
                     TAMGA_ERR_STATE_TAMPERED);
    tamga_free(sealed);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(a_record_round_trips) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in = sample();
    TamgaOfflineState out;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &sealed, &sealed_len), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, sealed, sealed_len, &out), TAMGA_OK);
    assert_same(&in, &out);
    TT_ASSERT_EQ_STR(out.tombstones[0], JTI_A);
    TT_ASSERT_EQ_STR(out.pending.license_id, LICENSE);
    TT_ASSERT_EQ_STR(out.receipts[0].machine_id, MACHINE);
    tamga_free(sealed);
    tamga_offline_state_clear(&in);
    tamga_offline_state_clear(&out);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(an_empty_record_round_trips) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in;
    TamgaOfflineState out;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    tamga_offline_state_init(&in);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &sealed, &sealed_len), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, sealed, sealed_len, &out), TAMGA_OK);
    assert_same(&in, &out);
    tamga_free(sealed);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(every_write_uses_a_fresh_nonce) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in = sample();
    unsigned char *a = NULL;
    unsigned char *b = NULL;
    size_t a_len = 0u;
    size_t b_len = 0u;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &a, &a_len), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &b, &b_len), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(a_len, b_len);
    TT_ASSERT(memcmp(a, b, TAMGA_OFFLINE_SEAL_NONCE_LEN) != 0);
    TT_ASSERT(memcmp(a, b, a_len) != 0);
    tamga_free(a);
    tamga_free(b);
    tamga_offline_state_clear(&in);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(flipping_any_one_byte_is_tamper_evident) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in = sample();
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    size_t i;
    size_t undetected = 0u;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &sealed, &sealed_len), TAMGA_OK);
    for (i = 0u; i < sealed_len; i++) {
        TamgaOfflineState out;
        TamgaErrorCode code;

        sealed[i] ^= 1u;
        code = tamga_offline_unseal(&sealer, sealed, sealed_len, &out);
        if (code != TAMGA_ERR_STATE_TAMPERED) {
            undetected++;
            tamga_offline_state_clear(&out);
        }
        sealed[i] ^= 1u;
    }
    TT_ASSERT_EQ_SIZE(undetected, 0u);
    tamga_free(sealed);
    tamga_offline_state_clear(&in);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(a_record_does_not_open_under_another_identity) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in = sample();
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    const char *other_account = "01936f3e-0000-7000-8000-00000000a002";
    const char *other_product = "01936f3e-0000-7000-8000-00000000d002";
    struct {
        const char *key;
        const char *account;
        const char *product;
        const char *fingerprint;
    } variants[] = {
        {"OTHER-KEY", ACCOUNT, PRODUCT, FINGERPRINT},
        {LICENSE_KEY, other_account, PRODUCT, FINGERPRINT},
        {LICENSE_KEY, ACCOUNT, other_product, FINGERPRINT},
        {LICENSE_KEY, ACCOUNT, PRODUCT, "another-fingerprint"},
    };
    size_t i;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_seal(&sealer, &in, &sealed, &sealed_len), TAMGA_OK);
    for (i = 0u; i < sizeof(variants) / sizeof(variants[0]); i++) {
        TamgaOfflineSealer other;
        TamgaOfflineState out;

        sealer_for(&other, variants[i].key, variants[i].account, variants[i].product,
                   variants[i].fingerprint);
        TT_ASSERT_EQ_INT(tamga_offline_unseal(&other, sealed, sealed_len, &out),
                         TAMGA_ERR_STATE_TAMPERED);
        /* The refusal never repeats what it was keyed with. */
        TT_ASSERT_NULL(strstr(tamga_last_error_message(), LICENSE_KEY));
        TT_ASSERT_NULL(strstr(tamga_last_error_message(), "OTHER-KEY"));
        tamga_offline_sealer_wipe(&other);
    }
    tamga_free(sealed);
    tamga_offline_state_clear(&in);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(truncated_foreign_and_oversized_bytes_are_tampered) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState out;
    unsigned char foreign[100];
    unsigned char *big;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, (const unsigned char *)"", 0u, &out),
                     TAMGA_ERR_STATE_TAMPERED);
    memset(foreign, 7, sizeof(foreign));
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, foreign, 27u, &out), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, foreign, sizeof(foreign), &out),
                     TAMGA_ERR_STATE_TAMPERED);
    big = (unsigned char *)calloc(TAMGA_OFFLINE_MAX_STATE_BYTES + 1u, 1u);
    TT_ASSERT_NOT_NULL(big);
    if (big != NULL) {
        TT_ASSERT_EQ_INT(
            tamga_offline_unseal(&sealer, big, TAMGA_OFFLINE_MAX_STATE_BYTES + 1u, &out),
            TAMGA_ERR_STATE_TAMPERED);
        free(big);
    }
    TT_ASSERT_EQ_INT(tamga_offline_unseal(NULL, foreign, 50u, &out), TAMGA_ERR_NULL_ARGUMENT);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(a_record_of_another_version_is_tampered) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState in = sample();
    TamgaOfflineState out;
    char *json = NULL;
    size_t json_len = 0u;
    unsigned char nonce[TAMGA_OFFLINE_SEAL_NONCE_LEN] = {9u};
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    char *at;

    sealer_for(&sealer, LICENSE_KEY, ACCOUNT, PRODUCT, FINGERPRINT);
    TT_ASSERT_EQ_INT(tamga_offline_state_encode(&in, &json, &json_len), TAMGA_OK);
    at = strstr(json, "\"v\":1");
    TT_ASSERT_NOT_NULL(at);
    at[4] = '2';
    TT_ASSERT_EQ_INT(tamga_offline_seal_bytes(&sealer, nonce, (const unsigned char *)json, json_len,
                                              &sealed, &sealed_len),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_unseal(&sealer, sealed, sealed_len, &out),
                     TAMGA_ERR_STATE_TAMPERED);
    tamga_free(sealed);
    tamga_free(json);
    tamga_offline_state_clear(&in);
    tamga_offline_sealer_wipe(&sealer);
}

TT_TEST(tombstones_keep_the_newest_sixteen_without_duplicates) {
    TamgaOfflineState s;
    char id[TAMGA_UUID_STRING_SIZE];
    unsigned i;

    tamga_offline_state_init(&s);
    for (i = 0u; i < 20u; i++) {
        (void)snprintf(id, sizeof(id), "01936f3e-0000-7000-8000-0000000000%02x", i);
        tamga_offline_state_tombstone(&s, id);
    }
    tamga_offline_state_tombstone(&s, id);
    TT_ASSERT_EQ_SIZE(s.tombstone_count, TAMGA_OFFLINE_MAX_TOMBSTONES);
    TT_ASSERT_EQ_STR(s.tombstones[0], "01936f3e-0000-7000-8000-000000000004");
    TT_ASSERT_EQ_STR(s.tombstones[15], "01936f3e-0000-7000-8000-000000000013");
    TT_ASSERT(tamga_offline_state_is_tombstoned(&s, "01936f3e-0000-7000-8000-000000000013"));
    TT_ASSERT_FALSE(tamga_offline_state_is_tombstoned(&s, "01936f3e-0000-7000-8000-000000000003"));
}

TT_TEST(receipts_are_removed_by_index_keeping_the_order_and_are_bounded) {
    TamgaOfflineState s;
    TamgaOfflineStoredReceipt r;
    unsigned i;

    tamga_offline_state_init(&s);
    memset(&r, 0, sizeof(r));
    memcpy(r.nonce, NONCE, sizeof(NONCE));
    memcpy(r.digest, DIGEST, sizeof(DIGEST));
    memcpy(r.license_id, LICENSE, sizeof(LICENSE));
    memcpy(r.machine_id, MACHINE, sizeof(MACHINE));
    for (i = 0u; i < TAMGA_OFFLINE_MAX_RECEIPTS; i++) {
        (void)snprintf(r.jti, sizeof(r.jti), "01936f3e-0000-7000-8000-0000000000%02x", i);
        TT_ASSERT(tamga_offline_state_add_receipt(&s, &r, "tor1.x"));
    }
    TT_ASSERT_FALSE(tamga_offline_state_add_receipt(&s, &r, "tor1.x"));
    tamga_offline_state_remove_receipt(&s, 3u);
    TT_ASSERT_EQ_SIZE(s.receipt_count, TAMGA_OFFLINE_MAX_RECEIPTS - 1u);
    TT_ASSERT_EQ_STR(s.receipts[2].jti, "01936f3e-0000-7000-8000-000000000002");
    TT_ASSERT_EQ_STR(s.receipts[3].jti, "01936f3e-0000-7000-8000-000000000004");
    TT_ASSERT_EQ_STR(s.receipts[14].jti, "01936f3e-0000-7000-8000-00000000000f");
    tamga_offline_state_remove_receipt(&s, 99u);
    TT_ASSERT_EQ_SIZE(s.receipt_count, TAMGA_OFFLINE_MAX_RECEIPTS - 1u);
    tamga_offline_state_clear(&s);
    TT_ASSERT_EQ_SIZE(s.receipt_count, 0u);
}

/* The plaintext of `sample()` with one text edit applied. */
static TamgaErrorCode decode_edited(const char *from, const char *to) {
    TamgaOfflineState in = sample();
    TamgaOfflineState out;
    char *json = NULL;
    size_t json_len = 0u;
    TamgaErrorCode code;
    char *edited;
    const char *at;
    size_t head;

    OT_CHECK(tamga_offline_state_encode(&in, &json, &json_len) == TAMGA_OK);
    at = strstr(json, from);
    if (at == NULL) {
        (void)fprintf(stderr, "edit anchor not found: %s\n", from);
        OT_CHECK(false);
        tamga_free(json);
        tamga_offline_state_clear(&in);
        return TAMGA_ERR_UNKNOWN;
    }
    head = (size_t)(at - json);
    edited = (char *)malloc(json_len + strlen(to) + 1u);
    memcpy(edited, json, head);
    memcpy(edited + head, to, strlen(to));
    memcpy(edited + head + strlen(to), at + strlen(from), strlen(at + strlen(from)) + 1u);
    code = tamga_offline_state_decode(edited, strlen(edited), &out);
    if (code == TAMGA_OK) {
        tamga_offline_state_clear(&out);
    }
    free(edited);
    tamga_free(json);
    tamga_offline_state_clear(&in);
    return code;
}

TT_TEST(the_plaintext_shape_is_enforced) {
    /* The unedited record is fine: the harness itself is sound. */
    TT_ASSERT_EQ_INT(decode_edited("\"writes\":3", "\"writes\":3"), TAMGA_OK);

    TT_ASSERT_EQ_INT(decode_edited("\"writes\":3", "\"writes\":-1"), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"writes\":3", "\"writes\":3.5"), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"writes\":3", "\"writes\":\"3\""), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"high_water\":1796000300", "\"high_water\":-1"),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"kind\":\"renew\"", "\"kind\":\"deactivate\""),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"kind\":\"renew\"", "\"kind\":7"), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited(NONCE, "short"), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(
        decode_edited(DIGEST, "F946dfe088c04de71e433d2d59bc8889bdcc98c0ee72293cc590d56679e091a3"),
        TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(
        decode_edited("\"license_id\":\"" LICENSE "\",\"machine_id\":\"" MACHINE "\"},\"receipts\"",
                      "\"license_id\":\"not-a-uuid\",\"machine_id\":\"" MACHINE "\"},\"receipts\""),
        TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"jti\":\"" JTI_B "\"", "\"jti\":\""
                                                            "01936F3E-0000-7000-8000-00000000F002"
                                                            "\""),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(
        decode_edited("\"tombstones\":[\"" JTI_A "\"]", "\"tombstones\":[\"" JTI_A "\",5]"),
        TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"v\":1,", "\"v\":1,\"v\":1,"), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"exp\":1796086400", "\"exp\":\"x\""),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(decode_edited("\"bundle\":\"BUNDLE TEXT\"", "\"bundle\":\"\""),
                     TAMGA_ERR_STATE_TAMPERED);
}

TT_TEST(decoding_refuses_more_receipts_or_tombstones_than_the_limit) {
    TamgaOfflineState out;
    char json[4096];
    size_t used;
    unsigned i;

    used = (size_t)snprintf(json, sizeof(json),
                            "{\"v\":1,\"pending\":null,\"receipts\":[],\"installed\":null,"
                            "\"high_water\":0,\"tombstones\":[");
    for (i = 0u; i < 17u; i++) {
        used += (size_t)snprintf(json + used, sizeof(json) - used,
                                 "%s\"01936f3e-0000-7000-8000-0000000000%02x\"", i ? "," : "", i);
    }
    (void)snprintf(json + used, sizeof(json) - used, "],\"writes\":0}");
    TT_ASSERT_EQ_INT(tamga_offline_state_decode(json, strlen(json), &out),
                     TAMGA_ERR_STATE_TAMPERED);

    (void)snprintf(json, sizeof(json),
                   "{\"v\":1,\"pending\":null,\"receipts\":[],\"installed\":null,"
                   "\"high_water\":0,\"tombstones\":[],\"writes\":0}");
    TT_ASSERT_EQ_INT(tamga_offline_state_decode(json, strlen(json), &out), TAMGA_OK);
    tamga_offline_state_clear(&out);
    TT_ASSERT_EQ_INT(tamga_offline_state_decode("[]", 2u, &out), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_state_decode("", 0u, &out), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_state_decode(NULL, 0u, &out), TAMGA_ERR_NULL_ARGUMENT);
}

int main(void) {
    TT_RUN(the_key_derivation_matches_an_independent_implementation);
    TT_RUN(the_key_binds_every_input_and_the_separators_keep_fields_apart);
    TT_RUN(the_seal_matches_an_independent_aes_gcm_with_the_label_as_aad);
    TT_RUN(a_sealed_value_that_is_not_a_record_is_tampered);
    TT_RUN(a_record_round_trips);
    TT_RUN(an_empty_record_round_trips);
    TT_RUN(every_write_uses_a_fresh_nonce);
    TT_RUN(flipping_any_one_byte_is_tamper_evident);
    TT_RUN(a_record_does_not_open_under_another_identity);
    TT_RUN(truncated_foreign_and_oversized_bytes_are_tampered);
    TT_RUN(a_record_of_another_version_is_tampered);
    TT_RUN(tombstones_keep_the_newest_sixteen_without_duplicates);
    TT_RUN(receipts_are_removed_by_index_keeping_the_order_and_are_bounded);
    TT_RUN(the_plaintext_shape_is_enforced);
    TT_RUN(decoding_refuses_more_receipts_or_tombstones_than_the_limit);
    return TT_SUMMARY();
}
