/*
 * The offline activator end to end: requests, importing, the start-up check, the
 * rollback guard and the recovery rules, against bundles minted by the test
 * signer.
 */
#include "offline_fixture.h"

#define JTI_A "01936f3e-0000-7000-8000-00000000f001"
#define JTI_B "01936f3e-0000-7000-8000-00000000f002"

static bool starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

TT_TEST(an_activation_round_trips_from_request_to_a_verified_bundle) {
    Fx f;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineVerified *v = NULL;
    char *bundle;
    int64_t exp = 0;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_NONE);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    TT_ASSERT(starts_with(tamga_offline_request_text(req), "tor1."));
    TT_ASSERT(starts_with(tamga_offline_request_url(req), "https://app.example.test/offline/"));
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    TT_ASSERT_EQ_INT(status.pending_kind, TAMGA_OFFLINE_ACTIVATE);

    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(bundle);
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(v);
    TT_ASSERT_EQ_STR(tamga_offline_verified_jti(v), JTI_A);
    TT_ASSERT_EQ_INT(tamga_offline_verified_kind(v), TAMGA_OFFLINE_ACTIVATE);
    TT_ASSERT_EQ_INT(tamga_offline_verified_issued_at(v), FX_T0);
    TT_ASSERT_EQ_INT(tamga_offline_verified_trusted_now(v), FX_T0);
    TT_ASSERT(tamga_offline_verified_expires_at(v, &exp));
    TT_ASSERT_EQ_INT(exp, FX_T0 + FX_TTL);
    TT_ASSERT_NOT_NULL(tamga_offline_verified_license(v));
    TT_ASSERT_NOT_NULL(tamga_offline_verified_machine(v));
    TT_ASSERT_EQ_STR(tamga_license_file_id(tamga_offline_verified_license(v)),
                     TAMGA_TESTING_DEFAULT_LICENSE_ID);
    TT_ASSERT_NOT_NULL(tamga_offline_verified_kid(v));
    tamga_offline_verified_free(v);

    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_INSTALLED);
    TT_ASSERT(status.has_expiry);
    TT_ASSERT_EQ_INT(status.expiry, FX_T0 + FX_TTL);
    f.now = FX_T0 + 100;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    tamga_offline_request_free(req);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &req),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    tamga_string_free(bundle);
    fx_close(&f);
}

TT_TEST(the_sealed_state_never_holds_the_licence_key_or_the_bundle_in_the_clear) {
    Fx f;
    size_t i;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(fx_install(&f, FX_T0, JTI_A));
    TT_ASSERT(f.mem.has);
    for (i = 0u; i + strlen(f.license_key) <= f.mem.len; i++) {
        TT_ASSERT(memcmp(f.mem.bytes + i, f.license_key, strlen(f.license_key)) != 0);
        TT_ASSERT(memcmp(f.mem.bytes + i, "BEGIN TAMGA", 11u) != 0);
    }
    fx_close(&f);
}

TT_TEST(asking_again_returns_the_same_request_and_a_discard_forgets_it) {
    Fx f;
    TamgaOfflineRequest *a = NULL;
    TamgaOfflineRequest *b = NULL;
    TamgaOfflineRequest *p = NULL;
    char *bundle;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &a), TAMGA_OK);
    f.now += 60;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &b), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_request_text(a), tamga_offline_request_text(b));
    TT_ASSERT_EQ_STR(tamga_offline_request_nonce(a), tamga_offline_request_nonce(b));
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &p), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_request_text(p), tamga_offline_request_text(a));

    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_OK);
    bundle = fx_mint(&f, NULL, a, "activate", f.now, f.now + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(bundle);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    tamga_string_free(bundle);
    tamga_offline_request_free(a);
    tamga_offline_request_free(b);
    tamga_offline_request_free(p);
    fx_close(&f);
}

TT_TEST(a_replayed_bundle_finds_no_pending_request) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(bundle);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(without_a_record_or_a_request_every_entry_point_gives_its_own_answer) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineRequest *other = NULL;
    char *activate;
    char *renew;

    /* A25: import says "no pending request" whatever the kind; renew with nothing
     * installed and verify with no record say "state missing". */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_OK);
    activate = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    renew = fx_mint(&f, NULL, req, "renew", FX_T0, FX_T0 + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, activate), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(fx_import(&f, renew), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &other),
        TAMGA_ERR_STATE_MISSING);
    TT_ASSERT_NULL(other);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_MISSING);
    ot_mem_free(&f.mem);
    TT_ASSERT_EQ_INT(fx_import(&f, activate), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(fx_import(&f, renew), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_MISSING);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &other),
        TAMGA_ERR_STATE_MISSING);
    tamga_string_free(activate);
    tamga_string_free(renew);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_bundle_must_answer_the_waiting_request) {
    Fx f;
    TamgaOfflineRequest *first = NULL;
    TamgaOfflineRequest *second = NULL;
    char *wrong_nonce;
    char *too_early;
    char *wrong_kind;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &first),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_OK);
    f.now += 10;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &second),
        TAMGA_OK);
    wrong_nonce = fx_mint(&f, NULL, first, "activate", f.now, f.now + FX_TTL, JTI_A, NULL);
    /* issued more than 300 s before the request was made */
    too_early =
        fx_mint(&f, NULL, second, "activate", FX_T0 + 10 - 301, f.now + FX_TTL, JTI_A, NULL);
    wrong_kind = fx_mint(&f, NULL, second, "renew", f.now, f.now + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, wrong_nonce), TAMGA_ERR_OFFLINE_NONCE_MISMATCH);
    TT_ASSERT_EQ_INT(fx_import(&f, too_early), TAMGA_ERR_OFFLINE_NONCE_MISMATCH);
    TT_ASSERT_EQ_INT(fx_import(&f, wrong_kind), TAMGA_ERR_OFFLINE_NONCE_MISMATCH);
    tamga_string_free(wrong_nonce);
    tamga_string_free(too_early);
    tamga_string_free(wrong_kind);
    tamga_offline_request_free(first);
    tamga_offline_request_free(second);
    fx_close(&f);
}

TT_TEST(a_bundle_for_another_account_product_or_device_is_refused) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;
    char *other_account;
    char *other_product;
    char *unknown_kind;
    TamgaOfflineVerified *v = NULL;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    other_account = fx_mint(
        &f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
        "{\"data\":{\"attributes\":{\"account_id\":\"01936f3e-0000-7000-8000-00000000a999\"}}}");
    unknown_kind = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
                           "{\"data\":{\"attributes\":{\"kind\":\"upgrade\"}}}");
    other_product = fx_mint(
        &f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
        "{\"data\":{\"attributes\":{\"product_id\":\"01936f3e-0000-7000-8000-00000000d999\"}}}");
    TT_ASSERT_EQ_INT(fx_import(&f, other_account), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, other_product), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, unknown_kind), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_reopen(&f, NULL, "another-device", NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_ERR_FINGERPRINT_MISMATCH);
    TT_ASSERT_NULL(v);
    tamga_string_free(bundle);
    tamga_string_free(other_account);
    tamga_string_free(other_product);
    tamga_string_free(unknown_kind);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(an_activator_pinned_to_a_licence_refuses_another_licences_bundle) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;

    TT_ASSERT(fx_open(&f));
    f.license_id = "01936f3e-0000-7000-8000-00000000b999";
    TT_ASSERT_EQ_INT(fx_reopen(&f, NULL, NULL, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_LICENSE_MISMATCH);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_bundle_signed_by_an_unknown_key_is_the_one_opaque_error) {
    Fx f;
    TamgaTestingKey *stranger = th_seeded_key(0x77u);
    TamgaOfflineRequest *req = NULL;
    char *bundle;
    TamgaOfflineVerified *v = NULL;

    TT_ASSERT_NOT_NULL(stranger);
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, stranger, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_STR(tamga_last_error_message(), "the offline bundle is not valid");
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    tamga_testing_key_free(stranger);
    fx_close(&f);
}

TT_TEST(a_retired_key_installs_nothing_new_but_still_vouches_for_what_is_installed) {
    Fx f;
    TamgaTestingKeyEntry entry;
    TamgaSigningKeySet *retired_set = NULL;
    TamgaOfflineRequest *req = NULL;
    char *json = NULL;
    char *bundle;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(fx_install(&f, FX_T0, JTI_A));
    entry.key = f.key;
    entry.retired = true;
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(&entry, 1u, &json), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&retired_set), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(retired_set, json, strlen(json), NULL, NULL, NULL),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_reopen(&f, retired_set, NULL, NULL), TAMGA_OK);

    /* A4: the installed bundle still verifies, signed by a key now retired. */
    f.now = FX_T0 + 10;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    /* A15: a new bundle is only taken from a live key. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "renew", FX_T0 + 20, FX_T0 + 20 + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    tamga_string_free(bundle);
    tamga_string_free(json);
    tamga_offline_request_free(req);
    tamga_signing_key_set_free(retired_set);
    fx_close(&f);
}

TT_TEST(a_renewal_replaces_the_installed_bundle_and_must_be_newer) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *older;
    char *newer;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(fx_install(&f, FX_T0, JTI_A));
    f.now = FX_T0 + 100;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_ERR_OFFLINE_ALREADY_INSTALLED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    older = fx_mint(&f, NULL, req, "renew", FX_T0, FX_T0 + FX_TTL, JTI_B, NULL);
    newer = fx_mint(&f, NULL, req, "renew", FX_T0 + 100, FX_T0 + 100 + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, older), TAMGA_ERR_OFFLINE_BUNDLE_OUTDATED);
    TT_ASSERT_EQ_INT(fx_import(&f, newer), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_INSTALLED);
    TT_ASSERT_EQ_INT(status.expiry, FX_T0 + 100 + FX_TTL);
    tamga_string_free(older);
    tamga_string_free(newer);
    tamga_offline_request_free(req);
    fx_close(&f);
}

static void add_pending_activate(TamgaOfflineState *state, void *arg) {
    TamgaOfflinePending p;
    const TamgaOfflineRequest *req = (const TamgaOfflineRequest *)arg;

    memset(&p, 0, sizeof(p));
    p.kind = TAMGA_OFFLINE_ACTIVATE;
    memcpy(p.nonce, tamga_offline_request_nonce(req), sizeof(p.nonce));
    memcpy(p.digest, tamga_offline_request_digest(req), sizeof(p.digest));
    p.created = FX_T0;
    OT_CHECK(tamga_offline_state_set_pending(state, &p, tamga_offline_request_text(req)));
}

TT_TEST(an_activation_bundle_is_refused_while_one_is_installed) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;

    /* A19, import side. The API cannot leave an activation pending over an
     * installed bundle, so the record is edited to a state a stale one could be in. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    TT_ASSERT(fx_install(&f, FX_T0, JTI_A));
    TT_ASSERT(fx_edit_state(&f, add_pending_activate, req));
    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_OFFLINE_ALREADY_INSTALLED);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_bundle_whose_files_disagree_with_its_envelope_is_the_opaque_error) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *license_mismatch;
    char *machine_mismatch;
    char *exp_mismatch;
    char *no_exp;

    /* A8: the signed envelope names the licence, the machine and the expiry the
     * files must carry. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    license_mismatch = fx_mint(
        &f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
        "{\"data\":{\"attributes\":{\"license_id\":\"01936f3e-0000-7000-8000-00000000b777\"}}}");
    machine_mismatch = fx_mint(
        &f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
        "{\"data\":{\"attributes\":{\"machine_id\":\"01936f3e-0000-7000-8000-00000000e777\"}}}");
    exp_mismatch = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
                           "{\"meta\":{\"exp\":1900000000}}");
    no_exp = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A,
                     "{\"meta\":{\"exp\":null}}");
    TT_ASSERT_EQ_INT(fx_import(&f, license_mismatch), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, machine_mismatch), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, exp_mismatch), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, no_exp), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    tamga_string_free(license_mismatch);
    tamga_string_free(machine_mismatch);
    tamga_string_free(exp_mismatch);
    tamga_string_free(no_exp);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(the_result_accessors_tolerate_a_null_handle) {
    int64_t out = 42;

    /* CC-L1: the request accessors already did; a caller that ignored a failed call must
     * not crash on the handle it never got. */
    TT_ASSERT_NULL(tamga_offline_verified_license(NULL));
    TT_ASSERT_NULL(tamga_offline_verified_machine(NULL));
    TT_ASSERT_EQ_INT(tamga_offline_verified_kind(NULL), TAMGA_OFFLINE_ACTIVATE);
    TT_ASSERT_NULL(tamga_offline_verified_jti(NULL));
    TT_ASSERT_NULL(tamga_offline_verified_kid(NULL));
    TT_ASSERT(tamga_offline_verified_issued_at(NULL) == 0);
    TT_ASSERT_FALSE(tamga_offline_verified_expires_at(NULL, &out));
    TT_ASSERT(out == 42);
    TT_ASSERT(tamga_offline_verified_trusted_now(NULL) == 0);
    TT_ASSERT_NULL(tamga_offline_receipt_jti(NULL));
    TT_ASSERT_NULL(tamga_offline_receipt_request(NULL));
    TT_ASSERT(tamga_offline_receipt_created_at(NULL) == 0);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(NULL), 0u);
    TT_ASSERT_NULL(tamga_offline_receipt_list_at(NULL, 0u));
}

int main(void) {
    TT_RUN(the_result_accessors_tolerate_a_null_handle);
    TT_RUN(an_activation_round_trips_from_request_to_a_verified_bundle);
    TT_RUN(the_sealed_state_never_holds_the_licence_key_or_the_bundle_in_the_clear);
    TT_RUN(asking_again_returns_the_same_request_and_a_discard_forgets_it);
    TT_RUN(a_replayed_bundle_finds_no_pending_request);
    TT_RUN(without_a_record_or_a_request_every_entry_point_gives_its_own_answer);
    TT_RUN(a_bundle_must_answer_the_waiting_request);
    TT_RUN(a_bundle_for_another_account_product_or_device_is_refused);
    TT_RUN(an_activator_pinned_to_a_licence_refuses_another_licences_bundle);
    TT_RUN(a_bundle_signed_by_an_unknown_key_is_the_one_opaque_error);
    TT_RUN(a_retired_key_installs_nothing_new_but_still_vouches_for_what_is_installed);
    TT_RUN(a_renewal_replaces_the_installed_bundle_and_must_be_newer);
    TT_RUN(an_activation_bundle_is_refused_while_one_is_installed);
    TT_RUN(a_bundle_whose_files_disagree_with_its_envelope_is_the_opaque_error);
    return TT_SUMMARY();
}
