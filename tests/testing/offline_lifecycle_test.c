/*
 * The offline activator's long-lived behaviour: handing the seat back, the
 * deactivation receipts, the rollback guard, request expiry, recovery from a
 * broken record and the configuration checks.
 */
#include "offline_fixture.h"

#include "offline/activator.h"
#include "offline/backend.h"
#include "util/base64.h"

#if !defined(_WIN32)
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

#define JTI_A "01936f3e-0000-7000-8000-00000000f001"
#define JTI_B "01936f3e-0000-7000-8000-00000000f002"
#define JTI_C "01936f3e-0000-7000-8000-00000000f003"

static void make_jti(char out[37], unsigned n) {
    (void)snprintf(out, 37u, "01936f3e-0000-7000-8000-0000000f%04x", n);
}

/* A machine id of its own for activation `n`: a later activation of the same machine
 * voids that machine's receipts (A40), so tests that count receipts use one each. */
static void make_machine(char out[37], unsigned n) {
    (void)snprintf(out, 37u, "01936f3e-0000-7000-8000-0000000e%04x", n);
}

/* Activates with bundle id `jti` at the fixture's current clock. */
static bool activate_now(Fx *f, const char *jti) {
    return fx_install(f, f->now, jti);
}

TT_TEST(handing_the_seat_back_disables_the_licence_and_remembers_the_bundle) {
    Fx f;
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineRequest *req = NULL;
    char *old_bundle;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(r), JTI_A);
    TT_ASSERT(strstr(tamga_offline_request_file_name(tamga_offline_receipt_request(r)),
                     "deactivate") != NULL);
    TT_ASSERT_EQ_INT(tamga_offline_request_kind(tamga_offline_receipt_request(r)),
                     TAMGA_OFFLINE_DEACTIVATE);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(r), FX_T0);
    tamga_offline_receipt_free(r);

    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_TOMBSTONED);
    TT_ASSERT(status.receipt_outstanding);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_MISSING);

    /* The bundle cannot be put back: tombstones are checked before the pending
     * request, so "revoked" is reachable. */
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    TT_ASSERT(status.receipt_outstanding);
    old_bundle = fx_mint(&f, NULL, req, "activate", f.now, f.now + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, old_bundle), TAMGA_ERR_OFFLINE_BUNDLE_REVOKED);
    tamga_string_free(old_bundle);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(every_receipt_survives_a_second_activation_and_deactivation) {
    Fx f;
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineReceiptList *list = NULL;
    char machine_a[37];
    char machine_b[37];

    TT_ASSERT(fx_open(&f));
    make_machine(machine_a, 1u);
    make_machine(machine_b, 2u);
    f.machine_id = machine_a;
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    f.now += 10;
    f.machine_id = machine_b;
    TT_ASSERT(activate_now(&f, JTI_B));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);

    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 2u);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(tamga_offline_receipt_list_at(list, 0u)), JTI_A);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(tamga_offline_receipt_list_at(list, 1u)), JTI_B);
    TT_ASSERT_NULL(tamga_offline_receipt_list_at(list, 2u));
    tamga_offline_receipt_list_free(list);

    /* With nothing installed the latest comes back again. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(r), JTI_B);
    tamga_offline_receipt_free(r);

    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(f.act, JTI_A), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(f.act, JTI_A), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 1u);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(f.act, JTI_B), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r),
                     TAMGA_ERR_STATE_MISSING);
    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(f.act, "nope"),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    fx_close(&f);
}

TT_TEST(a_seventeenth_receipt_is_refused_and_the_install_left_alone) {
    Fx f;
    TamgaOfflineReceipt *r = NULL;
    unsigned i;
    char jti[37];
    char machine[37];

    TT_ASSERT(fx_open(&f));
    f.machine_id = machine;
    for (i = 0u; i < 16u; i++) {
        make_jti(jti, i + 1u);
        make_machine(machine, i + 1u);
        TT_ASSERT(activate_now(&f, jti));
        TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
        tamga_offline_receipt_free(r);
        f.now += 5;
    }
    make_jti(jti, 99u);
    make_machine(machine, 99u);
    TT_ASSERT(activate_now(&f, jti));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r),
                     TAMGA_ERR_OFFLINE_RECEIPT_LIMIT);
    TT_ASSERT_NULL(r);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    fx_close(&f);
}

TT_TEST(a_renewal_waiting_for_a_seat_that_was_handed_back_is_dropped) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_TOMBSTONED);
    tamga_offline_receipt_free(r);
    tamga_offline_request_free(req);
    fx_close(&f);
}

static void remint_in(Fx *f, int64_t age, bool expect_new) {
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineReceipt *r = NULL;
    char first_nonce[44];
    const TamgaOfflineReceipt *shown;

    OT_CHECK(activate_now(f, JTI_A));
    OT_CHECK(tamga_offline_activator_create_deactivation_receipt(f->act, &r) == TAMGA_OK);
    (void)snprintf(first_nonce, sizeof(first_nonce), "%s",
                   tamga_offline_request_nonce(tamga_offline_receipt_request(r)));
    tamga_offline_receipt_free(r);
    f->now += age;
    OT_CHECK(tamga_offline_activator_pending_receipts(f->act, &list) == TAMGA_OK);
    shown = tamga_offline_receipt_list_at(list, 0u);
    OT_CHECK(shown != NULL);
    if (shown != NULL) {
        OT_CHECK(strcmp(tamga_offline_receipt_jti(shown), JTI_A) == 0);
        OT_CHECK((strcmp(tamga_offline_request_nonce(tamga_offline_receipt_request(shown)),
                         first_nonce) != 0) == expect_new);
        OT_CHECK(tamga_offline_receipt_created_at(shown) == (expect_new ? f->now : FX_T0));
    }
    tamga_offline_receipt_list_free(list);
}

TT_TEST(a_receipt_shown_again_after_seven_days_is_made_anew) {
    Fx f;

    /* A21 */
    TT_ASSERT(fx_open(&f));
    remint_in(&f, 7 * FX_DAY, false);
    fx_close(&f);
    TT_ASSERT(fx_open(&f));
    remint_in(&f, 7 * FX_DAY + 1, true);
    fx_close(&f);
}

static void raise_high_water_to(TamgaOfflineState *state, void *arg) {
    state->high_water = *(const int64_t *)arg;
}

TT_TEST(a_receipt_is_made_anew_against_the_trusted_time_not_the_system_clock) {
    Fx f;
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineReceipt *r = NULL;
    int64_t mark = FX_T0 + 8 * FX_DAY;

    /* A36: a clock set back must not keep a stale receipt alive. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    TT_ASSERT(fx_edit_state(&f, raise_high_water_to, &mark));
    f.now = FX_T0 + 1 * FX_DAY;
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(tamga_offline_receipt_list_at(list, 0u)),
                     mark);
    tamga_offline_receipt_list_free(list);
    fx_close(&f);
}

TT_TEST(a_receipt_that_cannot_be_persisted_is_still_shown) {
    Fx f;
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineReceipt *again = NULL;
    const TamgaOfflineReceipt *shown;

    /* A36: the owner must always be able to read the receipt. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    f.now = FX_T0 + 8 * FX_DAY;
    f.mem.fail_store = true;
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 1u);
    shown = tamga_offline_receipt_list_at(list, 0u);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(shown), JTI_A);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(shown), f.now);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &again), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(again), f.now);
    tamga_offline_receipt_free(again);
    f.mem.fail_store = false;
    fx_close(&f);
}

TT_TEST(the_latest_receipt_is_made_anew_when_shown_again_and_the_new_one_is_stored) {
    Fx f;
    TamgaOfflineReceipt *first = NULL;
    TamgaOfflineReceipt *again = NULL;
    TamgaOfflineReceipt *stored = NULL;
    char nonce[44];

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &first), TAMGA_OK);
    f.now += 8 * FX_DAY;
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &again), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(again), JTI_A);
    TT_ASSERT(strcmp(tamga_offline_request_nonce(tamga_offline_receipt_request(first)),
                     tamga_offline_request_nonce(tamga_offline_receipt_request(again))) != 0);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(again), f.now);
    (void)snprintf(nonce, sizeof(nonce), "%s",
                   tamga_offline_request_nonce(tamga_offline_receipt_request(again)));
    /* Stored: showing it a third time changes nothing. */
    f.now += 10;
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &stored), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_request_nonce(tamga_offline_receipt_request(stored)), nonce);
    tamga_offline_receipt_free(first);
    tamga_offline_receipt_free(again);
    tamga_offline_receipt_free(stored);
    fx_close(&f);
}

TT_TEST(the_clock_may_trail_the_high_water_mark_by_the_tolerance_and_no_more) {
    Fx f;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    f.now = FX_T0 + 1000;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    /* The mark is now 1000; the default tolerance is 300. */
    f.now = FX_T0 + 700;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    f.now = FX_T0 + 699;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_CLOCK_ROLLBACK);
    {
        int64_t t = 0;

        TT_ASSERT_EQ_INT(tamga_offline_activator_trusted_now(f.act, &t), TAMGA_ERR_CLOCK_ROLLBACK);
        f.now = FX_T0 + 700;
        TT_ASSERT_EQ_INT(tamga_offline_activator_trusted_now(f.act, &t), TAMGA_OK);
        TT_ASSERT_EQ_INT(t, FX_T0 + 1000);
    }
    fx_close(&f);
}

TT_TEST(a_renewal_imported_with_the_clock_behind_recovers_from_a_stuck_rollback) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *renewal;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    f.now = FX_T0 + 100000;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    f.now = FX_T0 + 500;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_CLOCK_ROLLBACK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    renewal = fx_mint(&f, NULL, req, "renew", f.now, f.now + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, renewal), TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    tamga_string_free(renewal);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_bundle_issued_more_than_a_minute_ahead_of_the_clock_is_not_yet_valid) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *ahead;
    char *edge;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    ahead = fx_mint(&f, NULL, req, "activate", FX_T0 + 61, FX_T0 + 61 + FX_TTL, JTI_A, NULL);
    edge = fx_mint(&f, NULL, req, "activate", FX_T0 + 60, FX_T0 + 60 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, ahead), TAMGA_ERR_FILE_NOT_YET_VALID);
    TT_ASSERT_EQ_INT(fx_import(&f, edge), TAMGA_OK);
    tamga_string_free(ahead);
    tamga_string_free(edge);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(the_installed_bundle_stops_verifying_when_its_files_expire) {
    Fx f;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    f.now = FX_T0 + FX_TTL - 1;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    f.now = FX_T0 + FX_TTL + 1000; /* past the verifier's clock-skew allowance */
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_EXPIRED);
    fx_close(&f);
}

TT_TEST(the_high_water_mark_is_persisted_at_most_once_a_minute_and_a_failure_is_returned) {
    Fx f;
    unsigned stores;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    stores = f.mem.stores;
    f.now = FX_T0 + 59;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(f.mem.stores, stores);
    f.now = FX_T0 + 60;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(f.mem.stores, stores + 1u);
    f.now = FX_T0 + 119;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(f.mem.stores, stores + 1u);

    /* Fail closed: a mark that could not be written is an error, not a shrug. */
    f.now = FX_T0 + 200;
    f.mem.fail_store = true;
    {
        TamgaOfflineVerified *v = NULL;

        TT_ASSERT_EQ_INT(tamga_offline_activator_verify_installed(f.act, &v),
                         TAMGA_ERR_STATE_BACKEND);
        TT_ASSERT_NULL(v);
        TT_ASSERT(strstr(tamga_last_error_message(), "disk full") != NULL);
    }
    fx_close(&f);
}

TT_TEST(verifying_reads_the_clock_once) {
    Fx f;

    /* A20 */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    f.clock_reads = 0u;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(f.clock_reads, 1u);
    fx_close(&f);
}

static void corrupt(Fx *f) {
    f->mem.bytes[f->mem.len / 2u] ^= 0x01u;
}

TT_TEST(a_damaged_record_is_tampered_and_only_a_new_activation_recovers) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineReceipt *r = NULL;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    corrupt(&f);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    /* The reset loses the receipts and the handed-back ids, as documented. */
    TT_ASSERT(!status.receipt_outstanding);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_changed_licence_key_or_device_cannot_open_the_record) {
    Fx f;

    /* A24: indistinguishable from damage, and recovered the same way (A1). */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(fx_reopen(&f, NULL, NULL, "another-licence-key"), TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(fx_reopen(&f, NULL, "another-device", NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_TAMPERED);
    fx_close(&f);
}

TT_TEST(a_backend_that_says_invalid_is_tampered_and_one_that_fails_is_a_backend_error) {
    Fx f;
    TamgaOfflineRequest *req = NULL;

    TT_ASSERT(fx_open(&f));
    f.mem.force_load = true;
    f.mem.forced_load_status = TAMGA_OFFLINE_STATE_INVALID;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_TAMPERED);
    f.mem.forced_load_status = TAMGA_OFFLINE_STATE_ERROR;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_STATE_BACKEND);
    /* Only tampering recovers; a failing backend does not reset anything. */
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_ERR_STATE_BACKEND);
    f.mem.force_load = false;
    f.mem.fail_store = true;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_ERR_STATE_BACKEND);
    TT_ASSERT_NULL(req);
    fx_close(&f);
}

TT_TEST(a_request_made_while_the_clock_ran_ahead_is_not_live) {
    Fx f;
    TamgaOfflineRequest *ahead = NULL;
    TamgaOfflineRequest *fresh = NULL;
    TamgaOfflineRequest *pending = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    char *bundle;

    /* A23 */
    TT_ASSERT(fx_open(&f));
    f.now = FX_T0 + 1000;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &ahead),
        TAMGA_OK);
    f.now = FX_T0 + 700;
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    f.now = FX_T0 + 699;
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_NONE);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &pending),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    bundle = fx_mint(&f, NULL, ahead, "activate", f.now, f.now + FX_TTL, JTI_A, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &fresh),
        TAMGA_OK);
    TT_ASSERT(strcmp(tamga_offline_request_nonce(ahead), tamga_offline_request_nonce(fresh)) != 0);
    tamga_string_free(bundle);
    tamga_offline_request_free(ahead);
    tamga_offline_request_free(fresh);
    fx_close(&f);
}

TT_TEST(a_pending_request_expires_after_thirty_days) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineRequest *again = NULL;
    TamgaOfflineRequest *next = NULL;

    /* A5b */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    f.now = FX_T0 + 30 * FX_DAY;
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &again), TAMGA_OK);
    tamga_offline_request_free(again);
    f.now = FX_T0 + 30 * FX_DAY + 1;
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &again),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &next),
        TAMGA_OK);
    TT_ASSERT(strcmp(tamga_offline_request_nonce(req), tamga_offline_request_nonce(next)) != 0);
    tamga_offline_request_free(req);
    tamga_offline_request_free(next);
    fx_close(&f);
}

TT_TEST(a_request_of_the_other_kind_replaces_the_pending_one) {
    Fx f;
    TamgaOfflineRequest *renew = NULL;
    TamgaOfflineRequest *pending = NULL;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &renew), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_request(f.act, &pending), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_request_kind(pending), TAMGA_OFFLINE_RENEW);
    tamga_offline_request_free(pending);
    tamga_offline_request_free(renew);
    fx_close(&f);
}

TT_TEST(a_deactivation_cannot_be_asked_for_as_a_plain_request) {
    Fx f;
    TamgaOfflineRequest *req = NULL;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_DEACTIVATE, NULL, &req),
        TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, (TamgaOfflineKind)9, NULL, &req),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    fx_close(&f);
}

TT_TEST(no_error_message_holds_the_licence_key) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineVerified *v = NULL;
    TamgaOfflineReceipt *r = NULL;
    TamgaErrorCode codes[6];
    char messages[6][512];
    size_t i;

    TT_ASSERT(fx_open(&f));
    codes[0] = tamga_offline_activator_import_bundle(f.act, "junk", 4u, &v);
    (void)snprintf(messages[0], sizeof(messages[0]), "%s", tamga_last_error_message());
    codes[1] = tamga_offline_activator_create_deactivation_receipt(f.act, &r);
    (void)snprintf(messages[1], sizeof(messages[1]), "%s", tamga_last_error_message());
    codes[2] = tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req);
    (void)snprintf(messages[2], sizeof(messages[2]), "%s", tamga_last_error_message());
    f.mem.fail_store = true;
    codes[3] = tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req);
    (void)snprintf(messages[3], sizeof(messages[3]), "%s", tamga_last_error_message());
    f.mem.fail_store = false;
    f.mem.force_load = true;
    f.mem.forced_load_status = TAMGA_OFFLINE_STATE_INVALID;
    codes[4] = fx_verify(&f);
    (void)snprintf(messages[4], sizeof(messages[4]), "%s", tamga_last_error_message());
    codes[5] = tamga_offline_activator_discard_pending(f.act);
    (void)snprintf(messages[5], sizeof(messages[5]), "%s", tamga_last_error_message());
    for (i = 0u; i < 6u; i++) {
        TT_ASSERT(codes[i] != TAMGA_OK);
        TT_ASSERT(strstr(messages[i], f.license_key) == NULL);
    }
    fx_close(&f);
}

static void tombstone_installed(TamgaOfflineState *state, void *arg) {
    (void)arg;
    tamga_offline_state_tombstone(state, state->installed.jti);
}

TT_TEST(an_installed_bundle_whose_id_is_tombstoned_is_revoked_on_every_read) {
    Fx f;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};

    /* A26: defence in depth, should a lost update ever restore an installed bundle. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT(fx_edit_state(&f, tombstone_installed, NULL));
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_ERR_OFFLINE_BUNDLE_REVOKED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status),
                     TAMGA_ERR_OFFLINE_BUNDLE_REVOKED);
    fx_close(&f);
}

static void receipt_created_at(TamgaOfflineState *state, void *arg) {
    state->receipts[0].created = *(const int64_t *)arg;
}

TT_TEST(a_receipt_dated_in_the_future_is_made_anew_when_shown) {
    Fx f;
    TamgaOfflineReceiptList *list = NULL;
    int64_t created = FX_T0 + 300;
    char nonce[44];

    /* A28 */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    {
        TamgaOfflineReceipt *r = NULL;

        TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
        (void)snprintf(nonce, sizeof(nonce), "%s",
                       tamga_offline_request_nonce(tamga_offline_receipt_request(r)));
        tamga_offline_receipt_free(r);
    }
    TT_ASSERT(fx_edit_state(&f, receipt_created_at, &created));
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_request_nonce(
                         tamga_offline_receipt_request(tamga_offline_receipt_list_at(list, 0u))),
                     nonce);
    tamga_offline_receipt_list_free(list);
    created = FX_T0 + 301;
    TT_ASSERT(fx_edit_state(&f, receipt_created_at, &created));
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT(strcmp(tamga_offline_request_nonce(
                         tamga_offline_receipt_request(tamga_offline_receipt_list_at(list, 0u))),
                     nonce) != 0);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(tamga_offline_receipt_list_at(list, 0u)),
                     FX_T0);
    tamga_offline_receipt_list_free(list);
    fx_close(&f);
}

#define MACHINE_OTHER "01936f3e-0000-7000-8000-00000000e002"

static size_t receipt_count(Fx *f) {
    TamgaOfflineReceiptList *list = NULL;
    size_t n = 0u;

    OT_CHECK(tamga_offline_activator_pending_receipts(f->act, &list) == TAMGA_OK);
    n = tamga_offline_receipt_list_count(list);
    tamga_offline_receipt_list_free(list);
    return n;
}

TT_TEST(importing_an_activation_voids_the_receipts_of_that_machine) {
    Fx f;
    TamgaOfflineReceipt *r = NULL;

    /* A40: a receipt says "this device disabled itself"; an activation for the same
     * machine makes that false, so the receipt must no longer be submittable. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(r), JTI_A);
    tamga_offline_receipt_free(r);
    TT_ASSERT_EQ_SIZE(receipt_count(&f), 1u);

    f.now += 10;
    TT_ASSERT(activate_now(&f, JTI_B));
    TT_ASSERT_EQ_SIZE(receipt_count(&f), 0u);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    fx_close(&f);
}

TT_TEST(importing_an_activation_keeps_the_receipts_of_other_machines) {
    Fx f;
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineReceipt *r = NULL;

    TT_ASSERT(fx_open(&f));
    f.machine_id = MACHINE_OTHER;
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    f.machine_id = NULL;
    f.now += 10;
    TT_ASSERT(activate_now(&f, JTI_B));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    TT_ASSERT_EQ_SIZE(receipt_count(&f), 2u);

    f.now += 10;
    TT_ASSERT(activate_now(&f, JTI_C));
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 1u);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(tamga_offline_receipt_list_at(list, 0u)), JTI_A);
    tamga_offline_receipt_list_free(list);
    fx_close(&f);
}

static void add_receipt_for_default_machine(TamgaOfflineState *state, void *arg) {
    TamgaOfflineStoredReceipt r;

    (void)arg;
    memset(&r, 0, sizeof(r));
    memcpy(r.jti, JTI_C, sizeof(JTI_C));
    memset(r.nonce, 'A', TAMGA_OFFLINE_NONCE_LEN);
    memset(r.digest, '0', TAMGA_OFFLINE_DIGEST_LEN);
    r.created = FX_T0;
    memcpy(r.license_id, TAMGA_TESTING_DEFAULT_LICENSE_ID,
           sizeof(TAMGA_TESTING_DEFAULT_LICENSE_ID));
    memcpy(r.machine_id, TAMGA_TESTING_DEFAULT_MACHINE_ID,
           sizeof(TAMGA_TESTING_DEFAULT_MACHINE_ID));
    OT_CHECK(tamga_offline_state_add_receipt(state, &r, "tor1.x"));
}

TT_TEST(importing_a_renewal_voids_the_receipts_of_that_machine) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT(fx_edit_state(&f, add_receipt_for_default_machine, NULL));
    TT_ASSERT_EQ_SIZE(receipt_count(&f), 1u);

    f.now += 10;
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "renew", f.now, f.now + FX_TTL, JTI_B, NULL);
    TT_ASSERT_NOT_NULL(bundle);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(receipt_count(&f), 0u);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    fx_close(&f);
}

/* The bundle with an unsigned member of `pad` bytes added to its envelope. */
static char *padded_bundle(const char *bundle, size_t pad) {
    const char *begin = strchr(bundle, '\n');
    const char *end = strstr(bundle, "\n-----END");
    size_t json_len = 0u;
    unsigned char *json =
        tamga_base64_decode_alloc(begin + 1, (size_t)(end - begin - 1), &json_len);
    char *padding;
    char *edited;
    char *body;
    char *out;
    size_t out_cap;

    if (json == NULL) {
        return NULL;
    }
    padding = (char *)malloc(pad + 1u);
    edited = (char *)malloc(json_len + pad + 32u);
    if (padding == NULL || edited == NULL) {
        return NULL;
    }
    memset(padding, 'p', pad);
    padding[pad] = '\0';
    /* json is {"enc":...,"sig":...,"alg":...}: add a member before the closing brace */
    (void)snprintf(edited, json_len + pad + 32u, "%.*s,\"pad\":\"%s\"}", (int)(json_len - 1u),
                   (const char *)json, padding);
    body = tamga_base64_encode_alloc((const unsigned char *)edited, strlen(edited));
    out_cap = strlen(body) + 128u;
    out = (char *)malloc(out_cap);
    (void)snprintf(out, out_cap,
                   "-----BEGIN TAMGA OFFLINE BUNDLE-----\n%s\n-----END TAMGA OFFLINE BUNDLE-----\n",
                   body);
    free(padding);
    free(edited);
    tamga_free(json);
    tamga_free(body);
    return out;
}

TT_TEST(the_installed_bundle_is_stored_canonically_not_as_imported) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *plain;
    char *padded;
    size_t plain_len;

    /* A29: unsigned padding cannot grow the sealed record. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    plain = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(plain);
    plain_len = strlen(plain);
    padded = padded_bundle(plain, 400000u);
    TT_ASSERT_NOT_NULL(padded);
    TT_ASSERT(strlen(padded) > 400000u);
    TT_ASSERT_EQ_INT(fx_import(&f, padded), TAMGA_OK);
    TT_ASSERT(f.mem.len < plain_len + 2000u);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    free(padded);
    tamga_string_free(plain);
    tamga_offline_request_free(req);
    fx_close(&f);
}

/* The bundle with its envelope JSON edited: `edit` gets the decoded envelope and
 * returns a malloc'd replacement. */
typedef char *(*EnvelopeEdit)(const char *json);

static char *edited_bundle(const char *bundle, EnvelopeEdit edit) {
    const char *begin = strchr(bundle, '\n');
    const char *end = strstr(bundle, "\n-----END");
    size_t json_len = 0u;
    unsigned char *json =
        tamga_base64_decode_alloc(begin + 1, (size_t)(end - begin - 1), &json_len);
    char *text;
    char *edited;
    char *body;
    char *out;
    size_t out_cap;

    if (json == NULL) {
        return NULL;
    }
    text = (char *)malloc(json_len + 1u);
    memcpy(text, json, json_len);
    text[json_len] = '\0';
    edited = edit(text);
    body = tamga_base64_encode_alloc((const unsigned char *)edited, strlen(edited));
    out_cap = strlen(body) + 128u;
    out = (char *)malloc(out_cap);
    (void)snprintf(out, out_cap,
                   "-----BEGIN TAMGA OFFLINE BUNDLE-----\n%s\n-----END TAMGA OFFLINE BUNDLE-----\n",
                   body);
    free(text);
    free(edited);
    tamga_free(json);
    tamga_free(body);
    return out;
}

/* Points at the character just before the closing quote of member `key`'s value. */
static char *member_tail(char *json, const char *key) {
    char needle[16];
    char *at;
    char *close;

    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    at = strstr(json, needle);
    if (at == NULL) {
        return NULL;
    }
    close = strchr(at + strlen(needle), '"');
    return close;
}

static char *flip_signature_padding_bits(const char *json) {
    char *copy = (char *)malloc(strlen(json) + 1u);
    char *close;

    memcpy(copy, json, strlen(json) + 1u);
    close = member_tail(copy, "sig");
    /* ...AB== : the last data character carries four unused bits. */
    if (close != NULL && close[-1] == '=' && close[-2] == '=') {
        char *last = close - 3;

        *last = (*last == 'A') ? 'B' : 'A';
    }
    return copy;
}

static char *break_signature_with_a_line_break(const char *json) {
    char *copy = (char *)malloc(strlen(json) + 8u);
    char *close;
    size_t head;

    memcpy(copy, json, strlen(json) + 1u);
    close = member_tail(copy, "sig");
    head = (size_t)(close - copy) - 8u;
    /* splice a JSON "\n" escape into the middle of the signature */
    memmove(copy + head + 2u, copy + head, strlen(copy + head) + 1u);
    copy[head] = '\\';
    copy[head + 1u] = 'n';
    return copy;
}

TT_TEST(a_signature_that_is_not_canonical_base64_is_refused_before_anything_is_stored) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *plain;
    char *flipped;
    char *broken;

    /* A33 */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    plain = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(plain);
    flipped = edited_bundle(plain, flip_signature_padding_bits);
    broken = edited_bundle(plain, break_signature_with_a_line_break);
    TT_ASSERT_NOT_NULL(flipped);
    TT_ASSERT_NOT_NULL(broken);
    TT_ASSERT_EQ_INT(fx_import(&f, flipped), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, broken), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(fx_import(&f, plain), TAMGA_OK);
    free(flipped);
    free(broken);
    tamga_string_free(plain);
    tamga_offline_request_free(req);
    fx_close(&f);
}

TT_TEST(a_retired_key_set_built_through_the_public_constructor_works_as_documented) {
    Fx f;
    TamgaSigningKeySet *set = NULL;
    TamgaOfflineRequest *req = NULL;
    char *b64 = NULL;
    char *renewal;

    /* A4 / A15 through tamga_signing_key_set_add_retired_public_key() */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_testing_key_public_base64(f.key, &b64), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_retired_public_key(set, b64), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_retired_public_key(set, "not base64!"),
                     TAMGA_ERR_INVALID_BASE64);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_retired_public_key(NULL, b64),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_retired_public_key(set, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(fx_reopen(&f, set, NULL, NULL), TAMGA_OK);
    f.now = FX_T0 + 100;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    renewal = fx_mint(&f, NULL, req, "renew", f.now, f.now + FX_TTL, JTI_B, NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, renewal), TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    tamga_string_free(renewal);
    tamga_string_free(b64);
    tamga_offline_request_free(req);
    tamga_signing_key_set_free(set);
    fx_close(&f);
}

static void base_config(Fx *f, TamgaOfflineConfig *cfg);

/* A second activator on the same record: another process of the same app. */
typedef struct Rival {
    Fx *fx;
    TamgaOfflineStatus status;
    TamgaErrorCode code;
    bool renew; /* renew instead of handing back */
} Rival;

static void rival_hands_the_seat_back(void *context) {
    Rival *rival = (Rival *)context;
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *other = NULL;
    TamgaOfflineReceipt *r = NULL;

    base_config(rival->fx, &cfg);
    cfg.clock = fx_clock;
    cfg.clock_user_data = rival->fx;
    OT_CHECK(tamga_offline_activator_new(&cfg, &other) == TAMGA_OK);
    if (rival->renew) {
        TamgaOfflineRequest *req = NULL;
        char *bundle;

        OT_CHECK(tamga_offline_activator_create_request(other, TAMGA_OFFLINE_RENEW, NULL, &req) ==
                 TAMGA_OK);
        bundle = fx_mint(rival->fx, NULL, req, "renew", rival->fx->now, rival->fx->now + FX_TTL,
                         JTI_B, NULL);
        OT_CHECK(bundle != NULL);
        if (bundle != NULL) {
            TamgaOfflineVerified *v = NULL;

            rival->code = tamga_offline_activator_import_bundle(other, bundle, strlen(bundle), &v);
            tamga_offline_verified_free(v);
        }
        tamga_string_free(bundle);
        tamga_offline_request_free(req);
    } else {
        rival->code = tamga_offline_activator_create_deactivation_receipt(other, &r);
        tamga_offline_receipt_free(r);
    }
    tamga_offline_activator_free(other);
}

TT_TEST(a_verification_never_writes_back_a_record_loaded_before_a_concurrent_update) {
    Fx f;
    Rival rival;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineVerified *v = NULL;

    /* A27: the other process lands between verify's load and its save. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    memset(&rival, 0, sizeof(rival));
    rival.fx = &f;
    f.now = FX_T0 + 100; /* the 60 s persist interval has passed */
    f.mem.after_load = rival_hands_the_seat_back;
    f.mem.after_load_context = &rival;
    TT_ASSERT_EQ_INT(tamga_offline_activator_verify_installed(f.act, &v), TAMGA_ERR_STATE_MISSING);
    TT_ASSERT_NULL(v);
    TT_ASSERT_EQ_INT(rival.code, TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_TOMBSTONED);
    TT_ASSERT(status.receipt_outstanding);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 1u);
    tamga_offline_receipt_list_free(list);
    fx_close(&f);
}

/* --- the file backend through the activator ----------------------------------------- */

TT_TEST(a_verification_overtaken_by_a_renewal_verifies_the_renewal_once_more) {
    Fx f;
    Rival rival;
    TamgaOfflineVerified *v = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};

    /* A34/A34b: the call reports what the record holds when it writes, not what it read:
     * a legitimate renewal in between is verified from the fresh record, once. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    memset(&rival, 0, sizeof(rival));
    rival.fx = &f;
    rival.renew = true;
    f.now = FX_T0 + 100;
    f.mem.after_load = rival_hands_the_seat_back;
    f.mem.after_load_context = &rival;
    TT_ASSERT_EQ_INT(tamga_offline_activator_verify_installed(f.act, &v), TAMGA_OK);
    TT_ASSERT_NOT_NULL(v);
    TT_ASSERT_EQ_STR(tamga_offline_verified_jti(v), JTI_B);
    tamga_offline_verified_free(v);
    TT_ASSERT_EQ_INT(rival.code, TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(f.act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_INSTALLED);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    fx_close(&f);
}

/* Two renewals chained across one verify_installed call: the first lands after the
 * call's load, the second after the retry's load. */
typedef struct ChainedRenewals {
    Fx *fx;
    int seen;
    int fired;
    TamgaErrorCode codes[2];
} ChainedRenewals;

static void chained_renewals_hook(void *context) {
    static const int fire_at[2] = {1, 3};
    static const char *const jtis[2] = {JTI_B, JTI_C};
    ChainedRenewals *chain = (ChainedRenewals *)context;
    Fx *fx = chain->fx;
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *other = NULL;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineVerified *v = NULL;
    char *bundle;

    chain->seen++;
    if (chain->fired >= 2) {
        return;
    }
    if (chain->seen != fire_at[chain->fired]) {
        fx->mem.after_load = chained_renewals_hook; /* one-shot: re-arm to count the next load */
        fx->mem.after_load_context = chain;
        return;
    }
    base_config(fx, &cfg);
    cfg.clock = fx_clock;
    cfg.clock_user_data = fx;
    OT_CHECK(tamga_offline_activator_new(&cfg, &other) == TAMGA_OK);
    OT_CHECK(tamga_offline_activator_create_request(other, TAMGA_OFFLINE_RENEW, NULL, &req) ==
             TAMGA_OK);
    bundle = fx_mint(fx, NULL, req, "renew", fx->now, fx->now + FX_TTL, jtis[chain->fired], NULL);
    OT_CHECK(bundle != NULL);
    if (bundle != NULL) {
        chain->codes[chain->fired] =
            tamga_offline_activator_import_bundle(other, bundle, strlen(bundle), &v);
    }
    tamga_offline_verified_free(v);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    tamga_offline_activator_free(other);
    chain->fired++;
    fx->now += 100; /* the retry must also be due to persist its mark */
    fx->mem.after_load = chained_renewals_hook;
    fx->mem.after_load_context = chain;
}

TT_TEST(a_verification_overtaken_twice_asks_for_another_call_instead_of_looping) {
    Fx f;
    ChainedRenewals chain;
    TamgaOfflineVerified *v = NULL;

    /* A34c: the single retry is overtaken as well. That is not "nothing installed". */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    memset(&chain, 0, sizeof(chain));
    chain.fx = &f;
    f.now = FX_T0 + 100;
    f.mem.after_load = chained_renewals_hook;
    f.mem.after_load_context = &chain;
    TT_ASSERT_EQ_INT(tamga_offline_activator_verify_installed(f.act, &v), TAMGA_ERR_STATE_BACKEND);
    TT_ASSERT_NULL(v);
    TT_ASSERT(strstr(tamga_last_error_message(), "call again") != NULL);
    TT_ASSERT_EQ_INT(chain.codes[0], TAMGA_OK);
    TT_ASSERT_EQ_INT(chain.codes[1], TAMGA_OK);
    f.mem.after_load = NULL;
    /* The next call simply verifies what is installed now. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_verify_installed(f.act, &v), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_offline_verified_jti(v), JTI_C);
    tamga_offline_verified_free(v);
    fx_close(&f);
}

#if !defined(_WIN32)
TT_TEST(the_state_lock_is_never_handed_out_empty_for_a_directory_that_is_not_there) {
    Fx f;
    char base[512];
    char dir[640];
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    TamgaActivatorLock lock;
    struct stat st;

    /* CSEC-L6: a write path told "locked" with no lock held would write unprotected. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    base_config(&f, &cfg);
    cfg.state_backend = NULL;
    cfg.state_dir = dir;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_activator_lock(act, false, &lock), TAMGA_ERR_STATE_MISSING);
    TT_ASSERT(stat(dir, &st) != 0);
    TT_ASSERT_EQ_INT(tamga_activator_lock(act, true, &lock), TAMGA_OK);
    tamga_activator_unlock(&lock);
    tamga_offline_activator_free(act);
    ot_remove_tree(base);
    fx_close(&f);
}
#endif

TT_TEST(a_clock_at_the_largest_time_is_not_mistaken_for_a_rollback) {
    Fx f;
    int64_t trusted = 0;

    /* CSEC-N1: the tolerance is added to the caller's clock value, which may be anything. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(activate_now(&f, JTI_A));
    f.now = INT64_MAX;
    TT_ASSERT_EQ_INT(tamga_offline_activator_trusted_now(f.act, &trusted), TAMGA_OK);
    TT_ASSERT(trusted == INT64_MAX);
    fx_close(&f);
}

TT_TEST(the_saturating_add_holds_at_both_ends_of_the_range) {
    /* CC2-L3: a negative addend must saturate downwards, not overflow the guard. */
    TT_ASSERT(tamga_offline_sat_add(INT64_MAX, 1) == INT64_MAX);
    TT_ASSERT(tamga_offline_sat_add(INT64_MAX - 5, 60) == INT64_MAX);
    TT_ASSERT(tamga_offline_sat_add(5, 60) == 65);
    TT_ASSERT(tamga_offline_sat_add(INT64_MIN, -1) == INT64_MIN);
    TT_ASSERT(tamga_offline_sat_add(INT64_MIN + 5, -60) == INT64_MIN);
    TT_ASSERT(tamga_offline_sat_add(5, -10) == -5);
    TT_ASSERT(tamga_offline_sat_add(5, INT64_MIN) == INT64_MIN + 5);
    TT_ASSERT(tamga_offline_sat_add(-5, INT64_MIN) == INT64_MIN);
    TT_ASSERT(tamga_offline_sat_add(INT64_MAX, INT64_MIN) == -1);
    TT_ASSERT(tamga_offline_sat_add(INT64_MIN, INT64_MAX) == -1);
    TT_ASSERT(tamga_offline_sat_add(INT64_MAX, INT64_MAX) == INT64_MAX);
}

/* CC2-M3: the skew and persist-interval additions in the import and in a verification
 * saturate as well, so a clock at the largest time neither refuses a bundle as issued in
 * the future nor rewrites the record on every call. */
TT_TEST(a_clock_at_the_largest_time_can_import_and_verify_a_bundle) {
    Fx f;
    TamgaOfflineRequest *req = NULL;
    char *bundle;
    unsigned stores;

    TT_ASSERT(fx_open(&f));
    /* Within the skew of the end of time, but short of the bundle's expiry. */
    f.now = INT64_MAX - 20;
    f.licence_never_expires = true;
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "activate", INT64_MAX - 100, INT64_MAX, JTI_A, NULL);
    TT_ASSERT(bundle != NULL);
    TT_ASSERT_EQ_INT(fx_import(&f, bundle), TAMGA_OK);
    tamga_string_free(bundle);
    tamga_offline_request_free(req);

    stores = f.mem.stores;
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(fx_verify(&f), TAMGA_OK);
    TT_ASSERT_EQ_INT(f.mem.stores, stores);
    fx_close(&f);
}

#if !defined(_WIN32)
TT_TEST(calls_that_cannot_write_never_create_the_state_directory) {
    Fx f;
    char base[512];
    char dir[640];
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineReceipt *receipt = NULL;
    TamgaOfflineRequest *req = NULL;
    struct stat st;

    /* A35 */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    base_config(&f, &cfg);
    cfg.state_backend = NULL;
    cfg.state_dir = dir;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(act, &list), TAMGA_OK);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(
                         act, "01936f3e-0000-7000-8000-00000000f001"),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(act, &receipt),
                     TAMGA_ERR_STATE_MISSING);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_ERR_STATE_MISSING);
    TT_ASSERT(lstat(dir, &st) != 0);
    /* a call that does write makes it */
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, NULL, &req), TAMGA_OK);
    TT_ASSERT_EQ_INT(lstat(dir, &st), 0);
    tamga_offline_request_free(req);
    tamga_offline_activator_free(act);
    ot_remove_tree(base);
    fx_close(&f);
}

/* An fx whose activator keeps its record in `dir` (the built-in file backend). */
static bool fx_use_dir(Fx *f, const char *dir) {
    TamgaOfflineConfig cfg;

    tamga_offline_activator_free(f->act);
    f->act = NULL;
    base_config(f, &cfg);
    cfg.state_backend = NULL;
    cfg.state_dir = dir;
    cfg.clock = fx_clock;
    cfg.clock_user_data = f;
    cfg.page_base_url = "https://app.example.test/offline";
    return tamga_offline_activator_new(&cfg, &f->act) == TAMGA_OK;
}

static bool file_exists(const char *path) {
    struct stat st;

    return lstat(path, &st) == 0;
}

static char *ot_read_file(const char *path, size_t *len) {
    FILE *file = fopen(path, "rb");
    char *data = (char *)malloc(1u << 20);

    *len = 0u;
    if (file == NULL || data == NULL) {
        if (file != NULL) {
            (void)fclose(file);
        }
        free(data);
        return NULL;
    }
    *len = fread(data, 1u, 1u << 20, file);
    (void)fclose(file);
    return data;
}

static bool same_bytes(const char *path, const char *copy_path) {
    size_t a_len = 0u;
    size_t b_len = 0u;
    char *a = ot_read_file(path, &a_len);
    char *b = ot_read_file(copy_path, &b_len);
    bool same = a != NULL && b != NULL && a_len == b_len && memcmp(a, b, a_len) == 0;

    free(a);
    free(b);
    return same;
}

TT_TEST(receipts_are_returned_when_the_state_lock_cannot_be_taken_and_nothing_is_persisted) {
    Fx f;
    char base[512];
    char dir[640];
    char state[760];
    char lockfile[760];
    char copy[760];
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineReceiptList *list = NULL;
    int64_t first_created;

    /* A36b */
    if (geteuid() == 0) {
        return;
    }
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    (void)snprintf(state, sizeof(state), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    (void)snprintf(lockfile, sizeof(lockfile), "%s/.offline-state-v1.lock", dir);
    (void)snprintf(copy, sizeof(copy), "%s/copy", base);
    TT_ASSERT(fx_use_dir(&f, dir));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    first_created = tamga_offline_receipt_created_at(r);
    tamga_offline_receipt_free(r);
    r = NULL;
    TT_ASSERT_EQ_INT(rename(state, copy), 0);
    TT_ASSERT_EQ_INT(link(copy, state), 0);

    /* The lock cannot be taken: no lock file and a read-only directory. */
    f.now = FX_T0 + 8 * FX_DAY;
    TT_ASSERT_EQ_INT(unlink(lockfile), 0);
    TT_ASSERT_EQ_INT(chmod(dir, 0500), 0);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_offline_receipt_list_count(list), 1u);
    TT_ASSERT_EQ_STR(tamga_offline_receipt_jti(tamga_offline_receipt_list_at(list, 0u)), JTI_A);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(tamga_offline_receipt_list_at(list, 0u)),
                     f.now);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_receipt_created_at(r), f.now);
    tamga_offline_receipt_free(r);
    TT_ASSERT_EQ_INT(chmod(dir, 0700), 0);
    TT_ASSERT(!file_exists(lockfile));
    TT_ASSERT(same_bytes(state, copy));

    /* With the lock available the re-mint is kept, and a later call does not repeat it. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT(!same_bytes(state, copy));
    TT_ASSERT(first_created < f.now);

    TT_ASSERT_EQ_INT(unlink(copy), 0);
    ot_remove_tree(base);
    fx_close(&f);
}

/* A36c: a clock that lets a second activator on the same directory act between
 * this one's first reading of the time and the record it then loads. */
typedef struct HookClock {
    TamgaOfflineActivator *rival;
    int64_t now;
    unsigned calls;
    TamgaErrorCode rival_code;
} HookClock;

static int64_t hook_clock(void *user) {
    HookClock *h = (HookClock *)user;
    TamgaOfflineReceipt *r = NULL;

    if (h->calls++ == 0u && h->rival != NULL) {
        h->rival_code = tamga_offline_activator_create_deactivation_receipt(h->rival, &r);
        tamga_offline_receipt_free(r);
    }
    return h->now;
}

static long elapsed_ms_since(const struct timespec *t0) {
    struct timespec t1;

    (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    return ((long)(t1.tv_sec - t0->tv_sec) * 1000L) + ((t1.tv_nsec - t0->tv_nsec) / 1000000L);
}

static void stale_receipt_with_a_concurrent_hand_back(bool list_instead) {
    Fx f;
    char base[512];
    char dir[640];
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *first = NULL;
    TamgaOfflineReceipt *r = NULL;
    TamgaOfflineReceiptList *list = NULL;
    HookClock hook;
    struct timespec t0;
    TamgaErrorCode code;

    OT_CHECK(fx_open(&f));
    OT_CHECK(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    OT_CHECK(fx_use_dir(&f, dir));
    OT_CHECK(activate_now(&f, JTI_A));

    /* The first activator's seat is handed back by a second one while the first is
     * about to re-show it more than seven days later. */
    memset(&hook, 0, sizeof(hook));
    hook.rival = f.act;
    hook.now = FX_T0 + 8 * FX_DAY;
    base_config(&f, &cfg);
    cfg.state_backend = NULL;
    cfg.state_dir = dir;
    cfg.clock = hook_clock;
    cfg.clock_user_data = &hook;
    cfg.page_base_url = "https://app.example.test/offline";
    OT_CHECK(tamga_offline_activator_new(&cfg, &first) == TAMGA_OK);
    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    if (list_instead) {
        code = tamga_offline_activator_pending_receipts(first, &list);
    } else {
        code = tamga_offline_activator_create_deactivation_receipt(first, &r);
    }
    OT_CHECK(code == TAMGA_OK);
    OT_CHECK(elapsed_ms_since(&t0) < 2000);
    OT_CHECK(hook.rival_code == TAMGA_OK);
    if (list_instead) {
        OT_CHECK(tamga_offline_receipt_list_count(list) == 1u);
        OT_CHECK(tamga_offline_receipt_created_at(tamga_offline_receipt_list_at(list, 0u)) ==
                 hook.now);
    } else {
        OT_CHECK(tamga_offline_receipt_created_at(r) == hook.now);
    }
    tamga_offline_receipt_free(r);
    tamga_offline_receipt_list_free(list);
    tamga_offline_activator_free(first);
    ot_remove_tree(base);
    fx_close(&f);
}

TT_TEST(a_stale_receipt_re_shown_after_a_concurrent_hand_back_does_not_stall) {
    stale_receipt_with_a_concurrent_hand_back(false);
}

TT_TEST(a_stale_receipt_listed_after_a_concurrent_hand_back_does_not_stall) {
    stale_receipt_with_a_concurrent_hand_back(true);
}

TT_TEST(an_import_with_no_pending_request_touches_nothing_on_disk) {
    Fx f;
    char base[512];
    char dir[640];
    char lockfile[760];
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineVerified *v = NULL;
    char *bundle;

    /* A35: a refusing import creates neither the directory nor the lock file. */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    (void)snprintf(lockfile, sizeof(lockfile), "%s/.offline-state-v1.lock", dir);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_OK);
    bundle = fx_mint(&f, NULL, req, "activate", FX_T0, FX_T0 + FX_TTL, JTI_A, NULL);
    TT_ASSERT_NOT_NULL(bundle);
    tamga_offline_request_free(req);

    /* No directory: a fresh activator over a path that does not exist. */
    TT_ASSERT(fx_use_dir(&f, dir));
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT(!file_exists(dir));

    /* An existing directory with a record but no pending request. */
    TT_ASSERT_EQ_INT(mkdir(dir, 0700), 0);
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT(!file_exists(lockfile));
    TT_ASSERT(activate_now(&f, JTI_B));
    TT_ASSERT_EQ_INT(unlink(lockfile), 0);
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, bundle, strlen(bundle), &v),
                     TAMGA_ERR_OFFLINE_NO_PENDING_REQUEST);
    TT_ASSERT(!file_exists(lockfile));
    /* A malformed bundle still gives its own, earlier error. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_import_bundle(f.act, "junk", 4u, &v),
                     TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT(!file_exists(lockfile));

    tamga_string_free(bundle);
    ot_remove_tree(base);
    fx_close(&f);
}

TT_TEST(calls_that_will_not_write_take_no_lock_and_leave_no_lock_file) {
    Fx f;
    char base[512];
    char dir[640];
    char lockfile[760];
    TamgaOfflineReceiptList *list = NULL;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineReceipt *r = NULL;

    /* A36b */
    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(base, sizeof(base)));
    (void)snprintf(dir, sizeof(dir), "%s/state", base);
    (void)snprintf(lockfile, sizeof(lockfile), "%s/.offline-state-v1.lock", dir);
    TT_ASSERT(fx_use_dir(&f, dir));
    TT_ASSERT(activate_now(&f, JTI_A));
    TT_ASSERT_EQ_INT(unlink(lockfile), 0);

    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_ACTIVATE, NULL, &req),
        TAMGA_ERR_OFFLINE_ALREADY_INSTALLED);
    TT_ASSERT_EQ_INT(tamga_offline_activator_pending_receipts(f.act, &list), TAMGA_OK);
    tamga_offline_receipt_list_free(list);
    TT_ASSERT_EQ_INT(tamga_offline_activator_discard_pending(f.act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_clear_deactivation_receipt(
                         f.act, "01936f3e-0000-7000-8000-00000000f001"),
                     TAMGA_OK);
    TT_ASSERT(!file_exists(lockfile));

    /* A renewal request written once is handed back without a write the second time. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    tamga_offline_request_free(req);
    TT_ASSERT_EQ_INT(unlink(lockfile), 0);
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_request(f.act, TAMGA_OFFLINE_RENEW, NULL, &req),
                     TAMGA_OK);
    tamga_offline_request_free(req);
    TT_ASSERT(!file_exists(lockfile));

    /* A write does take it. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_create_deactivation_receipt(f.act, &r), TAMGA_OK);
    tamga_offline_receipt_free(r);
    TT_ASSERT(file_exists(lockfile));

    ot_remove_tree(base);
    fx_close(&f);
}
#endif

TT_TEST(the_default_file_backend_keeps_the_record_in_a_private_file) {
    Fx f;
    char dir[512];
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};

    TT_ASSERT(fx_open(&f));
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    tamga_offline_config_init(&cfg);
    cfg.account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    cfg.product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    cfg.license_key = f.license_key;
    cfg.fingerprint = f.fingerprint;
    cfg.trusted_keys = f.keys;
    cfg.state_dir = dir;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, NULL, &req), TAMGA_OK);
    tamga_offline_activator_free(act);
    act = NULL;
    /* A second process sees the same pending request. */
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    tamga_offline_activator_free(act);
    tamga_offline_request_free(req);
    ot_remove_tree(dir);
    fx_close(&f);
}

#if !defined(_WIN32)
/* A30: what the owner's recovery (`create_request(activate)` after STATE_TAMPERED)
 * does when the state path holds something other than a record. */
typedef enum { PLANT_LINK, PLANT_DIR, PLANT_FIFO } Plant;

static void plant(const char *path, Plant kind, const char *dir) {
    char target[640];
    FILE *f;

    switch (kind) {
    case PLANT_LINK:
        (void)snprintf(target, sizeof(target), "%s/elsewhere", dir);
        f = fopen(target, "wb");
        OT_CHECK(f != NULL);
        if (f != NULL) {
            (void)fputs("precious", f);
            (void)fclose(f);
        }
        OT_CHECK(symlink(target, path) == 0);
        break;
    case PLANT_DIR:
        OT_CHECK(mkdir(path, 0700) == 0);
        break;
    case PLANT_FIFO:
        OT_CHECK(mkfifo(path, 0600) == 0);
        break;
    }
}

static void recovery_attempt(Plant kind, bool should_recover) {
    Fx f;
    char dir[512];
    char path[640];
    char message[512];
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineVerified *v = NULL;
    struct stat st;

    OT_CHECK(fx_open(&f));
    OT_CHECK(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(path, sizeof(path), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    plant(path, kind, dir);
    base_config(&f, &cfg);
    cfg.state_backend = NULL;
    cfg.state_dir = dir;
    OT_CHECK(tamga_offline_activator_new(&cfg, &act) == TAMGA_OK);
    OT_CHECK(tamga_offline_activator_verify_installed(act, &v) == TAMGA_ERR_STATE_TAMPERED);
    if (should_recover) {
        OT_CHECK(tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, NULL, &req) ==
                 TAMGA_OK);
        OT_CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    } else {
        OT_CHECK(tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, NULL, &req) ==
                 TAMGA_ERR_STATE_BACKEND);
        (void)snprintf(message, sizeof(message), "%s", tamga_last_error_message());
        OT_CHECK(strstr(message, TAMGA_OFFLINE_STATE_FILE_NAME) != NULL);
        OT_CHECK(lstat(path, &st) == 0 && !S_ISREG(st.st_mode));
    }
    tamga_offline_request_free(req);
    tamga_offline_activator_free(act);
    ot_remove_tree(dir);
    fx_close(&f);
}

TT_TEST(a_planted_symlink_is_replaced_by_the_recovery_and_its_target_left_alone) {
    recovery_attempt(PLANT_LINK, true);
}

TT_TEST(a_planted_directory_or_fifo_fails_the_recovery_with_the_path_and_is_never_deleted) {
    recovery_attempt(PLANT_DIR, false);
    recovery_attempt(PLANT_FIFO, false);
}
#endif

/* --- configuration -------------------------------------------------------------------- */

static void base_config(Fx *f, TamgaOfflineConfig *cfg) {
    tamga_offline_config_init(cfg);
    cfg->account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    cfg->product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    cfg->license_key = f->license_key;
    cfg->fingerprint = f->fingerprint;
    cfg->trusted_keys = f->keys;
    cfg->state_backend = &f->backend;
}

TT_TEST(an_unusable_configuration_is_refused_with_its_own_code) {
    Fx f;
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    TamgaSigningKeySet *empty = NULL;
    TamgaVerifyOptions other;
    TamgaVerifyOptions same;
    TamgaOfflineStateBackend half;

    TT_ASSERT(fx_open(&f));
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&empty), TAMGA_OK);

    base_config(&f, &cfg);
    cfg.trusted_keys = empty; /* A10: nothing could ever be accepted */
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.trusted_keys = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.account_id = "not-a-uuid";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.product_id = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.license_key = "";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.license_key = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.license_id = "nope";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.fingerprint = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.fingerprint = "";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    cfg.rollback_tolerance_secs = 59;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    cfg.rollback_tolerance_secs = 3601;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    cfg.rollback_tolerance_secs = 60;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    tamga_offline_activator_free(act);
    act = NULL;
    cfg.rollback_tolerance_secs = 3600;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    tamga_offline_activator_free(act);
    act = NULL;
    base_config(&f, &cfg);
    cfg.page_base_url = "https://x.test/p?q=1";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    cfg.page_base_url = "ftp://x.test/p";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    cfg.page_base_url = "https://x.test/a b";
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    base_config(&f, &cfg);
    tamga_offline_state_backend_init(&half);
    cfg.state_backend = &half;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);

    /* verify options that name another product are a configuration error */
    base_config(&f, &cfg);
    tamga_verify_options_init(&other);
    other.expected_product_id = "01936f3e-0000-7000-8000-00000000d999";
    cfg.verify_options = &other;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    tamga_verify_options_init(&same);
    same.expected_product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    cfg.verify_options = &same;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    tamga_offline_activator_free(act);

    /* an unset struct_size */
    base_config(&f, &cfg);
    cfg.struct_size = 0u;
    act = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(NULL, &act), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, NULL), TAMGA_ERR_NULL_ARGUMENT);
    tamga_signing_key_set_free(empty);
    fx_close(&f);
}

TT_TEST(the_licence_key_in_the_activator_is_a_copy) {
    Fx f;
    TamgaOfflineConfig cfg;
    TamgaOfflineActivator *act = NULL;
    char key[] = "A-LICENCE-KEY-IN-A-MUTABLE-BUFFER";
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    TamgaOfflineRequest *req = NULL;

    TT_ASSERT(fx_open(&f));
    base_config(&f, &cfg);
    cfg.license_key = key;
    TT_ASSERT_EQ_INT(tamga_offline_activator_new(&cfg, &act), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, NULL, &req), TAMGA_OK);
    memset(key, 'x', strlen(key));
    TT_ASSERT_EQ_INT(tamga_offline_activator_status(act, &status), TAMGA_OK);
    TT_ASSERT_EQ_INT(status.state, TAMGA_OFFLINE_STATE_PENDING);
    tamga_offline_request_free(req);
    tamga_offline_activator_free(act);
    tamga_offline_activator_free(NULL);
    fx_close(&f);
}

int main(void) {
    TT_RUN(handing_the_seat_back_disables_the_licence_and_remembers_the_bundle);
    TT_RUN(every_receipt_survives_a_second_activation_and_deactivation);
    TT_RUN(a_seventeenth_receipt_is_refused_and_the_install_left_alone);
    TT_RUN(a_renewal_waiting_for_a_seat_that_was_handed_back_is_dropped);
    TT_RUN(a_receipt_shown_again_after_seven_days_is_made_anew);
    TT_RUN(a_receipt_is_made_anew_against_the_trusted_time_not_the_system_clock);
    TT_RUN(a_receipt_that_cannot_be_persisted_is_still_shown);
    TT_RUN(the_latest_receipt_is_made_anew_when_shown_again_and_the_new_one_is_stored);
    TT_RUN(the_clock_may_trail_the_high_water_mark_by_the_tolerance_and_no_more);
    TT_RUN(a_renewal_imported_with_the_clock_behind_recovers_from_a_stuck_rollback);
    TT_RUN(a_bundle_issued_more_than_a_minute_ahead_of_the_clock_is_not_yet_valid);
    TT_RUN(the_installed_bundle_stops_verifying_when_its_files_expire);
    TT_RUN(the_high_water_mark_is_persisted_at_most_once_a_minute_and_a_failure_is_returned);
    TT_RUN(verifying_reads_the_clock_once);
    TT_RUN(a_damaged_record_is_tampered_and_only_a_new_activation_recovers);
    TT_RUN(a_changed_licence_key_or_device_cannot_open_the_record);
    TT_RUN(a_backend_that_says_invalid_is_tampered_and_one_that_fails_is_a_backend_error);
    TT_RUN(a_request_made_while_the_clock_ran_ahead_is_not_live);
    TT_RUN(a_pending_request_expires_after_thirty_days);
    TT_RUN(a_request_of_the_other_kind_replaces_the_pending_one);
    TT_RUN(a_deactivation_cannot_be_asked_for_as_a_plain_request);
    TT_RUN(an_installed_bundle_whose_id_is_tombstoned_is_revoked_on_every_read);
    TT_RUN(a_receipt_dated_in_the_future_is_made_anew_when_shown);
    TT_RUN(importing_an_activation_voids_the_receipts_of_that_machine);
    TT_RUN(importing_an_activation_keeps_the_receipts_of_other_machines);
    TT_RUN(importing_a_renewal_voids_the_receipts_of_that_machine);
    TT_RUN(the_installed_bundle_is_stored_canonically_not_as_imported);
    TT_RUN(a_signature_that_is_not_canonical_base64_is_refused_before_anything_is_stored);
    TT_RUN(a_retired_key_set_built_through_the_public_constructor_works_as_documented);
    TT_RUN(no_error_message_holds_the_licence_key);
    TT_RUN(a_verification_never_writes_back_a_record_loaded_before_a_concurrent_update);
    TT_RUN(a_verification_overtaken_by_a_renewal_verifies_the_renewal_once_more);
    TT_RUN(a_verification_overtaken_twice_asks_for_another_call_instead_of_looping);
#if !defined(_WIN32)
    TT_RUN(the_state_lock_is_never_handed_out_empty_for_a_directory_that_is_not_there);
#endif
    TT_RUN(a_clock_at_the_largest_time_is_not_mistaken_for_a_rollback);
    TT_RUN(the_saturating_add_holds_at_both_ends_of_the_range);
    TT_RUN(a_clock_at_the_largest_time_can_import_and_verify_a_bundle);
    TT_RUN(the_default_file_backend_keeps_the_record_in_a_private_file);
#if !defined(_WIN32)
    TT_RUN(calls_that_cannot_write_never_create_the_state_directory);
    TT_RUN(receipts_are_returned_when_the_state_lock_cannot_be_taken_and_nothing_is_persisted);
    TT_RUN(calls_that_will_not_write_take_no_lock_and_leave_no_lock_file);
    TT_RUN(an_import_with_no_pending_request_touches_nothing_on_disk);
    TT_RUN(a_stale_receipt_re_shown_after_a_concurrent_hand_back_does_not_stall);
    TT_RUN(a_stale_receipt_listed_after_a_concurrent_hand_back_does_not_stall);
    TT_RUN(a_planted_symlink_is_replaced_by_the_recovery_and_its_target_left_alone);
    TT_RUN(a_planted_directory_or_fifo_fails_the_recovery_with_the_path_and_is_never_deleted);
#endif
    TT_RUN(an_unusable_configuration_is_refused_with_its_own_code);
    TT_RUN(the_licence_key_in_the_activator_is_a_copy);
    return TT_SUMMARY();
}
