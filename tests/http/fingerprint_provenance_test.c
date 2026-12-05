/*
 * The server's fingerprint provenance (tamga-api 0.5.2): the four read-only
 * machine attributes, the policy minimum, and the machine-list filter.
 *
 * Every shape here is what the server's own serializers emit
 * (`machines/serializer.rs`, `policies/serializer.rs`, `list_machines.rs`),
 * plus the two shapes an SDK must keep reading: a response from a server that
 * predates the attributes, and a strength level it does not know yet.
 *
 * The signed `.mach` half lives in tests/integration/hardening_offline_test.c.
 */
#include "tamga_test.h"

#include "mock_transport.h"
#include "tamga_error.h"

static const char ACCOUNT[] = "01926b3e-0000-7000-8000-0000000000aa";
static const char LICENSE_ID[] = "01926b3e-0000-7000-8000-000000000001";

static const char *const BASE = "https://api.tamga.sh/v1/accounts/"
                                "01926b3e-0000-7000-8000-0000000000aa";

static TamgaClient *make_client(MockTransport *mock) {
    TamgaClient *client = NULL;
    if (tamga_client_new(ACCOUNT, "api.tamga.sh", &client) != TAMGA_OK) {
        return NULL;
    }
    if (tamga_client_set_auth(client, TAMGA_AUTH_BEARER, "tok", NULL) != TAMGA_OK ||
        tamga_client_set_transport(client, mock_perform, mock, NULL) != TAMGA_OK) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

static void expect_call(const MockTransport *mock, const char *suffix) {
    char expected[MOCK_BUF];

    if (mock->call_count != 1u) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: expected 1 call, got %zu\n", tt_current_, mock->call_count);
        return;
    }
    (void)snprintf(expected, sizeof(expected), "%s%s", BASE, suffix);
    if (strcmp(mock->calls[0].url, expected) != 0) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s\n  url:      %s\n  expected: %s\n", tt_current_,
                      mock->calls[0].url, expected);
    }
}

#define MACHINE_HEAD                                                                               \
    "{\"type\":\"machines\",\"id\":\"01926b3e-0000-7000-8000-000000000002\","                      \
    "\"attributes\":{\"fingerprint\":\"fp-abc123\",\"hostname\":\"host-1\","                       \
    "\"heartbeat_status\":\"ALIVE\",\"metadata\":{}"
#define MACHINE_TAIL "}}"

/* A machine document as a single-resource response, with the given extra
 * attribute members (each starting with a comma) spliced in. */
static void machine_response(char *out, size_t cap, const char *extra) {
    (void)snprintf(out, cap, "{\"data\":" MACHINE_HEAD "%s" MACHINE_TAIL "}", extra);
}

/* Reads `body` back through a GET /machines/{id}-shaped reply. */
static TamgaResponse *respond(MockTransport *mock, TamgaClient *client, const char *body) {
    TamgaResponse *response = NULL;

    mock_reset(mock);
    mock_reply(mock, 200, body);
    if (tamga_client_list_machines(client, NULL, NULL, 0u, 0u, &response) != TAMGA_OK) {
        return NULL;
    }
    return response;
}

#define WITH_RESPONSE(body_expr, block)                                                            \
    do {                                                                                           \
        MockTransport mock;                                                                        \
        TamgaClient *client;                                                                       \
        TamgaResponse *response;                                                                   \
        mock_reset(&mock);                                                                         \
        client = make_client(&mock);                                                               \
        TT_ASSERT_NOT_NULL(client);                                                                \
        response = respond(&mock, client, (body_expr));                                            \
        TT_ASSERT_NOT_NULL(response);                                                              \
        block;                                                                                     \
        tamga_response_free(response);                                                             \
        tamga_client_free(client);                                                                 \
    } while (0)

/* --- the machine attributes ------------------------------------------------ */

TT_TEST(every_known_level_decodes_with_its_scheme_source_and_flag) {
    static const struct {
        const char *wire;
        TamgaFingerprintStrength level;
        const char *source;
    } LEVELS[] = {
        {"HARDWARE", TAMGA_FINGERPRINT_STRENGTH_HARDWARE, "boot-disk-serial"},
        {"HARDWARE_WEAK", TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK, "permanent-mac"},
        {"OS_INSTALL", TAMGA_FINGERPRINT_STRENGTH_OS_INSTALL, "os-machine-id"},
        {"CUSTOM", TAMGA_FINGERPRINT_STRENGTH_CUSTOM, NULL},
        {"UNREPORTED", TAMGA_FINGERPRINT_STRENGTH_UNREPORTED, NULL},
    };
    size_t i;

    for (i = 0u; i < (sizeof(LEVELS) / sizeof(LEVELS[0])); i++) {
        char source_json[64];
        char extra[512];
        char body[1024];
        const bool below = (i % 2u) == 0u;
        const char *scheme = (LEVELS[i].source != NULL) ? "tamga-hw-v1" : "custom";

        if (LEVELS[i].source != NULL) {
            (void)snprintf(source_json, sizeof(source_json), "\"%s\"", LEVELS[i].source);
        } else {
            (void)snprintf(source_json, sizeof(source_json), "null");
        }
        (void)snprintf(extra, sizeof(extra),
                       ",\"fingerprint_scheme\":\"%s\",\"fingerprint_source\":%s,"
                       "\"fingerprint_strength\":\"%s\",\"fingerprint_below_minimum\":%s",
                       scheme, source_json, LEVELS[i].wire, below ? "true" : "false");
        machine_response(body, sizeof(body), extra);
        WITH_RESPONSE(body, {
            TT_ASSERT_EQ_SIZE(tamga_response_machine_count(response), 1u);
            TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_strength_at(response, 0u),
                             LEVELS[i].wire);
            TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 0u),
                             LEVELS[i].level);
            TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_scheme_at(response, 0u), scheme);
            if (LEVELS[i].source != NULL) {
                TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_source_at(response, 0u),
                                 LEVELS[i].source);
            } else {
                TT_ASSERT_NULL(tamga_response_machine_fingerprint_source_at(response, 0u));
            }
            TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_below_minimum_at(response, 0u),
                             below);
        });
    }
}

/* A server that predates the attributes, and a `.mach` issued before them,
 * omit all four. The machine must still read, as the documented defaults. */
TT_TEST(a_response_from_an_older_server_reads_as_unreported) {
    char body[1024];

    machine_response(body, sizeof(body), "");
    WITH_RESPONSE(body, {
        TT_ASSERT_EQ_SIZE(tamga_response_machine_count(response), 1u);
        TT_ASSERT_NULL(tamga_response_machine_fingerprint_scheme_at(response, 0u));
        TT_ASSERT_NULL(tamga_response_machine_fingerprint_source_at(response, 0u));
        TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_strength_at(response, 0u),
                         "UNREPORTED");
        TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 0u),
                         TAMGA_FINGERPRINT_STRENGTH_UNREPORTED);
        TT_ASSERT_FALSE(tamga_response_machine_fingerprint_below_minimum_at(response, 0u));
    });
}

TT_TEST(null_provenance_attributes_read_like_absent_ones) {
    char body[1024];

    machine_response(body, sizeof(body),
                     ",\"fingerprint_scheme\":null,\"fingerprint_source\":null,"
                     "\"fingerprint_strength\":null,\"fingerprint_below_minimum\":null");
    WITH_RESPONSE(body, {
        TT_ASSERT_NULL(tamga_response_machine_fingerprint_scheme_at(response, 0u));
        TT_ASSERT_NULL(tamga_response_machine_fingerprint_source_at(response, 0u));
        TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 0u),
                         TAMGA_FINGERPRINT_STRENGTH_UNREPORTED);
        TT_ASSERT_FALSE(tamga_response_machine_fingerprint_below_minimum_at(response, 0u));
    });
}

/* A level a newer server adds keeps its string and does not break the machine:
 * the rest of the document is still there and still readable. */
TT_TEST(an_unknown_level_keeps_its_string_and_does_not_break_the_machine) {
    char body[1024];

    machine_response(
        body, sizeof(body),
        ",\"fingerprint_scheme\":\"tamga-hw-v1\",\"fingerprint_source\":\"tpm-ek\","
        "\"fingerprint_strength\":\"TPM_ATTESTED\",\"fingerprint_below_minimum\":true");
    WITH_RESPONSE(body, {
        uintptr_t len = 0u;
        const char *json = tamga_response_json(response, &len);

        TT_ASSERT_EQ_SIZE(tamga_response_machine_count(response), 1u);
        TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_strength_at(response, 0u),
                         "TPM_ATTESTED");
        TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 0u),
                         TAMGA_FINGERPRINT_STRENGTH_UNKNOWN);
        TT_ASSERT_EQ_STR(tamga_response_machine_fingerprint_source_at(response, 0u), "tpm-ek");
        TT_ASSERT(tamga_response_machine_fingerprint_below_minimum_at(response, 0u));
        TT_ASSERT_NOT_NULL(json);
        TT_ASSERT_NOT_NULL(strstr(json, "\"hostname\":\"host-1\""));
    });
}

TT_TEST(the_name_and_parse_pair_round_trips_and_is_case_sensitive) {
    static const TamgaFingerprintStrength KNOWN[] = {
        TAMGA_FINGERPRINT_STRENGTH_HARDWARE,   TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK,
        TAMGA_FINGERPRINT_STRENGTH_OS_INSTALL, TAMGA_FINGERPRINT_STRENGTH_CUSTOM,
        TAMGA_FINGERPRINT_STRENGTH_UNREPORTED,
    };
    size_t i;

    for (i = 0u; i < (sizeof(KNOWN) / sizeof(KNOWN[0])); i++) {
        TT_ASSERT_EQ_INT(
            tamga_fingerprint_strength_parse(tamga_fingerprint_strength_name(KNOWN[i])), KNOWN[i]);
    }
    TT_ASSERT_EQ_STR(tamga_fingerprint_strength_name(TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK),
                     "HARDWARE_WEAK");
    /* The SDK's own lower-case claim label is a different type: not a level. */
    TT_ASSERT_EQ_INT(tamga_fingerprint_strength_parse("hardware-weak"),
                     TAMGA_FINGERPRINT_STRENGTH_UNKNOWN);
    TT_ASSERT_EQ_INT(tamga_fingerprint_strength_parse("hardware_weak"),
                     TAMGA_FINGERPRINT_STRENGTH_UNKNOWN);
    TT_ASSERT_EQ_INT(tamga_fingerprint_strength_parse(NULL), TAMGA_FINGERPRINT_STRENGTH_UNKNOWN);
    TT_ASSERT_EQ_STR(tamga_fingerprint_strength_name(TAMGA_FINGERPRINT_STRENGTH_UNKNOWN),
                     "UNKNOWN");
    /* The ABI numbers are appended, never renumbered. */
    TT_ASSERT_EQ_INT(TAMGA_FINGERPRINT_STRENGTH_HARDWARE, 0);
    TT_ASSERT_EQ_INT(TAMGA_FINGERPRINT_STRENGTH_UNREPORTED, 4);
    TT_ASSERT_EQ_INT(TAMGA_FINGERPRINT_STRENGTH_UNKNOWN, 5);
}

TT_TEST(a_listing_is_read_row_by_row_and_a_wrong_index_names_no_machine) {
    WITH_RESPONSE(
        "{\"data\":["
        "{\"type\":\"machines\",\"id\":\"a\",\"attributes\":{\"fingerprint_strength\":\"HARDWARE\"}"
        "},"
        "{\"type\":\"machines\",\"id\":\"b\",\"attributes\":{}},"
        "{\"type\":\"machines\",\"id\":\"c\",\"attributes\":"
        "{\"fingerprint_strength\":\"CUSTOM\",\"fingerprint_below_minimum\":true}}]}",
        {
            TT_ASSERT_EQ_SIZE(tamga_response_machine_count(response), 3u);
            TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 0u),
                             TAMGA_FINGERPRINT_STRENGTH_HARDWARE);
            TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 1u),
                             TAMGA_FINGERPRINT_STRENGTH_UNREPORTED);
            TT_ASSERT_EQ_INT(tamga_response_machine_fingerprint_strength_enum_at(response, 2u),
                             TAMGA_FINGERPRINT_STRENGTH_CUSTOM);
            TT_ASSERT_FALSE(tamga_response_machine_fingerprint_below_minimum_at(response, 0u));
            TT_ASSERT(tamga_response_machine_fingerprint_below_minimum_at(response, 2u));
            /* Out of range: no string at all, which is not "UNREPORTED". */
            TT_ASSERT_NULL(tamga_response_machine_fingerprint_strength_at(response, 3u));
            TT_ASSERT_FALSE(tamga_response_machine_fingerprint_below_minimum_at(response, 3u));
        });
}

TT_TEST(a_response_that_is_not_a_machine_reports_none) {
    WITH_RESPONSE("{\"data\":{\"type\":\"policies\",\"id\":\"p\","
                  "\"attributes\":{\"fingerprint_strength\":\"HARDWARE\"}}}",
                  {
                      TT_ASSERT_EQ_SIZE(tamga_response_machine_count(response), 0u);
                      TT_ASSERT_NULL(tamga_response_machine_fingerprint_strength_at(response, 0u));
                  });
    TT_ASSERT_EQ_SIZE(tamga_response_machine_count(NULL), 0u);
    TT_ASSERT_NULL(tamga_response_machine_fingerprint_strength_at(NULL, 0u));
    TT_ASSERT_NULL(tamga_response_machine_fingerprint_scheme_at(NULL, 0u));
    TT_ASSERT_FALSE(tamga_response_machine_fingerprint_below_minimum_at(NULL, 0u));
}

/* --- the policy minimum ---------------------------------------------------- */

#define POLICY_BODY(extra)                                                                         \
    "{\"data\":{\"type\":\"policies\",\"id\":\"01926b3e-0000-7000-8000-000000000005\","            \
    "\"attributes\":{\"name\":\"Default\",\"metadata\":{}" extra "}}}"

TT_TEST(an_absent_policy_minimum_means_no_minimum) {
    WITH_RESPONSE(POLICY_BODY(""), {
        TamgaFingerprintStrength level = TAMGA_FINGERPRINT_STRENGTH_CUSTOM;

        TT_ASSERT_NULL(tamga_response_policy_fingerprint_min_strength(response));
        TT_ASSERT_FALSE(tamga_response_policy_fingerprint_min_strength_enum(response, &level));
        /* Nothing is written when there is no minimum. */
        TT_ASSERT_EQ_INT(level, TAMGA_FINGERPRINT_STRENGTH_CUSTOM);
    });
}

TT_TEST(a_null_policy_minimum_means_no_minimum) {
    WITH_RESPONSE(POLICY_BODY(",\"fingerprint_min_strength\":null"), {
        TamgaFingerprintStrength level = TAMGA_FINGERPRINT_STRENGTH_CUSTOM;

        TT_ASSERT_NULL(tamga_response_policy_fingerprint_min_strength(response));
        TT_ASSERT_FALSE(tamga_response_policy_fingerprint_min_strength_enum(response, &level));
    });
}

TT_TEST(a_known_policy_minimum_decodes) {
    WITH_RESPONSE(POLICY_BODY(",\"fingerprint_min_strength\":\"HARDWARE_WEAK\""), {
        TamgaFingerprintStrength level = TAMGA_FINGERPRINT_STRENGTH_UNKNOWN;

        TT_ASSERT_EQ_STR(tamga_response_policy_fingerprint_min_strength(response), "HARDWARE_WEAK");
        TT_ASSERT(tamga_response_policy_fingerprint_min_strength_enum(response, &level));
        TT_ASSERT_EQ_INT(level, TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK);
    });
}

TT_TEST(an_unknown_policy_minimum_keeps_its_string_and_does_not_break_the_policy) {
    WITH_RESPONSE(POLICY_BODY(",\"fingerprint_min_strength\":\"TPM_ATTESTED\""), {
        TamgaFingerprintStrength level = TAMGA_FINGERPRINT_STRENGTH_HARDWARE;

        TT_ASSERT_EQ_STR(tamga_response_policy_fingerprint_min_strength(response), "TPM_ATTESTED");
        TT_ASSERT(tamga_response_policy_fingerprint_min_strength_enum(response, &level));
        TT_ASSERT_EQ_INT(level, TAMGA_FINGERPRINT_STRENGTH_UNKNOWN);
    });
}

TT_TEST(the_policy_accessors_refuse_what_is_not_a_policy) {
    TamgaFingerprintStrength level = TAMGA_FINGERPRINT_STRENGTH_CUSTOM;
    char body[1024];

    machine_response(body, sizeof(body), ",\"fingerprint_min_strength\":\"HARDWARE\"");
    WITH_RESPONSE(body, {
        TT_ASSERT_NULL(tamga_response_policy_fingerprint_min_strength(response));
        TT_ASSERT_FALSE(tamga_response_policy_fingerprint_min_strength_enum(response, &level));
    });
    TT_ASSERT_NULL(tamga_response_policy_fingerprint_min_strength(NULL));
    TT_ASSERT_FALSE(tamga_response_policy_fingerprint_min_strength_enum(NULL, &level));
    TT_ASSERT_FALSE(tamga_response_policy_fingerprint_min_strength_enum(NULL, NULL));
}

/* --- the list filter ------------------------------------------------------- */

#define WITH_CLIENT(block)                                                                         \
    do {                                                                                           \
        MockTransport mock;                                                                        \
        TamgaClient *client;                                                                       \
        TamgaResponse *response = NULL;                                                            \
        mock_reset(&mock);                                                                         \
        client = make_client(&mock);                                                               \
        TT_ASSERT_NOT_NULL(client);                                                                \
        block;                                                                                     \
        tamga_response_free(response);                                                             \
        tamga_client_free(client);                                                                 \
    } while (0)

/* One comma-separated value, not one parameter per level: the server reads
 * only the first `filter[fingerprint_strength]` it sees. The comma is
 * percent-encoded like any other value byte and decoded server-side. */
TT_TEST(the_strengths_are_sent_as_one_comma_separated_filter) {
    static const TamgaFingerprintStrength WEAK[] = {
        TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK,
        TAMGA_FINGERPRINT_STRENGTH_OS_INSTALL,
        TAMGA_FINGERPRINT_STRENGTH_CUSTOM,
        TAMGA_FINGERPRINT_STRENGTH_UNREPORTED,
    };

    WITH_CLIENT({
        TamgaListMachinesOptions options;

        mock_reply(&mock, 200, "{\"data\":[]}");
        tamga_list_machines_options_init(&options);
        options.license_id = LICENSE_ID;
        options.page_number = 2u;
        options.page_size = 50u;
        options.fingerprint_strengths = WEAK;
        options.fingerprint_strength_count = 4u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response), TAMGA_OK);
        expect_call(&mock,
                    "/machines?page%5Bnumber%5D=2&page%5Bsize%5D=50"
                    "&filter%5Blicense%5D=01926b3e-0000-7000-8000-000000000001"
                    "&filter%5Bfingerprint_strength%5D=HARDWARE_WEAK%2COS_INSTALL%2CCUSTOM%2C"
                    "UNREPORTED");
    });
}

TT_TEST(a_single_strength_is_one_value_with_no_separator) {
    static const TamgaFingerprintStrength ONE[] = {TAMGA_FINGERPRINT_STRENGTH_HARDWARE};

    WITH_CLIENT({
        TamgaListMachinesOptions options;

        mock_reply(&mock, 200, "{\"data\":[]}");
        tamga_list_machines_options_init(&options);
        options.fingerprint_strengths = ONE;
        options.fingerprint_strength_count = 1u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response), TAMGA_OK);
        expect_call(&mock, "/machines?filter%5Bfingerprint_strength%5D=HARDWARE");
    });
}

TT_TEST(an_empty_strength_list_sends_no_parameter) {
    static const TamgaFingerprintStrength SOME[] = {TAMGA_FINGERPRINT_STRENGTH_HARDWARE};

    WITH_CLIENT({
        TamgaListMachinesOptions options;

        mock_reply(&mock, 200, "{\"data\":[]}");
        tamga_list_machines_options_init(&options);
        /* A count of zero wins over a non-NULL array, and NULL with zero is
         * the plain default: neither sends the filter. */
        options.fingerprint_strengths = SOME;
        options.fingerprint_strength_count = 0u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response), TAMGA_OK);
        expect_call(&mock, "/machines");
    });
    WITH_CLIENT({
        mock_reply(&mock, 200, "{\"data\":[]}");
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, NULL, &response), TAMGA_OK);
        expect_call(&mock, "/machines");
    });
}

TT_TEST(the_older_list_call_still_sends_exactly_what_it_did) {
    WITH_CLIENT({
        mock_reply(&mock, 200, "{\"data\":[]}");
        TT_ASSERT_EQ_INT(
            tamga_client_list_machines(client, LICENSE_ID, "build-01", 2u, 25u, &response),
            TAMGA_OK);
        expect_call(&mock, "/machines?page%5Bnumber%5D=2&page%5Bsize%5D=25"
                           "&filter%5Blicense%5D=01926b3e-0000-7000-8000-000000000001"
                           "&filter%5Bq%5D=build-01");
    });
}

TT_TEST(strengths_that_cannot_be_sent_are_refused_before_any_request) {
    static const TamgaFingerprintStrength UNKNOWN_ONE[] = {TAMGA_FINGERPRINT_STRENGTH_HARDWARE,
                                                           TAMGA_FINGERPRINT_STRENGTH_UNKNOWN};
    static const TamgaFingerprintStrength OUT_OF_RANGE[] = {(TamgaFingerprintStrength)99};

    WITH_CLIENT({
        TamgaListMachinesOptions options;

        tamga_list_machines_options_init(&options);
        options.fingerprint_strengths = UNKNOWN_ONE;
        options.fingerprint_strength_count = 2u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response),
                         TAMGA_ERR_NULL_ARGUMENT);
        options.fingerprint_strengths = OUT_OF_RANGE;
        options.fingerprint_strength_count = 1u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response),
                         TAMGA_ERR_NULL_ARGUMENT);
        options.fingerprint_strengths = NULL;
        options.fingerprint_strength_count = 1u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response),
                         TAMGA_ERR_NULL_ARGUMENT);
        TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
        TT_ASSERT_NULL(response);
    });
}

TT_TEST(the_options_are_versioned_by_struct_size) {
    WITH_CLIENT({
        TamgaListMachinesOptions options;

        mock_reply(&mock, 200, "{\"data\":[]}");
        tamga_list_machines_options_init(&options);
        TT_ASSERT_EQ_SIZE(options.struct_size, sizeof(TamgaListMachinesOptions));
        options.struct_size = 0u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response),
                         TAMGA_ERR_LENGTH_INVALID);
        options.struct_size = sizeof(size_t) + 1u;
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response),
                         TAMGA_ERR_LENGTH_INVALID);
        TT_ASSERT_EQ_SIZE(mock.call_count, 0u);

        /* A struct that ends after the header carries none of the later
         * fields, so a stray page number in memory beyond it is not read. */
        options.page_number = 7u;
        options.struct_size = sizeof(size_t);
        TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(client, &options, &response), TAMGA_OK);
        expect_call(&mock, "/machines");
    });
    TT_ASSERT_EQ_INT(tamga_client_list_machines_ex(NULL, NULL, NULL), TAMGA_ERR_NULL_ARGUMENT);
}

int main(void) {
    TT_RUN(every_known_level_decodes_with_its_scheme_source_and_flag);
    TT_RUN(a_response_from_an_older_server_reads_as_unreported);
    TT_RUN(null_provenance_attributes_read_like_absent_ones);
    TT_RUN(an_unknown_level_keeps_its_string_and_does_not_break_the_machine);
    TT_RUN(the_name_and_parse_pair_round_trips_and_is_case_sensitive);
    TT_RUN(a_listing_is_read_row_by_row_and_a_wrong_index_names_no_machine);
    TT_RUN(a_response_that_is_not_a_machine_reports_none);
    TT_RUN(an_absent_policy_minimum_means_no_minimum);
    TT_RUN(a_null_policy_minimum_means_no_minimum);
    TT_RUN(a_known_policy_minimum_decodes);
    TT_RUN(an_unknown_policy_minimum_keeps_its_string_and_does_not_break_the_policy);
    TT_RUN(the_policy_accessors_refuse_what_is_not_a_policy);
    TT_RUN(the_strengths_are_sent_as_one_comma_separated_filter);
    TT_RUN(a_single_strength_is_one_value_with_no_separator);
    TT_RUN(an_empty_strength_list_sends_no_parameter);
    TT_RUN(the_older_list_call_still_sends_exactly_what_it_did);
    TT_RUN(strengths_that_cannot_be_sent_are_refused_before_any_request);
    TT_RUN(the_options_are_versioned_by_struct_size);
    return TT_SUMMARY();
}
