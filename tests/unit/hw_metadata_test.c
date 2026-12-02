/*
 * The activation metadata (contract 3.9): what a detected or custom
 * fingerprint records in `metadata.fingerprint`, and the refusal to overwrite
 * a caller's own key.
 */
#include "tamga_test.h"

#include "checkout/verify_options.h"
#include "tamga.h"
#include "tamga_error.h"
#include "util/hw_internal.h"
#include "util/json.h"

#include <string.h>

static tamga_hw_fingerprint make_fp(tamga_hw_source source) {
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    memset(fp.value, 'a', TAMGA_FINGERPRINT_LENGTH);
    fp.source = source;
    fp.strength = tamga_hw_source_strength(source);
    tamga_hw_fingerprint_bind(&fp);
    return fp;
}

/* Merges and returns the parsed result, or NULL. */
static TamgaJson *merged(const char *options, const tamga_hw_fingerprint *fp,
                         TamgaErrorCode *status) {
    char *text = NULL;
    TamgaJson *json;

    *status = tamga_hw_activation_options(options, fp, &text);
    if (*status != TAMGA_OK) {
        TT_FAIL_("merge failed: %s", tamga_error_name(*status));
        return NULL;
    }
    json = tamga_json_parse(text, strlen(text), NULL);
    tamga_string_free(text);
    return json;
}

static bool str_is(const TamgaJson *value, const char *expected) {
    return tamga_json_string_is(value, expected);
}

TT_TEST(a_detected_fingerprint_records_scheme_source_and_strength) {
    tamga_hw_fingerprint fp = make_fp(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    char *text = NULL;

    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &fp, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(text, "{\"metadata\":{\"fingerprint\":{\"scheme\":\"tamga-hw-v1\",\"source\":"
                           "\"boot-disk-serial\",\"strength\":\"hardware\"}}}");
    tamga_string_free(text);
}

TT_TEST(a_custom_fingerprint_records_only_the_custom_scheme) {
    char *text = NULL;

    TT_ASSERT_EQ_INT(tamga_hw_activation_options("{}", NULL, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(text, "{\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}}");
    tamga_string_free(text);
}

TT_TEST(every_source_and_strength_is_spelled_as_its_wire_label) {
    int value;

    for (value = (int)TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID;
         value <= (int)TAMGA_HW_SOURCE_OS_MACHINE_ID; value++) {
        tamga_hw_fingerprint fp = make_fp((tamga_hw_source)value);
        char *text = NULL;
        char expected[256];

        TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &fp, &text), TAMGA_OK);
        (void)snprintf(expected, sizeof(expected),
                       "{\"metadata\":{\"fingerprint\":{\"scheme\":\"tamga-hw-v1\",\"source\":"
                       "\"%s\",\"strength\":\"%s\"}}}",
                       tamga_hw_source_label(fp.source), tamga_hw_strength_label(fp.strength));
        TT_ASSERT_EQ_STR(text, expected);
        tamga_string_free(text);
    }
}

TT_TEST(the_callers_other_keys_pass_through_unchanged) {
    tamga_hw_fingerprint fp = make_fp(TAMGA_HW_SOURCE_PERMANENT_MAC);
    TamgaErrorCode status;
    TamgaJson *json =
        merged("{\"name\":\"build box\",\"cores\":8,\"metadata\":{\"team\":\"core\",\"n\":[1,2]}}",
               &fp, &status);
    const TamgaJson *metadata;
    int64_t cores = 0;

    TT_ASSERT_NOT_NULL(json);
    TT_ASSERT(str_is(tamga_json_object_get(json, "name"), "build box"));
    TT_ASSERT(tamga_json_as_int(tamga_json_object_get(json, "cores"), &cores));
    TT_ASSERT_EQ_INT(cores, 8);
    metadata = tamga_json_object_get(json, "metadata");
    TT_ASSERT(str_is(tamga_json_object_get(metadata, "team"), "core"));
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(tamga_json_object_get(metadata, "n")), 2u);
    TT_ASSERT(
        str_is(tamga_json_object_get(tamga_json_object_get(metadata, "fingerprint"), "strength"),
               "hardware-weak"));
    tamga_json_free(json);
}

/* NULL is "no options"; an empty or blank string is not an object, exactly as it
 * is for tamga_client_create_machine(). */
TT_TEST(a_null_options_string_means_no_options_and_a_blank_one_is_invalid_json) {
    char sentinel[] = "untouched";
    char *text = sentinel;

    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, NULL, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(text, "{\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}}");
    tamga_string_free(text);
    text = sentinel;
    TT_ASSERT_EQ_INT(tamga_hw_activation_options("", NULL, &text), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(" \n\t", NULL, &text), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT(text == sentinel);
}

TT_TEST(a_null_metadata_is_replaced_by_an_object_holding_the_claim) {
    char *text = NULL;

    TT_ASSERT_EQ_INT(tamga_hw_activation_options("{\"metadata\":null}", NULL, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(text, "{\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}}");
    tamga_string_free(text);
}

/* The reserved key, in every spelling of "already there": refused, never
 * overwritten and never dropped. */
TT_TEST(a_callers_own_metadata_fingerprint_is_refused) {
    tamga_hw_fingerprint fp = make_fp(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    const char *const collisions[] = {
        "{\"metadata\":{\"fingerprint\":\"mine\"}}",
        "{\"metadata\":{\"fingerprint\":null}}",
        "{\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}}",
        "{\"metadata\":{\"team\":\"core\",\"fingerprint\":{}}}",
    };
    size_t i;

    for (i = 0u; i < sizeof(collisions) / sizeof(collisions[0]); i++) {
        char sentinel[] = "untouched";
        char *text = sentinel;

        TT_ASSERT_EQ_INT(tamga_hw_activation_options(collisions[i], &fp, &text),
                         TAMGA_ERR_HW_RESERVED_METADATA_KEY);
        TT_ASSERT(text == sentinel);
        TT_ASSERT_EQ_INT(tamga_hw_activation_options(collisions[i], NULL, &text),
                         TAMGA_ERR_HW_RESERVED_METADATA_KEY);
        TT_ASSERT_NOT_NULL(tamga_last_error_message());
    }
}

TT_TEST(a_top_level_fingerprint_key_is_not_the_reserved_one) {
    char *text = NULL;

    TT_ASSERT_EQ_INT(tamga_hw_activation_options("{\"fingerprint\":\"x\"}", NULL, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(text, "{\"fingerprint\":\"x\",\"metadata\":{\"fingerprint\":{\"scheme\":"
                           "\"custom\"}}}");
    tamga_string_free(text);
}

TT_TEST(malformed_options_are_invalid_json_not_a_crash) {
    char sentinel[] = "untouched";
    char *text = sentinel;
    const char *const bad[] = {"{",
                               "[]",
                               "\"x\"",
                               "42",
                               "{\"metadata\":[]}",
                               "{\"metadata\":3}",
                               "{\"metadata\":\"x\"}",
                               "{} trailing"};
    size_t i;

    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        TT_ASSERT_EQ_INT(tamga_hw_activation_options(bad[i], NULL, &text), TAMGA_ERR_INVALID_JSON);
    }
    TT_ASSERT(text == sentinel);
}

TT_TEST(an_unknown_source_in_the_fingerprint_is_refused) {
    tamga_hw_fingerprint fp = make_fp(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    char sentinel[] = "untouched";
    char *text = sentinel;

    fp.source = (tamga_hw_source)42;
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &fp, &text),
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    TT_ASSERT(text == sentinel);
}

TT_TEST(a_null_output_is_a_null_argument_error) {
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, NULL, NULL), TAMGA_ERR_NULL_ARGUMENT);
}

/* --- the claim is bound to the value it was made for ---------------------- */

TT_TEST(a_detected_fingerprint_is_bound_and_a_changed_one_is_refused) {
    static const char NS[] = "01926b3e-0000-7000-8000-0000000000aa";
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_fingerprint changed;
    tamga_hw_fingerprint_init(&changed);
    char sentinel[] = "untouched";
    char *text = sentinel;
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    tamga_hw_source pin[1] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL};
    tamga_hw_options options;

    /* One produced by detect() is accepted, on any platform that yields one. */
    tamga_hw_options_init(&options);
    options.sources = pin;
    options.source_count = 1u;
    if (tamga_hw_fingerprint_detect(NS, &options, &fp, &report) == TAMGA_OK) {
        TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &fp, &text), TAMGA_OK);
        tamga_string_free(text);
        text = sentinel;
    }

    /* Hand-built and then bound: accepted. Edited afterwards, in any field: refused. */
    fp = make_fp(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &fp, &text), TAMGA_OK);
    tamga_string_free(text);
    text = sentinel;

    changed = fp;
    changed.source =
        TAMGA_HW_SOURCE_PERMANENT_MAC; /* a stronger or weaker claim than the value earned */
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &changed, &text),
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    changed = fp;
    changed.strength = TAMGA_HW_STRENGTH_OS_INSTALL;
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &changed, &text),
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    changed = fp;
    changed.value[0] = (changed.value[0] == 'a') ? 'b' : 'a'; /* another machine's value */
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &changed, &text),
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    changed = fp;
    memset(changed.binding, 0, sizeof(changed.binding)); /* never produced by detect */
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(NULL, &changed, &text),
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    TT_ASSERT(text == sentinel);
}

/* The options string the caller passes is const input and is never edited. */
TT_TEST(the_callers_options_string_is_never_modified) {
    char options[] = "{\"name\":\"box\",\"metadata\":{\"team\":\"core\"}}";
    char copy[sizeof(options)];
    tamga_hw_fingerprint fp = make_fp(TAMGA_HW_SOURCE_PERMANENT_MAC);
    char *text = NULL;

    memcpy(copy, options, sizeof(options));
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(options, &fp, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(options, copy);
    tamga_string_free(text);
    text = NULL;
    TT_ASSERT_EQ_INT(tamga_hw_activation_options(options, NULL, &text), TAMGA_OK);
    TT_ASSERT_EQ_STR(options, copy);
    tamga_string_free(text);
}

int main(void) {
    TT_RUN(a_detected_fingerprint_records_scheme_source_and_strength);
    TT_RUN(a_custom_fingerprint_records_only_the_custom_scheme);
    TT_RUN(every_source_and_strength_is_spelled_as_its_wire_label);
    TT_RUN(the_callers_other_keys_pass_through_unchanged);
    TT_RUN(a_null_options_string_means_no_options_and_a_blank_one_is_invalid_json);
    TT_RUN(a_null_metadata_is_replaced_by_an_object_holding_the_claim);
    TT_RUN(a_callers_own_metadata_fingerprint_is_refused);
    TT_RUN(a_top_level_fingerprint_key_is_not_the_reserved_one);
    TT_RUN(malformed_options_are_invalid_json_not_a_crash);
    TT_RUN(an_unknown_source_in_the_fingerprint_is_refused);
    TT_RUN(a_null_output_is_a_null_argument_error);
    TT_RUN(a_detected_fingerprint_is_bound_and_a_changed_one_is_refused);
    TT_RUN(the_callers_options_string_is_never_modified);
    return TT_SUMMARY();
}
