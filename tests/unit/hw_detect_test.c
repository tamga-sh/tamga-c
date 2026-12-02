/*
 * Hardware fingerprint detection: the orchestration around the readers.
 *
 * Everything here drives tamga_hw_detect_with() with a scripted reader, so the
 * default order, the pin, the OS-install opt-in, the hash and the redaction
 * rules are tested on every platform without touching the machine. The real
 * readers and the parsers behind them are tested in their own files; the one
 * test below that uses the real platform is the smoke test.
 */
#include "tamga_test.h"

#include "tamga.h"
#include "tamga_error.h"
#include "util/hw_internal.h"
#include "util/json.h"

#include <string.h>

static const char NS[] = "01926b3e-0000-7000-8000-0000000000aa";
static const char RAW_SECRET[] = "RAW-SECRET-9f3a-do-not-leak";

#define SCRIPT_SLOTS 8

/* What the scripted reader does for each source, indexed by the enum value. */
typedef struct Script {
    tamga_hw_reason reason[SCRIPT_SLOTS];
    const char *value[SCRIPT_SLOTS];
    tamga_hw_source calls[SCRIPT_SLOTS];
    size_t call_count;
    /* A reader that fails but leaves a raw value in `out`, as a buggy one might. */
    bool leave_residue;
} Script;

static tamga_hw_reason script_read(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    Script *script = (Script *)ctx;
    size_t slot = (size_t)source;

    if (script->call_count < SCRIPT_SLOTS) {
        script->calls[script->call_count++] = source;
    }
    if (script->reason[slot] != TAMGA_HW_OK) {
        if (script->leave_residue) {
            /* A reader that fails with a value still in hand. */
            if (!tamga_hw_value_set(out, RAW_SECRET, strlen(RAW_SECRET))) {
                return TAMGA_HW_REASON_IO_ERROR;
            }
        }
        return script->reason[slot];
    }
    if (!tamga_hw_value_set(out, script->value[slot], strlen(script->value[slot]))) {
        return TAMGA_HW_REASON_IO_ERROR;
    }
    return TAMGA_HW_OK;
}

static void script_init(Script *script) {
    memset(script, 0, sizeof(*script));
}

static void script_ok(Script *script, tamga_hw_source source, const char *value) {
    script->reason[(size_t)source] = TAMGA_HW_OK;
    script->value[(size_t)source] = value;
}

static void script_fail(Script *script, tamga_hw_source source, tamga_hw_reason reason) {
    script->reason[(size_t)source] = reason;
}

static const tamga_hw_source LINUX_ORDER[] = {
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_OS_MACHINE_ID};
#define LINUX_COUNT 3u

static TamgaErrorCode detect(Script *script, const char *ns, const tamga_hw_options *opt,
                             tamga_hw_fingerprint *out, tamga_hw_report *report) {
    return tamga_hw_detect_with(script_read, script, LINUX_ORDER, LINUX_COUNT, ns, opt, out,
                                report);
}

static bool is_lower_hex64(const char *text) {
    size_t i;

    if (strlen(text) != 64u) {
        return false;
    }
    for (i = 0u; i < 64u; i++) {
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) {
            return false;
        }
    }
    return true;
}

/* --- order, pin and opt-in --------------------------------------------- */

TT_TEST(the_first_usable_source_in_the_default_order_wins) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_MISSING);
    script_ok(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, "aa:bb:cc:dd:ee:ff");
    script_ok(&script, TAMGA_HW_SOURCE_OS_MACHINE_ID, "0123456789abcdef");

    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_OK);
    TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_PERMANENT_MAC);
    TT_ASSERT_EQ_INT(fp.strength, TAMGA_HW_STRENGTH_HARDWARE_WEAK);
    TT_ASSERT(is_lower_hex64(fp.value));
    TT_ASSERT_EQ_SIZE(script.call_count, 2u);
    TT_ASSERT_EQ_SIZE(report.count, 1u);
    TT_ASSERT_EQ_INT(report.attempts[0].source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    TT_ASSERT_EQ_INT(report.attempts[0].reason, TAMGA_HW_REASON_MISSING);
}

TT_TEST(an_os_install_id_is_not_even_tried_by_default) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_MISSING);
    script_fail(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_REASON_PERMISSION_DENIED);
    script_ok(&script, TAMGA_HW_SOURCE_OS_MACHINE_ID, "0123456789abcdef");

    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_EQ_SIZE(script.call_count, 2u);
    TT_ASSERT_EQ_SIZE(report.count, 2u);
}

TT_TEST(opting_in_reaches_the_os_install_id_and_labels_it_os_install) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_MISSING);
    script_fail(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_REASON_MISSING);
    script_ok(&script, TAMGA_HW_SOURCE_OS_MACHINE_ID, "0123456789abcdef");
    tamga_hw_options_init(&opt);
    opt.allow_os_install_ids = true;

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_OS_MACHINE_ID);
    TT_ASSERT_EQ_INT(fp.strength, TAMGA_HW_STRENGTH_OS_INSTALL);
}

TT_TEST(a_pin_replaces_the_default_order_and_only_listed_sources_are_tried) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID};

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    script_ok(&script, TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 1u;

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID);
    TT_ASSERT_EQ_SIZE(script.call_count, 1u);
    TT_ASSERT_EQ_INT(script.calls[0], TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID);
}

TT_TEST(a_pin_does_not_fall_back_to_another_source) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID};

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, TAMGA_HW_REASON_PERMISSION_DENIED);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 1u;

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, &report), TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_EQ_SIZE(script.call_count, 1u);
    TT_ASSERT_EQ_INT(report.attempts[0].reason, TAMGA_HW_REASON_PERMISSION_DENIED);
}

TT_TEST(a_pin_tries_its_sources_in_the_given_order) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL};

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_REASON_MISSING);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 2u;

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(script.calls[0], TAMGA_HW_SOURCE_PERMANENT_MAC);
    TT_ASSERT_EQ_INT(script.calls[1], TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
}

TT_TEST(pinning_the_os_install_id_without_the_opt_in_is_refused_before_any_read) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_OS_MACHINE_ID};

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_OS_MACHINE_ID, "0123456789abcdef");
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 1u;

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);
    TT_ASSERT_EQ_SIZE(script.call_count, 0u);

    opt.allow_os_install_ids = true;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_OK);
}

TT_TEST(malformed_options_are_refused_and_nothing_is_read) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    const tamga_hw_source dup[] = {TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_PERMANENT_MAC};
    const tamga_hw_source unknown[] = {(tamga_hw_source)99};
    const tamga_hw_source seven[] = {1, 2, 3, 4, 5, 6, 1};

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, "aa:bb:cc:dd:ee:ff");

    tamga_hw_options_init(&opt);
    opt.sources = dup;
    opt.source_count = 2u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    opt.sources = unknown;
    opt.source_count = 1u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    opt.sources = seven;
    opt.source_count = 7u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    opt.sources = dup;
    opt.source_count = 0u; /* an empty pin would try nothing */
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    opt.sources = NULL;
    opt.source_count = 2u; /* a count with no array */
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    tamga_hw_options_init(&opt);
    opt.struct_size = 0u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);
    opt.struct_size = sizeof(size_t) + 1u; /* cuts through a field */
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);

    TT_ASSERT_EQ_SIZE(script.call_count, 0u);
}

TT_TEST(an_options_struct_from_an_older_build_is_read_as_a_prefix) {
    Script script;
    tamga_hw_options opt;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    tamga_hw_options_init(&opt);
    opt.allow_os_install_ids = true; /* beyond the prefix: must be ignored */
    opt.struct_size = sizeof(size_t);

    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(fp.source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
}

TT_TEST(an_empty_default_order_is_no_usable_source_not_a_crash) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);

    script_init(&script);
    TT_ASSERT_EQ_INT(
        tamga_hw_detect_with(script_read, &script, LINUX_ORDER, 0u, NS, NULL, &fp, &report),
        TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_EQ_SIZE(report.count, 0u);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "not-on-this-platform"));
}

/* --- namespace --------------------------------------------------------- */

TT_TEST(a_namespace_must_be_a_lowercase_hyphenated_uuid) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    const char *const bad[] = {
        NULL,
        "",
        "my-account-slug",
        "01926B3E-0000-7000-8000-0000000000AA",
        "01926b3e-0000-7000-8000-0000000000aA",
        "{01926b3e-0000-7000-8000-0000000000aa}",
        "01926b3e00007000800000000000aa00",
        "01926b3e-0000-7000-8000-0000000000a",
        "01926b3e-0000-7000-8000-0000000000aaa",
        "01926b3e_0000-7000-8000-0000000000aa",
        "01926b3e-0000-7000-8000-0000000000ag",
        " 01926b3e-0000-7000-8000-0000000000aa",
    };
    size_t i;

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        TT_ASSERT_EQ_INT(detect(&script, bad[i], NULL, &fp, NULL), TAMGA_ERR_HW_INVALID_NAMESPACE);
    }
    TT_ASSERT_EQ_SIZE(script.call_count, 0u);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, NULL), TAMGA_OK);
}

/* --- the hash ---------------------------------------------------------- */

/* The contract's rule written out with the PUBLIC compute function, so the
 * orchestration is checked against the same canonicalisation every other
 * caller gets. */
static void expect_hash(const char *ns, const char *label, const char *value, const char *actual) {
    const char *labels[] = {"scheme", "ns", "source", "value"};
    const char *values[4];
    char *expected = NULL;

    values[0] = "tamga-hw-v1";
    values[1] = ns;
    values[2] = label;
    values[3] = value;
    if (tamga_fingerprint_compute(labels, values, 4u, &expected) != TAMGA_OK) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: compute failed\n", tt_current_);
        return;
    }
    if (strcmp(expected, actual) != 0) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: hash differs from compute()\n  got  %s\n  want %s\n",
                      tt_current_, actual, expected);
    }
    tamga_string_free(expected);
}

TT_TEST(the_fingerprint_is_compute_over_scheme_ns_source_and_value) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "WD-WX11A12B3456");
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, NULL), TAMGA_OK);
    expect_hash(NS, "boot-disk-serial", "WD-WX11A12B3456", fp.value);
}

TT_TEST(namespace_source_and_value_each_change_the_fingerprint) {
    Script script;
    tamga_hw_fingerprint base;
    tamga_hw_fingerprint_init(&base);
    tamga_hw_fingerprint other_ns;
    tamga_hw_fingerprint_init(&other_ns);
    tamga_hw_fingerprint other_value;
    tamga_hw_fingerprint_init(&other_value);
    tamga_hw_fingerprint other_source;
    tamga_hw_fingerprint_init(&other_source);
    tamga_hw_options opt;
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_PERMANENT_MAC};

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "SN-1");
    script_ok(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, "SN-1");
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &base, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(detect(&script, "01926b3e-0000-7000-8000-0000000000ab", NULL, &other_ns, NULL),
                     TAMGA_OK);
    script.value[(size_t)TAMGA_HW_SOURCE_BOOT_DISK_SERIAL] = "SN-2";
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &other_value, NULL), TAMGA_OK);
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 1u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &other_source, NULL), TAMGA_OK);

    /* The same raw value under another source label must not collide. */
    TT_ASSERT(strcmp(base.value, other_ns.value) != 0);
    TT_ASSERT(strcmp(base.value, other_value.value) != 0);
    TT_ASSERT(strcmp(base.value, other_source.value) != 0);
}

TT_TEST(detecting_twice_gives_the_same_fingerprint) {
    Script script;
    tamga_hw_fingerprint a;
    tamga_hw_fingerprint_init(&a);
    tamga_hw_fingerprint b;
    tamga_hw_fingerprint_init(&b);

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "SN-1");
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &a, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &b, NULL), TAMGA_OK);
    TT_ASSERT_EQ_STR(a.value, b.value);
}

TT_TEST(the_output_is_untouched_on_every_error) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_options opt;
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_OS_MACHINE_ID};

    script_init(&script);
    memset(fp.value, 0x5A, sizeof(fp.value)); /* struct_size stays valid */
    fp.source = (tamga_hw_source)0x5A5A;
    memset(fp.binding, 0x5A, sizeof(fp.binding));

    TT_ASSERT_EQ_INT(detect(&script, "slug", NULL, &fp, NULL), TAMGA_ERR_HW_INVALID_NAMESPACE);
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 1u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, NULL), TAMGA_ERR_HW_INVALID_OPTIONS);
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_MISSING);
    script_fail(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, NULL), TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_EQ_INT((unsigned char)fp.value[0], 0x5A);
    TT_ASSERT_EQ_INT((int)fp.source, 0x5A5A);
    TT_ASSERT_EQ_INT(fp.binding[7], 0x5A);
}

TT_TEST(a_null_output_is_a_null_argument_error) {
    Script script;

    script_init(&script);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, NULL, NULL), TAMGA_ERR_NULL_ARGUMENT);
}

/* --- redaction --------------------------------------------------------- */

TT_TEST(no_message_report_or_description_ever_holds_a_raw_value) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    char text[512];

    /* Failure with a reader that leaves the raw value behind in `out`. */
    script_init(&script);
    script.leave_residue = true;
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_PLACEHOLDER);
    script_fail(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_REASON_MISSING);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), RAW_SECRET));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "boot-disk-serial: placeholder"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "permanent-mac: missing"));
    (void)tamga_hw_report_describe(&report, text, sizeof(text));
    TT_ASSERT_NULL(strstr(text, RAW_SECRET));
    TT_ASSERT_EQ_STR(text, "boot-disk-serial: placeholder; permanent-mac: missing");

    /* Success: the result carries the hash, the label and the strength only. */
    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, RAW_SECRET);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_OK);
    TT_ASSERT_NULL(strstr(fp.value, RAW_SECRET));
    (void)tamga_hw_fingerprint_describe(&fp, text, sizeof(text));
    TT_ASSERT_EQ_STR(text, "source=boot-disk-serial strength=hardware");
    TT_ASSERT_NULL(strstr(text, fp.value));
}

TT_TEST(describing_into_a_small_buffer_truncates_and_terminates) {
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    char tiny[8];
    char one[1];

    fp.source = TAMGA_HW_SOURCE_BOOT_DISK_SERIAL;
    fp.strength = TAMGA_HW_STRENGTH_HARDWARE;
    report.count = 1u;
    report.attempts[0].source = TAMGA_HW_SOURCE_PERMANENT_MAC;
    report.attempts[0].reason = TAMGA_HW_REASON_IO_ERROR;

    TT_ASSERT_EQ_SIZE(tamga_hw_fingerprint_describe(&fp, tiny, sizeof(tiny)), 7u);
    TT_ASSERT_EQ_STR(tiny, "source=");
    TT_ASSERT_EQ_SIZE(tamga_hw_report_describe(&report, tiny, sizeof(tiny)), 7u);
    TT_ASSERT_EQ_STR(tiny, "permane");
    TT_ASSERT_EQ_SIZE(tamga_hw_fingerprint_describe(&fp, one, sizeof(one)), 0u);
    TT_ASSERT_EQ_INT(one[0], 0);
    TT_ASSERT_EQ_SIZE(tamga_hw_fingerprint_describe(&fp, NULL, 0u), 0u);
    TT_ASSERT_EQ_SIZE(tamga_hw_report_describe(NULL, tiny, sizeof(tiny)), 0u);
    TT_ASSERT_EQ_INT(tiny[0], 0);
    TT_ASSERT_EQ_SIZE(tamga_hw_fingerprint_describe(NULL, tiny, sizeof(tiny)), 0u);
}

/* --- labels ------------------------------------------------------------ */

TT_TEST(labels_are_the_stable_wire_strings) {
    tamga_hw_source source = (tamga_hw_source)0;

    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID),
                     "smbios-system-uuid");
    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_SMBIOS_SERIAL), "smbios-serial");
    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_PLATFORM_UUID), "platform-uuid");
    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL), "boot-disk-serial");
    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_PERMANENT_MAC), "permanent-mac");
    TT_ASSERT_EQ_STR(tamga_hw_source_label(TAMGA_HW_SOURCE_OS_MACHINE_ID), "os-machine-id");
    TT_ASSERT_NULL(tamga_hw_source_label((tamga_hw_source)0));
    TT_ASSERT_NULL(tamga_hw_source_label((tamga_hw_source)7));

    TT_ASSERT_EQ_STR(tamga_hw_strength_label(TAMGA_HW_STRENGTH_HARDWARE), "hardware");
    TT_ASSERT_EQ_STR(tamga_hw_strength_label(TAMGA_HW_STRENGTH_HARDWARE_WEAK), "hardware-weak");
    TT_ASSERT_EQ_STR(tamga_hw_strength_label(TAMGA_HW_STRENGTH_OS_INSTALL), "os-install");
    TT_ASSERT_NULL(tamga_hw_strength_label((tamga_hw_strength)0));

    TT_ASSERT_EQ_STR(tamga_hw_reason_label(TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM),
                     "not-on-this-platform");
    TT_ASSERT_EQ_STR(tamga_hw_reason_label(TAMGA_HW_REASON_PERMISSION_DENIED), "permission-denied");
    TT_ASSERT_EQ_STR(tamga_hw_reason_label(TAMGA_HW_REASON_MISSING), "missing");
    TT_ASSERT_EQ_STR(tamga_hw_reason_label(TAMGA_HW_REASON_PLACEHOLDER), "placeholder");
    TT_ASSERT_EQ_STR(tamga_hw_reason_label(TAMGA_HW_REASON_IO_ERROR), "io-error");
    TT_ASSERT_NULL(tamga_hw_reason_label((tamga_hw_reason)0));

    TT_ASSERT(tamga_hw_source_from_label("permanent-mac", &source));
    TT_ASSERT_EQ_INT(source, TAMGA_HW_SOURCE_PERMANENT_MAC);
    TT_ASSERT_FALSE(tamga_hw_source_from_label("Permanent-MAC", &source));
    TT_ASSERT_FALSE(tamga_hw_source_from_label("machine-id", &source));
    TT_ASSERT_FALSE(tamga_hw_source_from_label(NULL, &source));
    TT_ASSERT_FALSE(tamga_hw_source_from_label("permanent-mac", NULL));
}

TT_TEST(strength_follows_the_contract_table) {
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID),
                     TAMGA_HW_STRENGTH_HARDWARE);
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_SMBIOS_SERIAL),
                     TAMGA_HW_STRENGTH_HARDWARE);
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_PLATFORM_UUID),
                     TAMGA_HW_STRENGTH_HARDWARE);
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_BOOT_DISK_SERIAL),
                     TAMGA_HW_STRENGTH_HARDWARE);
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_PERMANENT_MAC),
                     TAMGA_HW_STRENGTH_HARDWARE_WEAK);
    TT_ASSERT_EQ_INT(tamga_hw_source_strength(TAMGA_HW_SOURCE_OS_MACHINE_ID),
                     TAMGA_HW_STRENGTH_OS_INSTALL);
}

TT_TEST(options_init_sets_the_defaults) {
    tamga_hw_options opt;

    memset(&opt, 0xFF, sizeof(opt));
    tamga_hw_options_init(&opt);
    TT_ASSERT_EQ_SIZE(opt.struct_size, sizeof(opt));
    TT_ASSERT_NULL(opt.sources);
    TT_ASSERT_EQ_SIZE(opt.source_count, 0u);
    TT_ASSERT_FALSE(opt.allow_os_install_ids);
    tamga_hw_options_init(NULL); /* a no-op, not a crash */
}

/* --- the result structs are versioned --------------------------------------- */

TT_TEST(the_result_structs_must_be_initialised_before_use) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_report report;

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");

    memset(&fp, 0, sizeof(fp)); /* struct_size 0: never initialised */
    tamga_hw_report_init(&report);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_ERR_LENGTH_INVALID);

    tamga_hw_fingerprint_init(&fp);
    memset(&report, 0, sizeof(report));
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_ERR_LENGTH_INVALID);

    fp.struct_size = sizeof(fp) - 1u; /* smaller than this library's, and cutting a field */
    tamga_hw_report_init(&report);
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_SIZE(script.call_count, 0u);

    tamga_hw_fingerprint_init(&fp);
    TT_ASSERT_EQ_SIZE(fp.struct_size, sizeof(fp));
    tamga_hw_report_init(&report);
    TT_ASSERT_EQ_SIZE(report.struct_size, sizeof(report));
    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &fp, &report), TAMGA_OK);
    tamga_hw_fingerprint_init(NULL); /* no-ops, not crashes */
    tamga_hw_report_init(NULL);
}

/* A caller built against a later header has a bigger struct: only what this library
 * knows is written, and the caller's `struct_size` is kept. */
TT_TEST(a_bigger_result_struct_gets_only_the_known_prefix_written) {
    Script script;
    struct {
        tamga_hw_fingerprint fp;
        unsigned char extra[24];
    } big_fp;
    struct {
        tamga_hw_report report;
        unsigned char extra[24];
    } big_report;
    tamga_hw_fingerprint reference;

    script_init(&script);
    script_ok(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, "disk");
    memset(&big_fp, 0x7E, sizeof(big_fp));
    memset(&big_report, 0x7E, sizeof(big_report));
    big_fp.fp.struct_size = sizeof(big_fp);
    big_report.report.struct_size = sizeof(big_report);
    tamga_hw_fingerprint_init(&reference);

    TT_ASSERT_EQ_INT(detect(&script, NS, NULL, &big_fp.fp, &big_report.report), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(big_fp.fp.struct_size, sizeof(big_fp));
    TT_ASSERT_EQ_SIZE(big_report.report.struct_size, sizeof(big_report));
    TT_ASSERT_EQ_INT(big_fp.fp.source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    TT_ASSERT(tamga_hw_fingerprint_is_bound(&big_fp.fp));
    TT_ASSERT_EQ_INT(big_fp.extra[0], 0x7E);
    TT_ASSERT_EQ_INT(big_fp.extra[sizeof(big_fp.extra) - 1u], 0x7E);
    TT_ASSERT_EQ_INT(big_report.extra[0], 0x7E);
    TT_ASSERT_EQ_INT(big_report.extra[sizeof(big_report.extra) - 1u], 0x7E);
    TT_ASSERT_EQ_SIZE(big_report.report.count, 0u);
}

/*
 * Backward compatibility, for real: the minimum accepted struct_size is where the
 * 1.6.0 layout's meaningful fields end (the fingerprint through `binding`, the report
 * through `attempts`), NOT sizeof() of the current struct. So a binary whose structs are
 * shorter than today's -- built against this release, run against a later library that
 * has appended a field -- is accepted and gets exactly the prefix it holds. Today's
 * struct stands in for that later one: a caller whose struct is 8 bytes shorter must
 * work, and the 8 bytes past its end must be untouched.
 */
TT_TEST(a_caller_struct_shorter_than_the_current_one_gets_only_its_prefix) {
    Script script;
    union {
        tamga_hw_fingerprint whole;
        unsigned char raw[sizeof(tamga_hw_fingerprint)];
    } fp;
    union {
        tamga_hw_report whole;
        unsigned char raw[sizeof(tamga_hw_report)];
    } report;
    size_t fp_size = sizeof(tamga_hw_fingerprint) - 8u;
    size_t report_size = sizeof(tamga_hw_report) - 8u;
    tamga_hw_options opt;
    const tamga_hw_source pin[] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC};
    size_t i;

    script_init(&script);
    script_fail(&script, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_REASON_MISSING);
    script_ok(&script, TAMGA_HW_SOURCE_PERMANENT_MAC, "aa:bb:cc:dd:ee:ff");
    tamga_hw_options_init(&opt);
    opt.sources = pin;
    opt.source_count = 2u;

    memset(&fp, 0x7E, sizeof(fp));
    memset(&report, 0x7E, sizeof(report));
    fp.whole.struct_size = fp_size;
    report.whole.struct_size = report_size;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp.whole, &report.whole), TAMGA_OK);

    TT_ASSERT_EQ_SIZE(fp.whole.struct_size, fp_size);
    TT_ASSERT_EQ_SIZE(report.whole.struct_size, report_size);
    TT_ASSERT_EQ_INT(fp.whole.source, TAMGA_HW_SOURCE_PERMANENT_MAC);
    TT_ASSERT(tamga_hw_fingerprint_is_bound(&fp.whole));
    TT_ASSERT_EQ_SIZE(report.whole.count, 1u);
    TT_ASSERT_EQ_INT(report.whole.attempts[0].source, TAMGA_HW_SOURCE_BOOT_DISK_SERIAL);
    for (i = fp_size; i < sizeof(fp); i++) {
        TT_ASSERT_EQ_INT(fp.raw[i], 0x7E);
    }
    for (i = report_size; i < sizeof(report); i++) {
        TT_ASSERT_EQ_INT(report.raw[i], 0x7E);
    }

    /* The smallest accepted sizes: everything the library must write, and no more. */
    tamga_hw_fingerprint_init(&fp.whole);
    tamga_hw_report_init(&report.whole);
    fp.whole.struct_size = (TAMGA_HW_FINGERPRINT_MIN_SIZE + 7u) & ~(size_t)7u;
    report.whole.struct_size = (TAMGA_HW_REPORT_MIN_SIZE + 7u) & ~(size_t)7u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp.whole, &report.whole), TAMGA_OK);

    /* One step below that is refused, and nothing is written. */
    tamga_hw_fingerprint_init(&fp.whole);
    tamga_hw_report_init(&report.whole);
    fp.whole.struct_size = ((TAMGA_HW_FINGERPRINT_MIN_SIZE + 7u) & ~(size_t)7u) - 8u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp.whole, &report.whole), TAMGA_ERR_LENGTH_INVALID);
    tamga_hw_fingerprint_init(&fp.whole);
    report.whole.struct_size = ((TAMGA_HW_REPORT_MIN_SIZE + 7u) & ~(size_t)7u) - 8u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp.whole, &report.whole), TAMGA_ERR_LENGTH_INVALID);
}

/* The report is cleared first on every call that gets as far as looking at it. */
TT_TEST(the_report_is_cleared_whatever_the_outcome) {
    Script script;
    tamga_hw_fingerprint fp;
    tamga_hw_report report;
    const tamga_hw_source dup[] = {TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_PERMANENT_MAC};
    tamga_hw_options opt;

    script_init(&script);
    tamga_hw_fingerprint_init(&fp);
    tamga_hw_options_init(&opt);

    tamga_hw_report_init(&report);
    report.count = 3u;
    TT_ASSERT_EQ_INT(detect(&script, "slug", NULL, &fp, &report), TAMGA_ERR_HW_INVALID_NAMESPACE);
    TT_ASSERT_EQ_SIZE(report.count, 0u);

    report.count = 3u;
    opt.sources = dup;
    opt.source_count = 2u;
    TT_ASSERT_EQ_INT(detect(&script, NS, &opt, &fp, &report), TAMGA_ERR_HW_INVALID_OPTIONS);
    TT_ASSERT_EQ_SIZE(report.count, 0u);
    TT_ASSERT_EQ_SIZE(report.struct_size, sizeof(report));
}

/* The attempt carries an OS code for io-error and permission-denied, in the report and
 * in the text -- a number, never a path. */
static tamga_hw_reason os_error_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    (void)ctx;
    if (source == TAMGA_HW_SOURCE_BOOT_DISK_SERIAL) {
        out->os_error = 13; /* EACCES on every platform this runs on */
        return TAMGA_HW_REASON_PERMISSION_DENIED;
    }
    if (source == TAMGA_HW_SOURCE_PERMANENT_MAC) {
        out->os_error = 5;
        return TAMGA_HW_REASON_IO_ERROR;
    }
    return TAMGA_HW_REASON_MISSING;
}

TT_TEST(an_attempt_carries_the_os_error_behind_io_error_and_permission_denied) {
    tamga_hw_fingerprint fp;
    tamga_hw_report report;
    char text[512];
    static const tamga_hw_source order[] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL,
                                            TAMGA_HW_SOURCE_PERMANENT_MAC,
                                            TAMGA_HW_SOURCE_OS_MACHINE_ID};
    tamga_hw_options opt;

    tamga_hw_fingerprint_init(&fp);
    tamga_hw_report_init(&report);
    tamga_hw_options_init(&opt);
    opt.allow_os_install_ids = true;
    TT_ASSERT_EQ_INT(tamga_hw_detect_with(os_error_reader, NULL, order, 3u, NS, &opt, &fp, &report),
                     TAMGA_ERR_HW_NO_USABLE_SOURCE);
    TT_ASSERT_EQ_SIZE(report.count, 3u);
    TT_ASSERT_EQ_INT(report.attempts[0].os_error, 13);
    TT_ASSERT_EQ_INT(report.attempts[1].os_error, 5);
    TT_ASSERT_EQ_INT(report.attempts[2].os_error, 0);
    (void)tamga_hw_report_describe(&report, text, sizeof(text));
    TT_ASSERT_EQ_STR(text,
                     "boot-disk-serial: permission-denied (os error 13); permanent-mac: io-error "
                     "(os error 5); os-machine-id: missing");
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "(os error 13)"));
}

/* --- the real platform: the smoke test ---------------------------------- */

/*
 * Whatever this machine is, detection must either give the same fingerprint
 * twice or fail with a reason for every source it tried -- and never crash.
 * The expectation is deliberately not "it works": an unprivileged process in a
 * VM or a container legitimately has nothing usable, and saying so clearly is
 * the contract.
 */
TT_TEST(the_real_platform_is_stable_or_says_why_not) {
    tamga_hw_fingerprint a;
    tamga_hw_fingerprint_init(&a);
    tamga_hw_fingerprint b;
    tamga_hw_fingerprint_init(&b);
    tamga_hw_report report_a;
    tamga_hw_report_init(&report_a);
    tamga_hw_report report_b;
    tamga_hw_report_init(&report_b);
    TamgaErrorCode first = tamga_hw_fingerprint_detect(NS, NULL, &a, &report_a);
    TamgaErrorCode second = tamga_hw_fingerprint_detect(NS, NULL, &b, &report_b);
    size_t i;

    TT_ASSERT_EQ_INT(first, second);
    if (first == TAMGA_OK) {
        TT_ASSERT(is_lower_hex64(a.value));
        TT_ASSERT_EQ_STR(a.value, b.value);
        TT_ASSERT_EQ_INT(a.source, b.source);
        TT_ASSERT_EQ_INT(a.strength, tamga_hw_source_strength(a.source));
        TT_ASSERT(a.source != TAMGA_HW_SOURCE_OS_MACHINE_ID);
    } else {
        TT_ASSERT_EQ_INT(first, TAMGA_ERR_HW_NO_USABLE_SOURCE);
        TT_ASSERT_NOT_NULL(tamga_last_error_message());
    }
    TT_ASSERT_EQ_SIZE(report_a.count, report_b.count);
    for (i = 0u; i < report_a.count; i++) {
        TT_ASSERT_NOT_NULL(tamga_hw_source_label(report_a.attempts[i].source));
        TT_ASSERT_NOT_NULL(tamga_hw_reason_label(report_a.attempts[i].reason));
        TT_ASSERT_EQ_INT(report_a.attempts[i].source, report_b.attempts[i].source);
        TT_ASSERT_EQ_INT(report_a.attempts[i].reason, report_b.attempts[i].reason);
    }
}

TT_TEST(every_source_pinned_alone_is_stable_or_says_why_not) {
    int value;

    for (value = (int)TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID;
         value <= (int)TAMGA_HW_SOURCE_OS_MACHINE_ID; value++) {
        tamga_hw_options opt;
        tamga_hw_source pin[1];
        tamga_hw_fingerprint a;
        tamga_hw_fingerprint_init(&a);
        tamga_hw_fingerprint b;
        tamga_hw_fingerprint_init(&b);
        tamga_hw_report report;
        tamga_hw_report_init(&report);
        TamgaErrorCode first;
        TamgaErrorCode second;

        pin[0] = (tamga_hw_source)value;
        tamga_hw_options_init(&opt);
        opt.sources = pin;
        opt.source_count = 1u;
        opt.allow_os_install_ids = true;
        first = tamga_hw_fingerprint_detect(NS, &opt, &a, &report);
        second = tamga_hw_fingerprint_detect(NS, &opt, &b, NULL);
        TT_ASSERT_EQ_INT(first, second);
        if (first == TAMGA_OK) {
            TT_ASSERT_EQ_STR(a.value, b.value);
            TT_ASSERT_EQ_INT(a.source, pin[0]);
        } else {
            TT_ASSERT_EQ_INT(first, TAMGA_ERR_HW_NO_USABLE_SOURCE);
            TT_ASSERT_EQ_SIZE(report.count, 1u);
            TT_ASSERT_EQ_INT(report.attempts[0].source, pin[0]);
        }
    }
}

int main(void) {
    TT_RUN(the_first_usable_source_in_the_default_order_wins);
    TT_RUN(an_os_install_id_is_not_even_tried_by_default);
    TT_RUN(opting_in_reaches_the_os_install_id_and_labels_it_os_install);
    TT_RUN(a_pin_replaces_the_default_order_and_only_listed_sources_are_tried);
    TT_RUN(a_pin_does_not_fall_back_to_another_source);
    TT_RUN(a_pin_tries_its_sources_in_the_given_order);
    TT_RUN(pinning_the_os_install_id_without_the_opt_in_is_refused_before_any_read);
    TT_RUN(malformed_options_are_refused_and_nothing_is_read);
    TT_RUN(an_options_struct_from_an_older_build_is_read_as_a_prefix);
    TT_RUN(an_empty_default_order_is_no_usable_source_not_a_crash);
    TT_RUN(a_namespace_must_be_a_lowercase_hyphenated_uuid);
    TT_RUN(the_fingerprint_is_compute_over_scheme_ns_source_and_value);
    TT_RUN(namespace_source_and_value_each_change_the_fingerprint);
    TT_RUN(detecting_twice_gives_the_same_fingerprint);
    TT_RUN(the_output_is_untouched_on_every_error);
    TT_RUN(a_null_output_is_a_null_argument_error);
    TT_RUN(no_message_report_or_description_ever_holds_a_raw_value);
    TT_RUN(describing_into_a_small_buffer_truncates_and_terminates);
    TT_RUN(labels_are_the_stable_wire_strings);
    TT_RUN(strength_follows_the_contract_table);
    TT_RUN(options_init_sets_the_defaults);
    TT_RUN(the_result_structs_must_be_initialised_before_use);
    TT_RUN(a_bigger_result_struct_gets_only_the_known_prefix_written);
    TT_RUN(a_caller_struct_shorter_than_the_current_one_gets_only_its_prefix);
    TT_RUN(the_report_is_cleared_whatever_the_outcome);
    TT_RUN(an_attempt_carries_the_os_error_behind_io_error_and_permission_denied);
    TT_RUN(the_real_platform_is_stable_or_says_why_not);
    TT_RUN(every_source_pinned_alone_is_stable_or_says_why_not);
    return TT_SUMMARY();
}
