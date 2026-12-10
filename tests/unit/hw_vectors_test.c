/*
 * The shared hardware-fingerprint vectors (scheme tamga-hw-v1), run through
 * every parser, normaliser and the orchestrator. The Linux fake trees have
 * their own file (hw_linux_tree_test.c) because they need a POSIX filesystem;
 * everything here is bytes in, results out, so it runs on every OS -- the
 * Windows SMBIOS walker and the Windows buffer parsers included.
 *
 * Nothing names a case: each test walks its vector file, so a case added to
 * tests/fixtures/hardware-fingerprint/ is picked up without an edit here. A
 * case this API cannot express (an unknown pin label, which the enum cannot
 * hold) is skipped with a note, as the vectors' README allows.
 */
#include "hw_vectors.h"

#include "tamga_error.h"
#include "tamga_mem.h"

/* --- SMBIOS ------------------------------------------------------------- */

static void check_smbios_expect(const char *file, const char *name, TamgaHwSmbiosResult *r,
                                const TamgaJson *expect) {
    hwv_check_result(file, name, "system_uuid", r->system_uuid.reason, &r->system_uuid.value,
                     tamga_json_object_get(expect, "system_uuid"));
    hwv_check_result(file, name, "system_serial", r->system_serial.reason, &r->system_serial.value,
                     tamga_json_object_get(expect, "system_serial"));
    hwv_check_result(file, name, "board_serial", r->board_serial.reason, &r->board_serial.value,
                     tamga_json_object_get(expect, "board_serial"));
}

TT_TEST(smbios_table_walk) {
    TamgaJson *root = hwv_load_json("smbios.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const TamgaJson *version = tamga_json_object_get(c, "version");
        int64_t major = 0;
        int64_t minor = 0;
        size_t len = 0u;
        unsigned char *table = hwv_hex_member(c, "table_hex", &len);
        TamgaHwSmbiosResult result;

        if (name == NULL || table == NULL ||
            !tamga_json_as_int(tamga_json_array_at(version, 0u), &major) ||
            !tamga_json_as_int(tamga_json_array_at(version, 1u), &minor)) {
            hwv_fail("smbios.json", (name != NULL) ? name : "?", "malformed vector");
            free(table);
            continue;
        }
        memset(&result, 0xA5, sizeof(result));
        tamga_hw_smbios_extract((uint8_t)major, (uint8_t)minor, table, len, &result);
        check_smbios_expect("smbios.json", name, &result, tamga_json_object_get(c, "expect"));
        tamga_hw_smbios_result_wipe(&result);
        free(table);
    }
    printf("smbios.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

TT_TEST(smbios_through_the_raw_header_and_its_length_bound) {
    TamgaJson *root = hwv_load_json("smbios-raw.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        size_t len = 0u;
        unsigned char *raw = hwv_hex_member(c, "raw_hex", &len);
        TamgaHwSmbiosResult result;
        const unsigned char *table = NULL;
        size_t table_len = 0u;
        uint8_t major = 0;
        uint8_t minor = 0;

        if (name == NULL || raw == NULL) {
            hwv_fail("smbios-raw.json", (name != NULL) ? name : "?", "malformed vector");
            free(raw);
            continue;
        }
        memset(&result, 0, sizeof(result));
        if (tamga_hw_smbios_split_raw(raw, len, &major, &minor, &table, &table_len)) {
            tamga_hw_smbios_extract(major, minor, table, table_len, &result);
        } else {
            /* Under 8 bytes: missing for every field. */
            result.system_uuid.reason = TAMGA_HW_REASON_MISSING;
            result.system_serial.reason = TAMGA_HW_REASON_MISSING;
            result.board_serial.reason = TAMGA_HW_REASON_MISSING;
        }
        check_smbios_expect("smbios-raw.json", name, &result, tamga_json_object_get(c, "expect"));
        tamga_hw_smbios_result_wipe(&result);
        free(raw);
    }
    printf("smbios-raw.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

/* --- udev --------------------------------------------------------------- */

TT_TEST(udev_text_to_a_disk_serial) {
    TamgaJson *root = hwv_load_json("linux-udev.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const char *text = hwv_str(c, "text");
        size_t len = 0u;
        unsigned char *bytes = NULL;
        TamgaHwValue value;
        bool any = true;
        tamga_hw_reason reason;

        if (name == NULL) {
            hwv_fail("linux-udev.json", "?", "malformed vector");
            continue;
        }
        if (text != NULL) {
            (void)tamga_json_as_string(tamga_json_object_get(c, "text"), &len);
        } else {
            bytes = hwv_hex_member(c, "text_hex", &len);
            if (bytes == NULL) {
                hwv_fail("linux-udev.json", name, "neither text nor text_hex");
                continue;
            }
        }
        memset(&value, 0xA5, sizeof(value));
        reason =
            tamga_hw_udev_serial((text != NULL) ? text : (const char *)bytes, len, &value, &any);
        hwv_check_result("linux-udev.json", name, "serial", reason, &value,
                         tamga_json_object_get(c, "expect"));
        if (reason == TAMGA_HW_OK && !any) {
            hwv_fail("linux-udev.json", name, "a value without any_candidate");
        }
        free(bytes);
    }
    printf("linux-udev.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

/* --- placeholders and normalisation ------------------------------------- */

TT_TEST(placeholder_verdicts) {
    TamgaJson *root = hwv_load_json("placeholders.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const char *kind = hwv_str(c, "kind");
        const char *expect = hwv_str(c, "expect");
        size_t len = 0u;
        const char *value = tamga_json_as_string(tamga_json_object_get(c, "value"), &len);
        bool got;

        if (name == NULL || kind == NULL || expect == NULL || value == NULL) {
            hwv_fail("placeholders.json", (name != NULL) ? name : "?", "malformed vector");
            continue;
        }
        if (strcmp(kind, "uuid") == 0) {
            got = tamga_hw_is_placeholder_uuid(value);
        } else if (strcmp(kind, "string") == 0) {
            got = tamga_hw_is_placeholder_string(value, len);
        } else {
            hwv_fail("placeholders.json", name, "unknown kind %s", kind);
            continue;
        }
        if (got != (strcmp(expect, "placeholder") == 0)) {
            hwv_fail("placeholders.json", name, "\"%s\" expected %s", value, expect);
        }
    }
    printf("placeholders.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

TT_TEST(normalisation_of_every_kind) {
    TamgaJson *root = hwv_load_json("normalise.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const char *kind = hwv_str(c, "kind");
        TamgaHwValue value;
        tamga_hw_reason reason;
        size_t len = 0u;

        if (name == NULL || kind == NULL) {
            hwv_fail("normalise.json", "?", "malformed vector");
            continue;
        }
        memset(&value, 0xA5, sizeof(value));
        if (strcmp(kind, "uuid-bytes") == 0) {
            const TamgaJson *version = tamga_json_object_get(c, "version");
            int64_t major = 0;
            int64_t minor = 0;
            const char *hex = hwv_str(c, "input");
            size_t hex_len = (hex != NULL) ? strlen(hex) : 0u;
            unsigned char *bytes = (unsigned char *)malloc((hex_len / 2u) + 1u);

            if (bytes == NULL || hex == NULL || !tamga_hex_decode(hex, hex_len, bytes) ||
                !tamga_json_as_int(tamga_json_array_at(version, 0u), &major) ||
                !tamga_json_as_int(tamga_json_array_at(version, 1u), &minor)) {
                hwv_fail("normalise.json", name, "malformed uuid-bytes vector");
                free(bytes);
                continue;
            }
            reason = tamga_hw_uuid_from_smbios_bytes(bytes, hex_len / 2u, (uint8_t)major,
                                                     (uint8_t)minor, &value);
            free(bytes);
        } else if (strcmp(kind, "serial-bytes") == 0 || strcmp(kind, "machine-id-bytes") == 0 ||
                   strcmp(kind, "mac-bytes") == 0) {
            const char *key = (strcmp(kind, "mac-bytes") == 0) ? "input" : "input_hex";
            unsigned char *bytes = hwv_hex_member(c, key, &len);
            TamgaHwValueKind k = (strcmp(kind, "serial-bytes") == 0) ? TAMGA_HW_KIND_SERIAL
                                 : (strcmp(kind, "mac-bytes") == 0)  ? TAMGA_HW_KIND_MAC_BYTES
                                                                     : TAMGA_HW_KIND_MACHINE_ID;

            if (bytes == NULL) {
                hwv_fail("normalise.json", name, "malformed hex input");
                continue;
            }
            reason = tamga_hw_normalise_only(k, bytes, len, &value);
            free(bytes);
        } else {
            const char *text = tamga_json_as_string(tamga_json_object_get(c, "input"), &len);
            TamgaHwValueKind k;

            if (text == NULL) {
                hwv_fail("normalise.json", name, "missing input");
                continue;
            }
            if (strcmp(kind, "uuid-text") == 0) {
                k = TAMGA_HW_KIND_UUID_TEXT;
            } else if (strcmp(kind, "serial") == 0) {
                k = TAMGA_HW_KIND_SERIAL;
            } else if (strcmp(kind, "mac-text") == 0) {
                k = TAMGA_HW_KIND_MAC_TEXT;
            } else if (strcmp(kind, "machine-id") == 0) {
                k = TAMGA_HW_KIND_MACHINE_ID;
            } else {
                hwv_fail("normalise.json", name, "unknown kind %s", kind);
                continue;
            }
            reason = tamga_hw_normalise_only(k, (const unsigned char *)text, len, &value);
        }
        hwv_check_result("normalise.json", name, kind, reason, &value,
                         tamga_json_object_get(c, "expect"));
    }
    printf("normalise.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

/* --- the scripted reader shared by the hash and detector vectors -------- */

typedef struct Reads {
    size_t count;
    const char *value;        /* hash vectors: what every read returns */
    tamga_hw_reason reason;   /* ... or the reason */
    const TamgaJson *readers; /* detector vectors: the reader table */
    const char *platform;
    const char *unlisted_failure; /* set when a key that must not be read was */
} Reads;

static tamga_hw_reason constant_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    Reads *reads = (Reads *)ctx;

    (void)source;
    reads->count++;
    if (reads->reason != TAMGA_HW_OK) {
        return reads->reason;
    }
    return tamga_hw_value_set(out, reads->value, strlen(reads->value)) ? TAMGA_HW_OK
                                                                       : TAMGA_HW_REASON_IO_ERROR;
}

static bool known_label(const char *label) {
    tamga_hw_source ignored;
    return tamga_hw_source_from_label(label, &ignored);
}

/* --- the hash ----------------------------------------------------------- */

TT_TEST(hash_vectors_and_invalid_namespaces) {
    TamgaJson *root = hwv_load_json("hardware-fingerprint.json");
    const TamgaJson *vectors;
    const TamgaJson *invalid;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    vectors = tamga_json_object_get(root, "vectors");
    invalid = tamga_json_object_get(root, "invalid_namespaces");
    TT_ASSERT(tamga_json_array_len(vectors) > 0u);
    for (i = 0u; i < tamga_json_array_len(vectors); i++) {
        const TamgaJson *c = tamga_json_array_at(vectors, i);
        const char *name = hwv_str(c, "name");
        const char *ns = hwv_str(c, "namespace");
        const char *label = hwv_str(c, "source");
        const char *strength = hwv_str(c, "strength");
        const char *value = hwv_str(c, "value");
        const char *want = hwv_str(c, "fingerprint");
        const char *canonical = hwv_str(c, "canonical");
        tamga_hw_source source;
        tamga_hw_options options;
        tamga_hw_fingerprint fp;
        tamga_hw_fingerprint_init(&fp);
        Reads reads;
        TamgaErrorCode status;

        if (name == NULL || ns == NULL || label == NULL || value == NULL || want == NULL ||
            strength == NULL || canonical == NULL || !hwv_source(label, &source)) {
            hwv_fail("hardware-fingerprint.json", (name != NULL) ? name : "?", "malformed vector");
            continue;
        }
        memset(&reads, 0, sizeof(reads));
        reads.value = value;
        tamga_hw_options_init(&options);
        options.sources = &source;
        options.source_count = 1u;
        options.allow_os_install_ids = true;
        status = tamga_hw_detect_with(constant_reader, &reads, NULL, 0u, ns, &options, &fp, NULL);
        if (status != TAMGA_OK) {
            hwv_fail("hardware-fingerprint.json", name, "detect failed: %s",
                     tamga_error_name(status));
            continue;
        }
        if (strcmp(fp.value, want) != 0) {
            hwv_fail("hardware-fingerprint.json", name, "got %s, want %s", fp.value, want);
        }
        if (strcmp(tamga_hw_strength_label(fp.strength), strength) != 0) {
            hwv_fail("hardware-fingerprint.json", name, "strength %s, want %s",
                     tamga_hw_strength_label(fp.strength), strength);
        }

        /* The canonical string too, through the public diagnostic: the vector
         * writes the 0x1F separator as the text <US>. */
        {
            const char *labels[] = {"scheme", "ns", "source", "value"};
            const char *values[] = {"tamga-hw-v1", ns, label, value};
            char *actual = NULL;
            char expanded[2048];
            size_t out = 0u;
            const char *p = canonical;

            while (*p != '\0' && out + 1u < sizeof(expanded)) {
                if (strncmp(p, "<US>", 4u) == 0) {
                    expanded[out++] = (char)0x1F;
                    p += 4;
                } else {
                    expanded[out++] = *p++;
                }
            }
            expanded[out] = '\0';
            if (tamga_fingerprint_canonical(labels, values, 4u, &actual) != TAMGA_OK ||
                strcmp(actual, expanded) != 0) {
                hwv_fail("hardware-fingerprint.json", name, "canonical string differs");
            }
            tamga_string_free(actual);
        }
    }
    printf("hardware-fingerprint.json: %zu vectors\n", tamga_json_array_len(vectors));

    TT_ASSERT(tamga_json_array_len(invalid) > 0u);
    for (i = 0u; i < tamga_json_array_len(invalid); i++) {
        const TamgaJson *c = tamga_json_array_at(invalid, i);
        const char *name = hwv_str(c, "name");
        const char *ns = hwv_str(c, "namespace");
        const char *label = hwv_str(c, "source");
        const char *value = hwv_str(c, "value");
        tamga_hw_source source;
        tamga_hw_options options;
        tamga_hw_fingerprint fp;
        tamga_hw_fingerprint_init(&fp);
        Reads reads;
        TamgaErrorCode status;

        if (name == NULL || ns == NULL || label == NULL || value == NULL ||
            !hwv_source(label, &source)) {
            hwv_fail("hardware-fingerprint.json", (name != NULL) ? name : "?", "malformed vector");
            continue;
        }
        memset(&reads, 0, sizeof(reads));
        reads.value = value;
        tamga_hw_options_init(&options);
        options.sources = &source;
        options.source_count = 1u;
        options.allow_os_install_ids = true;
        status = tamga_hw_detect_with(constant_reader, &reads, NULL, 0u, ns, &options, &fp, NULL);
        if (status != TAMGA_ERR_HW_INVALID_NAMESPACE || reads.count != 0u) {
            hwv_fail("hardware-fingerprint.json", name,
                     "expected invalid-namespace with no read, got %s after %lu reads",
                     tamga_error_name(status), (unsigned long)reads.count);
        }
    }
    printf("hardware-fingerprint.json: %zu invalid namespaces\n", tamga_json_array_len(invalid));
    tamga_json_free(root);
}

/* --- activation metadata ------------------------------------------------ */

TT_TEST(activation_metadata_vectors) {
    TamgaJson *root = hwv_load_json("metadata.json");
    const TamgaJson *cases;
    size_t i;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const TamgaJson *input = tamga_json_object_get(c, "input");
        const TamgaJson *caller = tamga_json_object_get(c, "caller_metadata");
        const TamgaJson *expect = tamga_json_object_get(c, "expect");
        const char *kind = hwv_str(input, "kind");
        tamga_hw_fingerprint fp;
        tamga_hw_fingerprint_init(&fp);
        const tamga_hw_fingerprint *fp_arg = NULL;
        TamgaJson *options = tamga_json_new_object();
        char *options_text;
        char *result = NULL;
        TamgaErrorCode status;

        if (name == NULL || kind == NULL || options == NULL) {
            hwv_fail("metadata.json", (name != NULL) ? name : "?", "malformed vector");
            tamga_json_free(options);
            continue;
        }
        if (strcmp(kind, "detected") == 0) {
            tamga_hw_source source;

            memset(fp.value, 'a', TAMGA_FINGERPRINT_LENGTH);
            if (!hwv_source(hwv_str(input, "source"), &source)) {
                hwv_fail("metadata.json", name, "unknown source");
                tamga_json_free(options);
                continue;
            }
            fp.source = source;
            fp.strength = tamga_hw_source_strength(source);
            tamga_hw_fingerprint_bind(&fp);
            if (strcmp(tamga_hw_strength_label(fp.strength), hwv_str(input, "strength")) != 0) {
                hwv_fail("metadata.json", name, "the vector's strength is not the source's");
            }
            fp_arg = &fp;
        }
        if (caller != NULL && !tamga_json_is_null(caller)) {
            TamgaJson *copy = tamga_json_clone(caller);

            if (copy == NULL || !tamga_json_object_set(options, "metadata", copy)) {
                hwv_fail("metadata.json", name, "out of memory");
                tamga_json_free(options);
                continue;
            }
        }
        options_text = tamga_json_write(options, NULL);
        tamga_json_free(options);
        if (options_text == NULL) {
            hwv_fail("metadata.json", name, "out of memory");
            continue;
        }

        status = tamga_hw_activation_options(options_text, fp_arg, &result);
        free(options_text);
        if (hwv_has(expect, "error")) {
            if (strcmp(hwv_str(expect, "error"), "reserved-key") != 0 ||
                status != TAMGA_ERR_HW_RESERVED_METADATA_KEY || result != NULL) {
                hwv_fail("metadata.json", name, "expected the reserved-key error, got %s",
                         tamga_error_name(status));
            }
        } else if (status != TAMGA_OK) {
            hwv_fail("metadata.json", name, "unexpected %s", tamga_error_name(status));
        } else {
            TamgaJson *parsed = tamga_json_parse(result, strlen(result), NULL);
            char *got =
                (parsed != NULL)
                    ? tamga_json_write_canonical(tamga_json_object_get(parsed, "metadata"), NULL)
                    : NULL;
            char *want =
                tamga_json_write_canonical(tamga_json_object_get(expect, "metadata"), NULL);

            if (got == NULL || want == NULL || strcmp(got, want) != 0) {
                hwv_fail("metadata.json", name, "got %s, want %s", (got != NULL) ? got : "(none)",
                         (want != NULL) ? want : "(none)");
            }
            if (parsed != NULL && tamga_json_object_len(parsed) != 1u) {
                hwv_fail("metadata.json", name, "the options hold more than `metadata`");
            }
            tamga_free(got);
            tamga_free(want);
            tamga_json_free(parsed);
        }
        tamga_string_free(result);
    }
    printf("metadata.json: %zu cases\n", tamga_json_array_len(cases));
    tamga_json_free(root);
}

/* --- the detector over mocked readers ----------------------------------- */

static const tamga_hw_source ORDER_WINDOWS[] = {
    TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, TAMGA_HW_SOURCE_SMBIOS_SERIAL,
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_OS_MACHINE_ID};
static const tamga_hw_source ORDER_MACOS[] = {
    TAMGA_HW_SOURCE_PLATFORM_UUID, TAMGA_HW_SOURCE_SMBIOS_SERIAL, TAMGA_HW_SOURCE_OS_MACHINE_ID};
static const tamga_hw_source ORDER_LINUX[] = {
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL, TAMGA_HW_SOURCE_PERMANENT_MAC, TAMGA_HW_SOURCE_OS_MACHINE_ID};
static const tamga_hw_source ORDER_MOBILE[] = {TAMGA_HW_SOURCE_OS_MACHINE_ID};

/* Which sources a platform implements (contract 3.2). Anything else is
 * not-on-this-platform, without a read. */
static bool implemented(const char *platform, tamga_hw_source source) {
    if (strcmp(platform, "windows") == 0) {
        return source != TAMGA_HW_SOURCE_PLATFORM_UUID;
    }
    if (strcmp(platform, "macos") == 0) {
        return source == TAMGA_HW_SOURCE_PLATFORM_UUID || source == TAMGA_HW_SOURCE_SMBIOS_SERIAL;
    }
    if (strcmp(platform, "linux") == 0) {
        return source != TAMGA_HW_SOURCE_PLATFORM_UUID;
    }
    if (strcmp(platform, "ios") == 0 || strcmp(platform, "android") == 0) {
        return source == TAMGA_HW_SOURCE_OS_MACHINE_ID;
    }
    return false;
}

/* Fills a field from a reader table entry ({"value"} or {"reason"}). */
static void field_from_entry(const TamgaJson *entry, TamgaHwSmbiosField *field) {
    const char *value = hwv_str(entry, "value");
    const char *reason = hwv_str(entry, "reason");
    int r;

    memset(field, 0, sizeof(*field));
    if (value != NULL) {
        field->reason = tamga_hw_value_set(&field->value, value, strlen(value))
                            ? TAMGA_HW_OK
                            : TAMGA_HW_REASON_IO_ERROR;
        return;
    }
    field->reason = TAMGA_HW_REASON_IO_ERROR;
    for (r = (int)TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM; r <= (int)TAMGA_HW_REASON_IO_ERROR; r++) {
        if (reason != NULL && strcmp(reason, tamga_hw_reason_label((tamga_hw_reason)r)) == 0) {
            field->reason = (tamga_hw_reason)r;
        }
    }
}

static tamga_hw_reason detector_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    Reads *reads = (Reads *)ctx;
    const char *label = tamga_hw_source_label(source);
    const TamgaJson *entry;
    TamgaHwSmbiosField field;

    if (!implemented(reads->platform, source)) {
        return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
    }
    reads->count++;
    if (strcmp(reads->platform, "windows") == 0 && source == TAMGA_HW_SOURCE_SMBIOS_SERIAL) {
        /* Two readers behind one source: the system serial, and the baseboard
         * serial only when the first is unusable. */
        TamgaHwSmbiosField system_field;
        TamgaHwSmbiosField board_field;
        const TamgaJson *system_entry =
            tamga_json_object_get(reads->readers, "smbios-system-serial");
        const TamgaJson *board_entry = tamga_json_object_get(reads->readers, "smbios-board-serial");

        if (system_entry == NULL) {
            reads->unlisted_failure = "smbios-system-serial";
            return TAMGA_HW_REASON_IO_ERROR;
        }
        field_from_entry(system_entry, &system_field);
        memset(&board_field, 0, sizeof(board_field));
        board_field.reason = TAMGA_HW_REASON_MISSING;
        if (system_field.reason != TAMGA_HW_OK) {
            if (board_entry == NULL) {
                reads->unlisted_failure = "smbios-board-serial";
                return TAMGA_HW_REASON_IO_ERROR;
            }
            field_from_entry(board_entry, &board_field);
        }
        {
            tamga_hw_reason chain = tamga_hw_serial_fallback(&system_field, &board_field, out);

            tamga_hw_value_wipe(&system_field.value);
            tamga_hw_value_wipe(&board_field.value);
            return chain;
        }
    }
    entry = tamga_json_object_get(reads->readers, label);
    if (entry == NULL) {
        reads->unlisted_failure = label;
        return TAMGA_HW_REASON_IO_ERROR;
    }
    field_from_entry(entry, &field);
    if (field.reason != TAMGA_HW_OK) {
        tamga_hw_value_wipe(&field.value);
        return field.reason;
    }
    *out = field.value; /* ownership moves to the detector */
    return TAMGA_HW_OK;
}

TT_TEST(detector_over_mocked_readers) {
    TamgaJson *root = hwv_load_json("detector.json");
    const TamgaJson *cases;
    size_t i;
    size_t skipped = 0u;

    TT_ASSERT_NOT_NULL(root);
    cases = tamga_json_object_get(root, "cases");
    TT_ASSERT(tamga_json_array_len(cases) > 0u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = hwv_str(c, "name");
        const char *platform = hwv_str(c, "platform");
        const char *ns = hwv_str(c, "namespace");
        const TamgaJson *pin = tamga_json_object_get(c, "sources");
        const TamgaJson *expect = tamga_json_object_get(c, "expect");
        tamga_hw_source pinned[TAMGA_HW_MAX_SOURCES + 2u];
        size_t pinned_count = 0u;
        bool has_pin = pin != NULL && !tamga_json_is_null(pin);
        const tamga_hw_source *order;
        size_t order_count;
        tamga_hw_options options;
        tamga_hw_fingerprint fp;
        tamga_hw_fingerprint_init(&fp);
        tamga_hw_report report;
        tamga_hw_report_init(&report);
        Reads reads;
        TamgaErrorCode status;
        bool expressible = true;
        size_t k;

        if (name == NULL || platform == NULL || ns == NULL || expect == NULL) {
            hwv_fail("detector.json", (name != NULL) ? name : "?", "malformed vector");
            continue;
        }
        if (strcmp(platform, "windows") == 0) {
            order = ORDER_WINDOWS;
            order_count = sizeof(ORDER_WINDOWS) / sizeof(ORDER_WINDOWS[0]);
        } else if (strcmp(platform, "macos") == 0) {
            order = ORDER_MACOS;
            order_count = sizeof(ORDER_MACOS) / sizeof(ORDER_MACOS[0]);
        } else if (strcmp(platform, "linux") == 0) {
            order = ORDER_LINUX;
            order_count = sizeof(ORDER_LINUX) / sizeof(ORDER_LINUX[0]);
        } else if (strcmp(platform, "ios") == 0 || strcmp(platform, "android") == 0) {
            order = ORDER_MOBILE;
            order_count = 1u;
        } else {
            order = NULL;
            order_count = 0u;
        }

        tamga_hw_options_init(&options);
        options.allow_os_install_ids =
            tamga_json_bool_or(tamga_json_object_get(c, "allow_os_install_ids"), false);
        if (has_pin) {
            for (k = 0u; k < tamga_json_array_len(pin); k++) {
                const char *label = tamga_json_as_string(tamga_json_array_at(pin, k), NULL);

                if (label == NULL || !known_label(label)) {
                    expressible = false; /* an unknown label cannot be held by the enum */
                    break;
                }
                if (pinned_count < sizeof(pinned) / sizeof(pinned[0])) {
                    (void)hwv_source(label, &pinned[pinned_count++]);
                }
            }
            options.sources = pinned;
            options.source_count = pinned_count;
        }
        if (!expressible) {
            skipped++;
            printf("detector.json: skipped \"%s\" (a pin label the enum cannot express)\n", name);
            continue;
        }

        memset(&reads, 0, sizeof(reads));
        reads.readers = tamga_json_object_get(c, "readers");
        reads.platform = platform;
        tamga_hw_report_init(&report);
        status = tamga_hw_detect_with(detector_reader, &reads, order, order_count, ns, &options,
                                      &fp, &report);

        if (reads.unlisted_failure != NULL) {
            hwv_fail("detector.json", name, "read %s, which the vector says must not be read",
                     reads.unlisted_failure);
        }
        if (hwv_has(expect, "fingerprint")) {
            if (status != TAMGA_OK) {
                hwv_fail("detector.json", name, "expected a fingerprint, got %s (%s)",
                         tamga_error_name(status), tamga_last_error_message());
                continue;
            }
            if (strcmp(fp.value, hwv_str(expect, "fingerprint")) != 0 ||
                strcmp(tamga_hw_source_label(fp.source), hwv_str(expect, "source")) != 0 ||
                strcmp(tamga_hw_strength_label(fp.strength), hwv_str(expect, "strength")) != 0) {
                hwv_fail("detector.json", name, "got %s via %s, want %s via %s", fp.value,
                         tamga_hw_source_label(fp.source), hwv_str(expect, "fingerprint"),
                         hwv_str(expect, "source"));
            }
            continue;
        }

        {
            const char *error = hwv_str(expect, "error");

            if (error == NULL) {
                hwv_fail("detector.json", name, "the vector has no expectation");
            } else if (strcmp(error, "invalid-namespace") == 0 ||
                       strcmp(error, "invalid-options") == 0) {
                TamgaErrorCode want = (strcmp(error, "invalid-namespace") == 0)
                                          ? TAMGA_ERR_HW_INVALID_NAMESPACE
                                          : TAMGA_ERR_HW_INVALID_OPTIONS;

                if (status != want || reads.count != 0u) {
                    hwv_fail("detector.json", name,
                             "expected %s with no read, got %s after %lu reads", error,
                             tamga_error_name(status), (unsigned long)reads.count);
                }
            } else if (strcmp(error, "no-usable-source") == 0) {
                const TamgaJson *reasons = tamga_json_object_get(expect, "reasons");

                if (status != TAMGA_ERR_HW_NO_USABLE_SOURCE) {
                    hwv_fail("detector.json", name, "expected no-usable-source, got %s",
                             tamga_error_name(status));
                    continue;
                }
                if (report.count != tamga_json_array_len(reasons)) {
                    hwv_fail("detector.json", name, "expected %lu attempts, got %lu",
                             (unsigned long)tamga_json_array_len(reasons),
                             (unsigned long)report.count);
                    continue;
                }
                for (k = 0u; k < report.count; k++) {
                    const TamgaJson *want = tamga_json_array_at(reasons, k);

                    if (strcmp(tamga_hw_source_label(report.attempts[k].source),
                               hwv_str(want, "source")) != 0 ||
                        strcmp(tamga_hw_reason_label(report.attempts[k].reason),
                               hwv_str(want, "reason")) != 0) {
                        hwv_fail("detector.json", name, "attempt %lu is %s/%s, want %s/%s",
                                 (unsigned long)k, tamga_hw_source_label(report.attempts[k].source),
                                 tamga_hw_reason_label(report.attempts[k].reason),
                                 hwv_str(want, "source"), hwv_str(want, "reason"));
                    }
                }
                if (hwv_has(expect, "reason") &&
                    strstr(tamga_last_error_message(), hwv_str(expect, "reason")) == NULL) {
                    hwv_fail("detector.json", name, "the error does not carry the reason %s",
                             hwv_str(expect, "reason"));
                }
            } else {
                hwv_fail("detector.json", name, "unknown expectation %s", error);
            }
        }
    }
    printf("detector.json: %zu cases, %zu skipped\n", tamga_json_array_len(cases), skipped);
    tamga_json_free(root);
}

/* --- the Windows buffers ------------------------------------------------ */

TT_TEST(windows_buffer_parsers) {
    TamgaJson *root = hwv_load_json("windows-buffers.json");
    const TamgaJson *list;
    size_t i;

    TT_ASSERT_NOT_NULL(root);

    list = tamga_json_object_get(root, "storage_descriptors");
    TT_ASSERT(tamga_json_array_len(list) > 0u);
    for (i = 0u; i < tamga_json_array_len(list); i++) {
        const TamgaJson *c = tamga_json_array_at(list, i);
        const char *name = hwv_str(c, "name");
        size_t len = 0u;
        unsigned char *buffer = hwv_hex_member(c, "buffer_hex", &len);
        TamgaHwValue value;
        tamga_hw_reason reason;

        if (name == NULL || buffer == NULL) {
            hwv_fail("windows-buffers.json", (name != NULL) ? name : "?", "malformed vector");
            free(buffer);
            continue;
        }
        memset(&value, 0xA5, sizeof(value));
        reason = tamga_hw_storage_descriptor_serial(buffer, len, &value);
        hwv_check_result("windows-buffers.json", name, "descriptor", reason, &value,
                         tamga_json_object_get(c, "expect"));
        free(buffer);
    }
    printf("windows-buffers.json: %zu storage descriptors\n", tamga_json_array_len(list));

    list = tamga_json_object_get(root, "disk_extents");
    TT_ASSERT(tamga_json_array_len(list) > 0u);
    for (i = 0u; i < tamga_json_array_len(list); i++) {
        const TamgaJson *c = tamga_json_array_at(list, i);
        const char *name = hwv_str(c, "name");
        const TamgaJson *expect = tamga_json_object_get(c, "expect");
        size_t len = 0u;
        unsigned char *buffer = hwv_hex_member(c, "buffer_hex", &len);
        uint32_t disk = 0u;
        tamga_hw_reason reason;
        int64_t want = -1;

        if (name == NULL || buffer == NULL) {
            hwv_fail("windows-buffers.json", (name != NULL) ? name : "?", "malformed vector");
            free(buffer);
            continue;
        }
        reason = tamga_hw_disk_extents_lowest(buffer, len, &disk);
        if (tamga_json_as_int(tamga_json_object_get(expect, "disk_number"), &want)) {
            if (reason != TAMGA_HW_OK || (int64_t)disk != want) {
                hwv_fail("windows-buffers.json", name, "expected disk %lld, got reason %s disk %lu",
                         (long long)want,
                         (reason == TAMGA_HW_OK) ? "none" : tamga_hw_reason_label(reason),
                         (unsigned long)disk);
            }
        } else if (reason != TAMGA_HW_REASON_MISSING ||
                   strcmp(hwv_str(expect, "reason"), "missing") != 0) {
            hwv_fail("windows-buffers.json", name, "expected missing");
        }
        free(buffer);
    }
    printf("windows-buffers.json: %zu disk extents\n", tamga_json_array_len(list));

    list = tamga_json_object_get(root, "adapters");
    TT_ASSERT(tamga_json_array_len(list) > 0u);
    for (i = 0u; i < tamga_json_array_len(list); i++) {
        const TamgaJson *c = tamga_json_array_at(list, i);
        const char *name = hwv_str(c, "name");
        const TamgaJson *adapters = tamga_json_object_get(c, "adapters");
        TamgaHwAdapterPick pick;
        unsigned char *macs[64];
        size_t mac_count = 0u;
        TamgaHwValue value;
        tamga_hw_reason reason;
        size_t k;

        if (name == NULL || adapters == NULL || tamga_json_array_len(adapters) > 64u) {
            hwv_fail("windows-buffers.json", (name != NULL) ? name : "?", "malformed vector");
            continue;
        }
        tamga_hw_adapter_pick_init(&pick);
        for (k = 0u; k < tamga_json_array_len(adapters); k++) {
            const TamgaJson *a = tamga_json_array_at(adapters, k);
            int64_t if_type = 0;
            size_t mac_len = 0u;
            unsigned char *mac = hwv_hex_member(a, "physical_address_hex", &mac_len);

            macs[mac_count++] = mac;
            if (!tamga_json_as_int(tamga_json_object_get(a, "if_type"), &if_type)) {
                hwv_fail("windows-buffers.json", name, "malformed adapter vector");
            }
            tamga_hw_adapter_consider(&pick, hwv_str(a, "adapter_name"), (uint32_t)if_type, mac,
                                      mac_len);
        }
        memset(&value, 0xA5, sizeof(value));
        reason = tamga_hw_adapter_pick_finish(&pick, &value);
        hwv_check_result("windows-buffers.json", name, "adapters", reason, &value,
                         tamga_json_object_get(c, "expect"));
        for (k = 0u; k < mac_count; k++) {
            free(macs[k]);
        }
    }
    printf("windows-buffers.json: %zu adapter sets\n", tamga_json_array_len(list));
    tamga_json_free(root);
}

int main(void) {
    TT_RUN(smbios_table_walk);
    TT_RUN(smbios_through_the_raw_header_and_its_length_bound);
    TT_RUN(udev_text_to_a_disk_serial);
    TT_RUN(placeholder_verdicts);
    TT_RUN(normalisation_of_every_kind);
    TT_RUN(hash_vectors_and_invalid_namespaces);
    TT_RUN(activation_metadata_vectors);
    TT_RUN(detector_over_mocked_readers);
    TT_RUN(windows_buffer_parsers);
    return TT_SUMMARY();
}
