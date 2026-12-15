/*
 * The offline activation request (`tor1`): the shared vectors, the member order,
 * the free-text rules, and the limits the server enforces.
 */
#include "offline_test_util.h"

#include "crypto/sha256.h"
#include "offline/request.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/hex.h"

#define ACCOUNT "01936f3e-0000-7000-8000-00000000a001"
#define PRODUCT "01936f3e-0000-7000-8000-00000000d001"
#define LICENSE "01936f3e-0000-7000-8000-00000000b001"
#define MACHINE "01936f3e-0000-7000-8000-00000000c001"
#define NONCE "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA"

static TamgaOfflineRequestInputs basic_inputs(TamgaOfflineMachineInfo *machine) {
    TamgaOfflineRequestInputs in;

    memset(&in, 0, sizeof(in));
    tamga_offline_machine_info_init(machine);
    in.kind = TAMGA_OFFLINE_ACTIVATE;
    in.account_id = ACCOUNT;
    in.product_id = PRODUCT;
    in.fingerprint = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    in.scheme = "tamga-hw-v1";
    in.source = "smbios-system-uuid";
    in.machine = machine;
    in.nonce = NONCE;
    in.iat = 1796000000;
    in.sdk = "tamga-vector/1.0.0";
    return in;
}

/* The decoded payload of a request text, as the library writes it back. */
static char *decoded_payload(const char *text) {
    size_t len = 0u;
    unsigned char *raw;
    TamgaJson *json;
    char *out;

    if (strncmp(text, "tor1.", 5u) != 0) {
        return NULL;
    }
    raw = tamga_base64url_decode_alloc_why(text + 5, strlen(text) - 5u, &len, NULL);
    if (raw == NULL) {
        return NULL;
    }
    json = tamga_json_parse_unique((const char *)raw, len, NULL);
    tamga_free(raw);
    if (json == NULL) {
        return NULL;
    }
    out = tamga_json_write(json, NULL);
    tamga_json_free(json);
    return out;
}

static TamgaErrorCode encode(const TamgaOfflineRequestInputs *in, TamgaOfflineRequest **out) {
    return tamga_offline_request_encode(in, NULL, out);
}

/* Fills `machine` and `in` from a vector case's `inputs`. The strings live in
 * the vector's JSON tree. */
static void inputs_from_vector(const TamgaJson *src, TamgaOfflineMachineInfo *machine,
                               TamgaOfflineRequestInputs *in) {
    const TamgaJson *meta = tamga_json_object_get(src, "fingerprint_meta");
    const TamgaJson *m = tamga_json_object_get(src, "machine");
    const TamgaJson *license = tamga_json_object_get(src, "license_id");
    const TamgaJson *machine_id = tamga_json_object_get(src, "machine_id");
    const TamgaJson *source = tamga_json_object_get(meta, "source");
    int64_t number = 0;
    const char *kind = ot_str(src, "kind");

    memset(in, 0, sizeof(*in));
    tamga_offline_machine_info_init(machine);
    machine->name = ot_str(m, "name");
    machine->hostname = ot_str(m, "hostname");
    machine->platform = ot_str(m, "platform");
    if (tamga_json_as_int(tamga_json_object_get(m, "cores"), &number)) {
        machine->has_cores = true;
        machine->cores = number;
    }
    if (tamga_json_as_int(tamga_json_object_get(m, "memory"), &number)) {
        machine->has_memory = true;
        machine->memory = number;
    }
    if (tamga_json_as_int(tamga_json_object_get(m, "disk"), &number)) {
        machine->has_disk = true;
        machine->disk = number;
    }
    in->kind =
        strcmp(kind, "renew") == 0
            ? TAMGA_OFFLINE_RENEW
            : (strcmp(kind, "deactivate") == 0 ? TAMGA_OFFLINE_DEACTIVATE : TAMGA_OFFLINE_ACTIVATE);
    in->account_id = ot_str(src, "account_id");
    in->product_id = ot_str(src, "product_id");
    in->license_id = tamga_json_is_null(license) ? NULL : tamga_json_as_string(license, NULL);
    in->machine_id = tamga_json_is_null(machine_id) ? NULL : tamga_json_as_string(machine_id, NULL);
    in->fingerprint = ot_str(src, "fingerprint");
    in->scheme = ot_str(meta, "scheme");
    in->source = (source == NULL) ? NULL : tamga_json_as_string(source, NULL);
    in->machine = machine;
    in->nonce = ot_str(src, "nonce");
    if (tamga_json_as_int(tamga_json_object_get(src, "iat"), &number)) {
        in->iat = number;
    }
    in->sdk = ot_str(src, "sdk");
}

TT_TEST(the_request_vector_file_is_the_committed_one) {
    size_t len = 0u;
    char *text = ot_read_fixture("offline/offline-request-v1.json", &len);
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char hex[(2u * TAMGA_SHA256_DIGEST_LEN) + 1u];

    TT_ASSERT_NOT_NULL(text);
    if (text == NULL) {
        return;
    }
    tamga_sha256(text, len, digest);
    tamga_hex_encode(digest, sizeof(digest), hex);
    /* PROVENANCE.md records the same value. */
    TT_ASSERT_EQ_STR(hex, "94b914ee513ed6fb1640b34ddeaf907e1323cbfbcddf3898b846892807b4315f");
    free(text);
}

TT_TEST(every_valid_vector_builds_the_same_request) {
    TamgaJson *doc = ot_load_json("offline/offline-request-v1.json");
    const TamgaJson *cases;
    size_t i;
    size_t built = 0u;
    size_t exact = 0u;

    TT_ASSERT_NOT_NULL(doc);
    if (doc == NULL) {
        return;
    }
    cases = tamga_json_object_get(doc, "cases");
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = ot_str(c, "name");
        const TamgaJson *src = tamga_json_object_get(c, "inputs");
        TamgaOfflineMachineInfo machine;
        TamgaOfflineRequestInputs in;
        TamgaOfflineRequest *req = NULL;

        if (src == NULL) {
            continue;
        }
        inputs_from_vector(src, &machine, &in);
        if (tamga_offline_request_encode(&in, NULL, &req) != TAMGA_OK) {
            (void)fprintf(stderr, "case %s did not build: %s\n", name, tamga_last_error_message());
            TT_ASSERT(false);
            continue;
        }
        built++;
        if (tamga_json_bool_or(tamga_json_object_get(c, "build_exact"), false)) {
            /* A13: byte for byte the text the independent builder wrote. */
            TT_ASSERT_EQ_STR(req->text, ot_str(c, "text"));
            TT_ASSERT_EQ_STR(req->digest, ot_str(c, "digest"));
            exact++;
        } else {
            const TamgaJson *want = tamga_json_object_get(c, "decoded");
            char *expected = tamga_json_write(want != NULL ? want : src, NULL);
            char *actual = decoded_payload(req->text);

            TT_ASSERT_NOT_NULL(expected);
            TT_ASSERT_NOT_NULL(actual);
            if (expected != NULL && actual != NULL) {
                TT_ASSERT_EQ_STR(actual, expected);
            }
            tamga_free(expected);
            tamga_free(actual);
        }
        tamga_offline_request_free(req);
    }
    TT_ASSERT_EQ_SIZE(built, 14u);
    TT_ASSERT_EQ_SIZE(exact, 10u);
    tamga_json_free(doc);
}

TT_TEST(members_are_in_contract_order_and_unset_ones_are_omitted) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char *payload;

    in.scheme = "custom";
    in.source = NULL;
    in.fingerprint = "a";
    machine.platform = "linux";
    machine.has_cores = true;
    machine.cores = 4;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    payload = decoded_payload(req->text);
    TT_ASSERT_NOT_NULL(payload);
    TT_ASSERT_EQ_STR(payload,
                     "{\"v\":1,\"kind\":\"activate\",\"account_id\":\"" ACCOUNT "\","
                     "\"product_id\":\"" PRODUCT "\",\"license_id\":null,\"machine_id\":null,"
                     "\"fingerprint\":\"a\",\"fingerprint_meta\":{\"scheme\":\"custom\"},"
                     "\"machine\":{\"platform\":\"linux\",\"cores\":4},\"nonce\":\"" NONCE "\","
                     "\"iat\":1796000000,\"sdk\":\"tamga-vector/1.0.0\"}");
    tamga_free(payload);
    tamga_offline_request_free(req);
}

TT_TEST(a_renewal_names_its_licence_and_machine) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char *payload;

    in.kind = TAMGA_OFFLINE_RENEW;
    in.license_id = "01936F3E-0000-7000-8000-00000000B001";
    in.machine_id = MACHINE;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    payload = decoded_payload(req->text);
    TT_ASSERT_NOT_NULL(payload);
    TT_ASSERT_NOT_NULL(strstr(payload, "\"kind\":\"renew\""));
    TT_ASSERT_NOT_NULL(strstr(payload, "\"license_id\":\"" LICENSE "\""));
    TT_ASSERT_NOT_NULL(strstr(payload, "\"machine_id\":\"" MACHINE "\""));
    tamga_free(payload);
    tamga_offline_request_free(req);
}

TT_TEST(digest_file_name_file_bytes_and_url) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    TamgaOfflineRequest *with_url = NULL;
    TamgaOfflineRequest *slash = NULL;
    char expected_url[2048];

    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    TT_ASSERT_NULL(req->url);
    TT_ASSERT_EQ_SIZE(strlen(req->digest), 64u);
    /* sha256("ffff...f" x64) starts 4c8e75a1? -- pinned by the vector test; here the
     * shape: lower-case hex only. */
    {
        size_t i;
        for (i = 0u; i < 64u; i++) {
            char c = req->digest[i];
            TT_ASSERT((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        }
    }
    /* First four bytes of SHA-256 of the fingerprint text. */
    TT_ASSERT_EQ_SIZE(strlen(req->file_name), strlen("tamga-activate-xxxxxxxx.req"));
    TT_ASSERT_EQ_MEM(req->file_name, "tamga-activate-", 15u);
    TT_ASSERT_EQ_STR(req->file_name + 23, ".req");
    TT_ASSERT_EQ_SIZE(req->text_len, strlen(req->text));
    TT_ASSERT_EQ_MEM(req->file_bytes, req->text, req->text_len);
    TT_ASSERT_EQ_INT(req->file_bytes[req->text_len], '\n');

    TT_ASSERT_EQ_INT(tamga_offline_request_encode(&in, "https://offline.example.test", &with_url),
                     TAMGA_OK);
    (void)snprintf(expected_url, sizeof(expected_url),
                   "https://offline.example.test/" ACCOUNT "/activate#r=%s", with_url->text);
    TT_ASSERT_NOT_NULL(with_url->url);
    TT_ASSERT_EQ_STR(with_url->url, expected_url);
    TT_ASSERT_EQ_INT(tamga_offline_request_encode(&in, "https://offline.example.test///", &slash),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(slash->url, expected_url);

    tamga_offline_request_free(req);
    tamga_offline_request_free(with_url);
    tamga_offline_request_free(slash);
}

TT_TEST(the_file_name_carries_the_kind_and_the_first_eight_hex_of_the_fingerprint_hash) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;

    /* sha256("a") = ca978112ca1bbdca... */
    in.fingerprint = "a";
    in.kind = TAMGA_OFFLINE_DEACTIVATE;
    in.license_id = LICENSE;
    in.machine_id = MACHINE;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    TT_ASSERT_EQ_STR(req->file_name, "tamga-deactivate-ca978112.req");
    tamga_offline_request_free(req);
}

TT_TEST(the_public_accessors_read_the_request) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    size_t len = 0u;
    const unsigned char *bytes;

    TT_ASSERT_EQ_INT(tamga_offline_request_encode(&in, "https://x.example.test", &req), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_request_kind(req), TAMGA_OFFLINE_ACTIVATE);
    TT_ASSERT_EQ_STR(tamga_offline_request_text(req), req->text);
    TT_ASSERT_EQ_STR(tamga_offline_request_file_name(req), req->file_name);
    TT_ASSERT_EQ_STR(tamga_offline_request_url(req), req->url);
    TT_ASSERT_EQ_STR(tamga_offline_request_nonce(req), NONCE);
    TT_ASSERT_EQ_STR(tamga_offline_request_digest(req), req->digest);
    bytes = tamga_offline_request_file_bytes(req, &len);
    TT_ASSERT_EQ_SIZE(len, req->text_len + 1u);
    TT_ASSERT_EQ_MEM(bytes, req->file_bytes, len);
    TT_ASSERT_NULL(tamga_offline_request_text(NULL));
    TT_ASSERT_NULL(tamga_offline_request_file_bytes(NULL, &len));
    TT_ASSERT_EQ_SIZE(len, 0u);
    tamga_offline_request_free(req);
    tamga_offline_request_free(NULL);
}

TT_TEST(wrap_derives_the_same_companions_from_a_stored_text) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *built = NULL;
    TamgaOfflineRequest *wrapped = NULL;

    TT_ASSERT_EQ_INT(tamga_offline_request_encode(&in, "https://x.example.test", &built), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_request_wrap(built->kind, built->text, built->nonce, ACCOUNT,
                                                in.fingerprint, "https://x.example.test", &wrapped),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(wrapped->text, built->text);
    TT_ASSERT_EQ_STR(wrapped->digest, built->digest);
    TT_ASSERT_EQ_STR(wrapped->file_name, built->file_name);
    TT_ASSERT_EQ_STR(wrapped->url, built->url);
    TT_ASSERT_EQ_STR(wrapped->nonce, built->nonce);
    tamga_offline_request_free(built);
    tamga_offline_request_free(wrapped);
}

static bool rejected(const TamgaOfflineRequestInputs *in) {
    TamgaOfflineRequest *req = NULL;
    TamgaErrorCode code = encode(in, &req);

    if (code == TAMGA_OK) {
        tamga_offline_request_free(req);
        return false;
    }
    return code == TAMGA_ERR_OFFLINE_CONFIG_INVALID && req == NULL;
}

TT_TEST(the_fingerprint_has_only_the_length_rule) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char big[260];
    char two_byte[260];
    size_t i;

    in.fingerprint = "fp \t\xE2\x80\x8B\xE2\x80\xAE \xC3\xA9";
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);

    memset(big, 'x', 255u);
    big[255] = '\0';
    in.fingerprint = big;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    big[255] = 'x';
    big[256] = '\0';
    TT_ASSERT(rejected(&in));

    /* 127 two-byte characters and one ASCII byte: exactly 255 bytes. */
    for (i = 0u; i < 127u; i++) {
        two_byte[2u * i] = '\xC3';
        two_byte[(2u * i) + 1u] = '\xA9';
    }
    two_byte[254] = 'a';
    two_byte[255] = '\0';
    in.fingerprint = two_byte;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    two_byte[254] = '\xC3';
    two_byte[255] = '\xA9';
    two_byte[256] = '\0';
    TT_ASSERT(rejected(&in));

    in.fingerprint = "";
    TT_ASSERT(rejected(&in));
    in.fingerprint = NULL;
    TT_ASSERT(rejected(&in));
    /* Not UTF-8: refused rather than sent as invalid JSON. */
    in.fingerprint = "abc\xFF";
    TT_ASSERT(rejected(&in));
}

TT_TEST(the_sdk_identifier_is_name_slash_version_of_ordinary_text) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char sdk[80];
    static const char *const BAD[] = {"tamga-c",   "tamga-c/",
                                      "/1.0.0",    " /1",
                                      "tamga-c/ ", "tamga/\xC2\xA0\xE3\x80\x80",
                                      "",          "a/\xEF\xBB\xBF",
                                      "a\n/1",     "a/1\xE2\x80\xAE"};
    size_t i;

    in.sdk = "tamga-c/1.9.0";
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    for (i = 0u; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
        in.sdk = BAD[i];
        TT_ASSERT(rejected(&in));
    }
    in.sdk = NULL;
    TT_ASSERT(rejected(&in));
    memset(sdk, 'a', 64u);
    sdk[1] = '/';
    sdk[64] = '\0';
    in.sdk = sdk;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    sdk[64] = 'a';
    sdk[65] = '\0';
    TT_ASSERT(rejected(&in));
}

TT_TEST(machine_text_rejects_control_format_and_separator_characters) {
    static const char *const BAD[] = {
        "a\x01"
        "b",
        "a\nb",
        "a\x7f"
        "b",
        "a\xC2\x85"
        "b", /* U+0085, Cc */
        "a\xE2\x80\x8B"
        "b", /* zero-width space, Cf */
        "a\xE2\x80\xAE"
        "b", /* right-to-left override, Cf */
        "a\xC2\xAD"
        "b", /* soft hyphen, Cf */
        "\xEF\xBB\xBF"
        "a", /* byte order mark, Cf */
        "a\xE2\x80\xA8"
        "b", /* line separator, Zl */
        "a\xE2\x80\xA9"
        "b", /* paragraph separator, Zp */
        "   ",
        "\xC2\xA0\xC2\xA0", /* no-break spaces only */
        "\xE3\x80\x80",     /* ideographic space only */
        "",
        "a\xC0\x80",         /* overlong NUL */
        "a\xED\xA0\x80",     /* a surrogate */
        "a\xF4\x90\x80\x80", /* above U+10FFFF */
        "a\x80",             /* stray continuation byte */
        "a\xE2\x80",         /* truncated sequence */
    };
    size_t field;
    size_t i;

    for (field = 0u; field < 3u; field++) {
        for (i = 0u; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
            TamgaOfflineMachineInfo machine;
            TamgaOfflineRequestInputs in = basic_inputs(&machine);

            if (field == 0u) {
                machine.name = BAD[i];
            } else if (field == 1u) {
                machine.hostname = BAD[i];
            } else {
                machine.platform = BAD[i];
            }
            TT_ASSERT(rejected(&in));
        }
    }
}

TT_TEST(machine_text_accepts_ordinary_unicode_and_the_byte_limit) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char text[260];

    machine.name = "Z\xC3\xBCrich-\xE6\x9D\xB1\xE4\xBA\xAC \xF0\x9F\x96\xA5";
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    memset(text, 'h', 255u);
    text[255] = '\0';
    machine.hostname = text;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
    text[255] = 'h';
    text[256] = '\0';
    TT_ASSERT(rejected(&in));
}

TT_TEST(machine_numbers_must_fit_and_not_be_negative) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;

    machine.has_cores = true;
    machine.cores = 2147483647;
    machine.has_memory = true;
    machine.memory = INT64_MAX;
    machine.has_disk = true;
    machine.disk = 0;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);

    machine.cores = 2147483648LL;
    TT_ASSERT(rejected(&in));
    machine.cores = -1;
    TT_ASSERT(rejected(&in));
    machine.cores = 1;
    machine.memory = -1;
    TT_ASSERT(rejected(&in));
    machine.memory = 1;
    machine.disk = -1;
    TT_ASSERT(rejected(&in));
    /* A negative number nobody set is not an error. */
    machine.disk = -1;
    machine.has_disk = false;
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
}

TT_TEST(machine_info_must_say_how_large_it_is) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;

    /* CC-L2: a struct that was never initialised is read as garbage otherwise. */
    machine.struct_size = 0u;
    TT_ASSERT(rejected(&in));
    machine.struct_size = sizeof(machine) - 1u;
    TT_ASSERT(rejected(&in));
    machine.struct_size = sizeof(machine);
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    tamga_offline_request_free(req);
}

TT_TEST(the_fingerprint_descriptor_is_checked_like_machine_text) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    char label[80];

    in.scheme = "";
    TT_ASSERT(rejected(&in));
    in.scheme = NULL;
    TT_ASSERT(rejected(&in));
    in.scheme = "a\xE2\x80\x8B";
    TT_ASSERT(rejected(&in));
    in.scheme = "tamga-hw-v1";
    in.source = "";
    TT_ASSERT(rejected(&in));
    in.source = "a\nb";
    TT_ASSERT(rejected(&in));
    memset(label, 's', 65u);
    label[65] = '\0';
    in.source = label;
    TT_ASSERT(rejected(&in));
    in.source = NULL;
    in.scheme = label;
    TT_ASSERT(rejected(&in));
}

TT_TEST(identifiers_must_be_uuids_in_any_accepted_spelling) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char *payload;

    in.account_id = "not-a-uuid";
    TT_ASSERT(rejected(&in));
    in.account_id = NULL;
    TT_ASSERT(rejected(&in));
    in.account_id = ACCOUNT;
    in.product_id = "";
    TT_ASSERT(rejected(&in));
    in.product_id = PRODUCT;
    in.license_id = "nope";
    TT_ASSERT(rejected(&in));
    in.license_id = NULL;
    in.machine_id = "nope";
    TT_ASSERT(rejected(&in));
    in.machine_id = NULL;
    /* The simple form is accepted and written hyphenated. */
    in.account_id = "01936f3e000070008000"
                    "00000000a001";
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    payload = decoded_payload(req->text);
    TT_ASSERT_NOT_NULL(payload);
    TT_ASSERT_NOT_NULL(strstr(payload, "\"account_id\":\"" ACCOUNT "\""));
    tamga_free(payload);
    tamga_offline_request_free(req);
}

TT_TEST(the_nonce_must_be_the_canonical_43_characters) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);

    in.nonce = NULL;
    TT_ASSERT(rejected(&in));
    in.nonce = "short";
    TT_ASSERT(rejected(&in));
    in.nonce = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWB"; /* non-zero trailing bits */
    TT_ASSERT(rejected(&in));
    in.nonce = "lYP3uVvmU9al0yT9aa/yUaYwokQp+qQKaDE1QcxuiWA"; /* standard alphabet */
    TT_ASSERT(rejected(&in));
}

TT_TEST(a_request_longer_than_1536_bytes_is_refused) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);
    TamgaOfflineRequest *req = NULL;
    char name[256];
    char host[256];
    char fingerprint[256];

    memset(name, 'n', 255u);
    name[255] = '\0';
    memset(host, 'h', 255u);
    host[255] = '\0';
    memset(fingerprint, 'f', 64u);
    fingerprint[64] = '\0';
    machine.name = name;
    machine.hostname = host;
    in.fingerprint = fingerprint;
    /* About 900 bytes of JSON so far: under the limit. */
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_OK);
    TT_ASSERT(req->text_len <= TAMGA_OFFLINE_MAX_REQUEST_BYTES);
    tamga_offline_request_free(req);
    machine.platform = host;
    /* A47: the size cap has its own client-side name; the server's
     * OFFLINE_REQUEST_INVALID is never produced locally. */
    TT_ASSERT_EQ_INT(encode(&in, &req), TAMGA_ERR_OFFLINE_REQUEST_TOO_LARGE);
    TT_ASSERT_NULL(req);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "1536"));
}

TT_TEST(errors_name_the_member_and_never_echo_a_value) {
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequestInputs in = basic_inputs(&machine);

    in.fingerprint = "super-secret-fingerprint\n\x01";
    machine.name = "secret-name\x01";
    TT_ASSERT(rejected(&in));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "secret"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "machine"));
}

TT_TEST(nonces_are_32_random_bytes_and_distinct) {
    char a[TAMGA_OFFLINE_NONCE_LEN + 1u];
    char b[TAMGA_OFFLINE_NONCE_LEN + 1u];

    TT_ASSERT_EQ_INT(tamga_offline_new_nonce(a), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_new_nonce(b), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(strlen(a), TAMGA_OFFLINE_NONCE_LEN);
    TT_ASSERT(strcmp(a, b) != 0);
    TT_ASSERT(tamga_offline_nonce_is_canonical(a, strlen(a)));
    TT_ASSERT(tamga_offline_nonce_is_canonical(b, strlen(b)));
    TT_ASSERT_FALSE(tamga_offline_nonce_is_canonical(a, strlen(a) - 1u));
    TT_ASSERT_FALSE(tamga_offline_nonce_is_canonical(NULL, 0u));
}

TT_TEST(kind_names_are_the_wire_spellings) {
    TT_ASSERT_EQ_STR(tamga_offline_kind_name(TAMGA_OFFLINE_ACTIVATE), "activate");
    TT_ASSERT_EQ_STR(tamga_offline_kind_name(TAMGA_OFFLINE_RENEW), "renew");
    TT_ASSERT_EQ_STR(tamga_offline_kind_name(TAMGA_OFFLINE_DEACTIVATE), "deactivate");
    TT_ASSERT_NULL(tamga_offline_kind_name((TamgaOfflineKind)7));
}

/* Every code point the Unicode 16 database files under Cf, plus Cc, Zl and Zp,
 * and nothing else, is refused in free text. */
static bool reference_forbidden(unsigned long cp) {
    static const unsigned long CF[][2] = {
        {0x00AD, 0x00AD},   {0x0600, 0x0605},   {0x061C, 0x061C},   {0x06DD, 0x06DD},
        {0x070F, 0x070F},   {0x0890, 0x0891},   {0x08E2, 0x08E2},   {0x180E, 0x180E},
        {0x200B, 0x200F},   {0x202A, 0x202E},   {0x2060, 0x2064},   {0x2066, 0x206F},
        {0xFEFF, 0xFEFF},   {0xFFF9, 0xFFFB},   {0x110BD, 0x110BD}, {0x110CD, 0x110CD},
        {0x13430, 0x1343F}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A}, {0xE0001, 0xE0001},
        {0xE0020, 0xE007F},
    };
    size_t i;

    if (cp < 0x20u || (cp >= 0x7Fu && cp <= 0x9Fu) || cp == 0x2028u || cp == 0x2029u) {
        return true;
    }
    for (i = 0u; i < sizeof(CF) / sizeof(CF[0]); i++) {
        if (cp >= CF[i][0] && cp <= CF[i][1]) {
            return true;
        }
    }
    return false;
}

static size_t utf8_encode(unsigned long cp, char out[5]) {
    if (cp < 0x80u) {
        out[0] = (char)cp;
        out[1] = '\0';
        return 1u;
    }
    if (cp < 0x800u) {
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        out[2] = '\0';
        return 2u;
    }
    if (cp < 0x10000u) {
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        out[3] = '\0';
        return 3u;
    }
    out[0] = (char)(0xF0u | (cp >> 18));
    out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = (char)(0x80u | (cp & 0x3Fu));
    out[4] = '\0';
    return 4u;
}

TT_TEST(the_forbidden_characters_match_the_reference_categories_for_every_code_point) {
    unsigned long cp;
    size_t mismatches = 0u;

    for (cp = 1u; cp <= 0x10FFFFu; cp++) {
        char text[8];
        char one[5];
        bool accepted;

        if (cp >= 0xD800u && cp <= 0xDFFFu) {
            continue;
        }
        (void)utf8_encode(cp, one);
        /* Padded with ordinary text so a lone space or no-break space is not
         * judged by the whitespace-only rule. */
        (void)snprintf(text, sizeof(text), "a%sb", one);
        accepted = tamga_offline_text_is_acceptable(text, 255u);
        if (accepted == reference_forbidden(cp)) {
            mismatches++;
        }
    }
    TT_ASSERT_EQ_SIZE(mismatches, 0u);
}

TT_TEST(whitespace_only_text_is_refused_but_text_with_a_letter_is_not) {
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable(" ", 255u));
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable("\xE2\x80\x80\xE2\x80\x8A", 255u));
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable("\xE1\x9A\x80", 255u)); /* ogham space */
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable("\xE2\x80\xAF\xE2\x81\x9F", 255u));
    TT_ASSERT(tamga_offline_text_is_acceptable(" a ", 255u));
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable(NULL, 255u));
    TT_ASSERT_FALSE(tamga_offline_text_is_acceptable("abc", 2u));
    TT_ASSERT(tamga_offline_text_is_acceptable("abc", 3u));
}

int main(void) {
    TT_RUN(the_request_vector_file_is_the_committed_one);
    TT_RUN(every_valid_vector_builds_the_same_request);
    TT_RUN(members_are_in_contract_order_and_unset_ones_are_omitted);
    TT_RUN(a_renewal_names_its_licence_and_machine);
    TT_RUN(digest_file_name_file_bytes_and_url);
    TT_RUN(the_file_name_carries_the_kind_and_the_first_eight_hex_of_the_fingerprint_hash);
    TT_RUN(the_public_accessors_read_the_request);
    TT_RUN(wrap_derives_the_same_companions_from_a_stored_text);
    TT_RUN(the_fingerprint_has_only_the_length_rule);
    TT_RUN(the_sdk_identifier_is_name_slash_version_of_ordinary_text);
    TT_RUN(machine_text_rejects_control_format_and_separator_characters);
    TT_RUN(machine_text_accepts_ordinary_unicode_and_the_byte_limit);
    TT_RUN(machine_numbers_must_fit_and_not_be_negative);
    TT_RUN(machine_info_must_say_how_large_it_is);
    TT_RUN(the_fingerprint_descriptor_is_checked_like_machine_text);
    TT_RUN(identifiers_must_be_uuids_in_any_accepted_spelling);
    TT_RUN(the_nonce_must_be_the_canonical_43_characters);
    TT_RUN(a_request_longer_than_1536_bytes_is_refused);
    TT_RUN(errors_name_the_member_and_never_echo_a_value);
    TT_RUN(nonces_are_32_random_bytes_and_distinct);
    TT_RUN(kind_names_are_the_wire_spellings);
    TT_RUN(the_forbidden_characters_match_the_reference_categories_for_every_code_point);
    TT_RUN(whitespace_only_text_is_refused_but_text_with_a_letter_is_not);
    return TT_SUMMARY();
}
