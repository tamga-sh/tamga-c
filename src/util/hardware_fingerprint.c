#include <stdio.h>
#include <string.h>

#include "checkout/verify_options.h"
#include "crypto/ct.h"
#include "crypto/sha256.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/fingerprint.h"
#include "util/hex.h"
#include "util/hw_internal.h"

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

/* CMake sets this from the TAMGA_HARDWARE_FINGERPRINT option. Built outside
 * CMake the feature is on, which is what the option defaults to. */
#ifndef TAMGA_HW_ENABLED
#define TAMGA_HW_ENABLED 1
#endif

#define TAMGA_HW_SCHEME "tamga-hw-v1"

/* --- the platform, decided once at compile time ------------------------- */

#if defined(_WIN32)
#define TAMGA_HW_PLATFORM_WINDOWS 1
#elif defined(__APPLE__) && defined(TARGET_OS_OSX) && TARGET_OS_OSX
#define TAMGA_HW_PLATFORM_MACOS 1
#elif defined(__linux__) && !defined(__ANDROID__)
#define TAMGA_HW_PLATFORM_LINUX 1
#endif

/* Contract 3.2. Only the readers differ between "enabled" and not: with the
 * feature compiled out the order is still the platform's, and every source then
 * reports not-on-this-platform, which says why nothing was found. */
#if defined(TAMGA_HW_PLATFORM_WINDOWS)
static const tamga_hw_source TAMGA_HW_DEFAULT_ORDER[] = {
    TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, TAMGA_HW_SOURCE_SMBIOS_SERIAL,
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL,   TAMGA_HW_SOURCE_PERMANENT_MAC,
    TAMGA_HW_SOURCE_OS_MACHINE_ID,
};
#elif defined(TAMGA_HW_PLATFORM_MACOS)
static const tamga_hw_source TAMGA_HW_DEFAULT_ORDER[] = {
    TAMGA_HW_SOURCE_PLATFORM_UUID,
    TAMGA_HW_SOURCE_SMBIOS_SERIAL,
    TAMGA_HW_SOURCE_OS_MACHINE_ID,
};
#elif defined(TAMGA_HW_PLATFORM_LINUX)
static const tamga_hw_source TAMGA_HW_DEFAULT_ORDER[] = {
    TAMGA_HW_SOURCE_BOOT_DISK_SERIAL,
    TAMGA_HW_SOURCE_PERMANENT_MAC,
    TAMGA_HW_SOURCE_OS_MACHINE_ID,
};
#elif defined(__ANDROID__) || (defined(__APPLE__) && defined(TARGET_OS_IOS) && TARGET_OS_IOS)
/* iOS and Android: the only source in the contract is the OS-install id, which
 * this library has no reader for, so with the opt-in it is tried and reports
 * not-on-this-platform. */
static const tamga_hw_source TAMGA_HW_DEFAULT_ORDER[] = {TAMGA_HW_SOURCE_OS_MACHINE_ID};
#else
/* Browsers and anything else: no source exists, so nothing is tried and the
 * attempts list is empty (contract 3.2). The entry only keeps the array
 * non-empty. */
static const tamga_hw_source TAMGA_HW_DEFAULT_ORDER[] = {TAMGA_HW_SOURCE_OS_MACHINE_ID};
#define TAMGA_HW_NO_DEFAULT_SOURCES 1
#endif

static tamga_hw_reason tamga_hw_platform_read(void *ctx, tamga_hw_source source,
                                              TamgaHwValue *out) {
    (void)ctx;
#if TAMGA_HW_ENABLED && defined(TAMGA_HW_PLATFORM_WINDOWS)
    return tamga_hw_windows_read(source, out);
#elif TAMGA_HW_ENABLED && defined(TAMGA_HW_PLATFORM_MACOS)
    return tamga_hw_macos_read(source, out);
#elif TAMGA_HW_ENABLED && defined(TAMGA_HW_PLATFORM_LINUX)
    return tamga_hw_linux_read("", source, out);
#else
    (void)source;
    (void)out;
    return TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM;
#endif
}

/* --- labels ------------------------------------------------------------- */

const char *tamga_hw_source_label(tamga_hw_source source) {
    switch (source) {
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
        return "smbios-system-uuid";
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
        return "smbios-serial";
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
        return "platform-uuid";
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
        return "boot-disk-serial";
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
        return "permanent-mac";
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
        return "os-machine-id";
    default:
        return NULL;
    }
}

bool tamga_hw_source_from_label(const char *label, tamga_hw_source *out) {
    static const tamga_hw_source KNOWN[] = {
        TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID, TAMGA_HW_SOURCE_SMBIOS_SERIAL,
        TAMGA_HW_SOURCE_PLATFORM_UUID,      TAMGA_HW_SOURCE_BOOT_DISK_SERIAL,
        TAMGA_HW_SOURCE_PERMANENT_MAC,      TAMGA_HW_SOURCE_OS_MACHINE_ID,
    };
    size_t i;

    if (label == NULL || out == NULL) {
        return false;
    }
    for (i = 0u; i < sizeof(KNOWN) / sizeof(KNOWN[0]); i++) {
        if (strcmp(label, tamga_hw_source_label(KNOWN[i])) == 0) {
            *out = KNOWN[i];
            return true;
        }
    }
    return false;
}

tamga_hw_strength tamga_hw_source_strength(tamga_hw_source source) {
    switch (source) {
    case TAMGA_HW_SOURCE_PERMANENT_MAC:
        return TAMGA_HW_STRENGTH_HARDWARE_WEAK;
    case TAMGA_HW_SOURCE_OS_MACHINE_ID:
        return TAMGA_HW_STRENGTH_OS_INSTALL;
    case TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID:
    case TAMGA_HW_SOURCE_SMBIOS_SERIAL:
    case TAMGA_HW_SOURCE_PLATFORM_UUID:
    case TAMGA_HW_SOURCE_BOOT_DISK_SERIAL:
    default:
        return TAMGA_HW_STRENGTH_HARDWARE;
    }
}

const char *tamga_hw_strength_label(tamga_hw_strength strength) {
    switch (strength) {
    case TAMGA_HW_STRENGTH_HARDWARE:
        return "hardware";
    case TAMGA_HW_STRENGTH_HARDWARE_WEAK:
        return "hardware-weak";
    case TAMGA_HW_STRENGTH_OS_INSTALL:
        return "os-install";
    default:
        return NULL;
    }
}

const char *tamga_hw_reason_label(tamga_hw_reason reason) {
    switch (reason) {
    case TAMGA_HW_REASON_NOT_ON_THIS_PLATFORM:
        return "not-on-this-platform";
    case TAMGA_HW_REASON_PERMISSION_DENIED:
        return "permission-denied";
    case TAMGA_HW_REASON_MISSING:
        return "missing";
    case TAMGA_HW_REASON_PLACEHOLDER:
        return "placeholder";
    case TAMGA_HW_REASON_IO_ERROR:
        return "io-error";
    case TAMGA_HW_REASON_NONE:
    default:
        return NULL;
    }
}

static bool tamga_hw_source_is_known(tamga_hw_source source) {
    return tamga_hw_source_label(source) != NULL;
}

/* --- redacted formatting ------------------------------------------------ */

/* Appends `text` to buf[*used..cap), always leaving a NUL. Truncates rather
 * than failing: this only ever formats labels. */
static void tamga_hw_append(char *buf, size_t cap, size_t *used, const char *text) {
    size_t room;
    size_t n;

    if (*used + 1u >= cap) {
        return;
    }
    room = cap - 1u - *used;
    n = strlen(text);
    if (n > room) {
        n = room;
    }
    memcpy(buf + *used, text, n);
    *used += n;
    buf[*used] = '\0';
}

size_t tamga_hw_fingerprint_describe(const tamga_hw_fingerprint *fingerprint, char *buf,
                                     size_t cap) {
    size_t used = 0u;
    const char *source;
    const char *strength;

    if (buf == NULL || cap == 0u) {
        return 0u;
    }
    buf[0] = '\0';
    if (fingerprint == NULL) {
        return 0u;
    }
    source = tamga_hw_source_label(fingerprint->source);
    strength = tamga_hw_strength_label(fingerprint->strength);
    tamga_hw_append(buf, cap, &used, "source=");
    tamga_hw_append(buf, cap, &used, (source != NULL) ? source : "unknown");
    tamga_hw_append(buf, cap, &used, " strength=");
    tamga_hw_append(buf, cap, &used, (strength != NULL) ? strength : "unknown");
    return used;
}

size_t tamga_hw_report_describe(const tamga_hw_report *report, char *buf, size_t cap) {
    size_t used = 0u;
    size_t i;

    if (buf == NULL || cap == 0u) {
        return 0u;
    }
    buf[0] = '\0';
    if (report == NULL) {
        return 0u;
    }
    for (i = 0u; i < report->count && i < TAMGA_HW_MAX_SOURCES; i++) {
        const char *source = tamga_hw_source_label(report->attempts[i].source);
        const char *reason = tamga_hw_reason_label(report->attempts[i].reason);

        if (i > 0u) {
            tamga_hw_append(buf, cap, &used, "; ");
        }
        tamga_hw_append(buf, cap, &used, (source != NULL) ? source : "unknown");
        tamga_hw_append(buf, cap, &used, ": ");
        tamga_hw_append(buf, cap, &used, (reason != NULL) ? reason : "unknown");
        if (report->attempts[i].os_error != 0) {
            char number[32];

            (void)snprintf(number, sizeof(number), " (os error %d)", report->attempts[i].os_error);
            tamga_hw_append(buf, cap, &used, number);
        }
    }
    return used;
}

/* --- namespace ---------------------------------------------------------- */

bool tamga_hw_namespace_is_valid(const char *ns) {
    size_t i;

    if (ns == NULL || strlen(ns) != 36u) {
        return false;
    }
    for (i = 0u; i < 36u; i++) {
        char c = ns[i];
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (c != '-') {
                return false;
            }
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

/* --- hashing ------------------------------------------------------------ */

void tamga_hw_value_wipe(TamgaHwValue *value) {
    if (value->text != NULL) {
        tamga_secure_free(value->text, value->len + 1u);
    }
    memset(value, 0, sizeof(*value));
}

bool tamga_hw_value_set(TamgaHwValue *out, const char *text, size_t len) {
    memset(out, 0, sizeof(*out));
    out->text = (char *)tamga_malloc(len + 1u);
    if (out->text == NULL) {
        return false;
    }
    if (len > 0u) {
        memcpy(out->text, text, len);
    }
    out->text[len] = '\0';
    out->len = len;
    return true;
}

/*
 * fingerprint = compute([("scheme", ...), ("ns", ...), ("source", ...),
 *                        ("value", ...)])
 *
 * The public tamga_fingerprint_compute() would do, but it frees the canonical
 * string -- which contains the raw value -- without wiping it. This is the same
 * canonicalisation and the same hash with the wipe added.
 */
static TamgaErrorCode tamga_hw_hash(const char *ns, const char *label, const char *value,
                                    char out[TAMGA_FINGERPRINT_SIZE]) {
    const char *const labels[] = {"scheme", "ns", "source", "value"};
    const char *const values[] = {TAMGA_HW_SCHEME, ns, label, value};
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char *canonical = NULL;
    size_t canonical_len;
    TamgaErrorCode status;

    status = tamga_fingerprint_build_canonical(labels, values, 4u, &canonical);
    if (status != TAMGA_OK) {
        return status;
    }
    canonical_len = strlen(canonical);
    tamga_sha256(canonical, canonical_len, digest);
    tamga_secure_free(canonical, canonical_len + 1u);
    tamga_hex_encode(digest, sizeof(digest), out);
    return TAMGA_OK;
}

/* --- the binding of a result's claim to its value ------------------------ */

static void tamga_hw_binding_compute(const tamga_hw_fingerprint *fingerprint,
                                     unsigned char out[sizeof(fingerprint->binding)]) {
    static const char DOMAIN[] = "tamga-hw-binding-v1";
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    TamgaSha256 ctx;
    unsigned char fields[3];

    fields[0] = 0u;
    fields[1] = (unsigned char)fingerprint->source;
    fields[2] = (unsigned char)fingerprint->strength;
    tamga_sha256_init(&ctx);
    tamga_sha256_update(&ctx, DOMAIN, sizeof(DOMAIN) - 1u);
    tamga_sha256_update(&ctx, fields, sizeof(fields));
    tamga_sha256_update(&ctx, fingerprint->value, sizeof(fingerprint->value));
    tamga_sha256_final(&ctx, digest);
    memcpy(out, digest, sizeof(fingerprint->binding));
}

void tamga_hw_fingerprint_bind(tamga_hw_fingerprint *fingerprint) {
    tamga_hw_binding_compute(fingerprint, fingerprint->binding);
}

bool tamga_hw_fingerprint_is_bound(const tamga_hw_fingerprint *fingerprint) {
    unsigned char expected[sizeof(fingerprint->binding)];

    tamga_hw_binding_compute(fingerprint, expected);
    return tamga_ct_memeq(expected, fingerprint->binding, sizeof(expected));
}

/* --- options ------------------------------------------------------------ */

void tamga_hw_options_init(tamga_hw_options *options) {
    if (options == NULL) {
        return;
    }
    memset(options, 0, sizeof(*options));
    options->struct_size = sizeof(*options);
}

/*
 * Resolves the caller's options into the ordered list to try.
 *
 * A pin replaces the default order outright. A source that is not in the order
 * is never tried, so the OS-install source is dropped from the DEFAULT order
 * unless the caller opted in, and is a usage error when pinned without the
 * opt-in: a pin is an explicit request, and quietly skipping it would turn "use
 * the machine id" into "use nothing" with no message.
 */
static TamgaErrorCode tamga_hw_resolve_order(const tamga_hw_options *in,
                                             const tamga_hw_source *default_order,
                                             size_t default_count,
                                             tamga_hw_source order[TAMGA_HW_MAX_SOURCES],
                                             size_t *order_count) {
    tamga_hw_options opts;
    size_t i;
    size_t j;

    tamga_hw_options_init(&opts);
    if (in != NULL) {
        size_t known;

        if (!tamga_options_size_is_valid(in->struct_size, _Alignof(tamga_hw_options))) {
            return tamga_error_set(TAMGA_ERR_HW_INVALID_OPTIONS,
                                   "options->struct_size is not set or is not a size this library "
                                   "knows; call tamga_hw_options_init() first");
        }
        known = (in->struct_size < sizeof(opts)) ? in->struct_size : sizeof(opts);
        memcpy(&opts, in, known);
    }

    *order_count = 0u;
    if (opts.sources == NULL) {
        if (opts.source_count != 0u) {
            return tamga_error_set(TAMGA_ERR_HW_INVALID_OPTIONS,
                                   "source_count is set but sources is NULL");
        }
        for (i = 0u; i < default_count && i < TAMGA_HW_MAX_SOURCES; i++) {
            if (default_order[i] == TAMGA_HW_SOURCE_OS_MACHINE_ID && !opts.allow_os_install_ids) {
                continue;
            }
            order[(*order_count)++] = default_order[i];
        }
        return TAMGA_OK;
    }

    if (opts.source_count == 0u || opts.source_count > TAMGA_HW_MAX_SOURCES) {
        return tamga_error_set(TAMGA_ERR_HW_INVALID_OPTIONS,
                               "a pin must list between 1 and %d sources", TAMGA_HW_MAX_SOURCES);
    }
    for (i = 0u; i < opts.source_count; i++) {
        if (!tamga_hw_source_is_known(opts.sources[i])) {
            return tamga_error_set(TAMGA_ERR_HW_INVALID_OPTIONS, "pinned source %lu is unknown",
                                   (unsigned long)i);
        }
        for (j = 0u; j < i; j++) {
            if (opts.sources[j] == opts.sources[i]) {
                return tamga_error_set(TAMGA_ERR_HW_INVALID_OPTIONS,
                                       "source \"%s\" is pinned twice",
                                       tamga_hw_source_label(opts.sources[i]));
            }
        }
        if (opts.sources[i] == TAMGA_HW_SOURCE_OS_MACHINE_ID && !opts.allow_os_install_ids) {
            return tamga_error_set(
                TAMGA_ERR_HW_INVALID_OPTIONS,
                "\"os-machine-id\" is pinned but allow_os_install_ids is false: an OS-install id "
                "is copied with a disk image, so it has to be opted into");
        }
        order[(*order_count)++] = opts.sources[i];
    }
    return TAMGA_OK;
}

/* --- detection ---------------------------------------------------------- */

/*
 * The smallest result structs this library accepts: the layout of the first
 * release. A caller built against a later header has a bigger one (extra
 * fields); one that never set `struct_size` has none, and is refused rather than
 * written into blind.
 */
#define TAMGA_HW_FINGERPRINT_V1_SIZE sizeof(tamga_hw_fingerprint)
#define TAMGA_HW_REPORT_V1_SIZE sizeof(tamga_hw_report)

void tamga_hw_fingerprint_init(tamga_hw_fingerprint *fingerprint) {
    if (fingerprint == NULL) {
        return;
    }
    memset(fingerprint, 0, sizeof(*fingerprint));
    fingerprint->struct_size = sizeof(*fingerprint);
}

void tamga_hw_report_init(tamga_hw_report *report) {
    if (report == NULL) {
        return;
    }
    memset(report, 0, sizeof(*report));
    report->struct_size = sizeof(*report);
}

static bool tamga_hw_struct_size_is_valid(size_t struct_size, size_t minimum, size_t alignment) {
    return struct_size >= minimum && tamga_options_size_is_valid(struct_size, alignment);
}

static void tamga_hw_report_add(tamga_hw_report *report, tamga_hw_source source,
                                tamga_hw_reason reason, int os_error) {
    if (report->count < TAMGA_HW_MAX_SOURCES) {
        report->attempts[report->count].source = source;
        report->attempts[report->count].reason = reason;
        report->attempts[report->count].os_error = os_error;
        report->count++;
    }
}

static TamgaErrorCode tamga_hw_no_usable_source(const tamga_hw_report *report) {
    char described[384];

    if (report->count == 0u) {
        return tamga_error_set(TAMGA_ERR_HW_NO_USABLE_SOURCE,
                               "no hardware fingerprint source is available on this platform "
                               "(not-on-this-platform)");
    }
    (void)tamga_hw_report_describe(report, described, sizeof(described));
    return tamga_error_set(TAMGA_ERR_HW_NO_USABLE_SOURCE,
                           "no hardware fingerprint source is usable (%s)", described);
}

/* The detection proper, into full-size local structs. */
static TamgaErrorCode tamga_hw_detect_inner(TamgaHwReadFn read, void *ctx,
                                            const tamga_hw_source *default_order,
                                            size_t default_count, const char *ns,
                                            const tamga_hw_options *opt, tamga_hw_fingerprint *out,
                                            tamga_hw_report *rep) {
    tamga_hw_source order[TAMGA_HW_MAX_SOURCES];
    size_t order_count = 0u;
    size_t i;
    TamgaErrorCode status;

    if (!tamga_hw_namespace_is_valid(ns)) {
        return tamga_error_set(TAMGA_ERR_HW_INVALID_NAMESPACE,
                               "the namespace must be the account UUID in lowercase hyphenated "
                               "form (8-4-4-4-12), not a slug or another spelling");
    }
    status = tamga_hw_resolve_order(opt, default_order, default_count, order, &order_count);
    if (status != TAMGA_OK) {
        return status;
    }

    for (i = 0u; i < order_count; i++) {
        TamgaHwValue value;
        tamga_hw_reason reason;

        memset(&value, 0, sizeof(value));
        reason = read(ctx, order[i], &value);
        if (reason != TAMGA_HW_OK) {
            tamga_hw_report_add(rep, order[i], reason, value.os_error);
            tamga_hw_value_wipe(&value);
            continue;
        }

        status = tamga_hw_hash(ns, tamga_hw_source_label(order[i]), value.text, out->value);
        tamga_hw_value_wipe(&value);
        if (status != TAMGA_OK) {
            return status;
        }
        out->source = order[i];
        out->strength = tamga_hw_source_strength(order[i]);
        tamga_hw_fingerprint_bind(out);
        return TAMGA_OK;
    }
    return tamga_hw_no_usable_source(rep);
}

TamgaErrorCode tamga_hw_detect_with(TamgaHwReadFn read, void *ctx,
                                    const tamga_hw_source *default_order, size_t default_count,
                                    const char *ns, const tamga_hw_options *opt,
                                    tamga_hw_fingerprint *out, tamga_hw_report *report) {
    tamga_hw_report full_report;
    tamga_hw_fingerprint full;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out == NULL || read == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out is required");
    }
    if (!tamga_hw_struct_size_is_valid(out->struct_size, TAMGA_HW_FINGERPRINT_V1_SIZE,
                                       _Alignof(tamga_hw_fingerprint)) ||
        (report != NULL &&
         !tamga_hw_struct_size_is_valid(report->struct_size, TAMGA_HW_REPORT_V1_SIZE,
                                        _Alignof(tamga_hw_report)))) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the result's struct_size is not set or is smaller than this "
                               "library's; call tamga_hw_fingerprint_init() and "
                               "tamga_hw_report_init() first");
    }

    tamga_hw_report_init(&full_report);
    tamga_hw_fingerprint_init(&full);
    status = tamga_hw_detect_inner(read, ctx, default_order, default_count, ns, opt, &full,
                                   &full_report);

    /* Never past what the caller's struct holds; a smaller (older) one gets the
     * prefix it knows about. The result only on success: an error leaves it. */
    if (report != NULL) {
        size_t known =
            (report->struct_size < sizeof(full_report)) ? report->struct_size : sizeof(full_report);
        size_t caller_size = report->struct_size;

        memcpy(report, &full_report, known);
        report->struct_size = caller_size;
    }
    if (status == TAMGA_OK) {
        size_t known = (out->struct_size < sizeof(full)) ? out->struct_size : sizeof(full);
        size_t caller_size = out->struct_size;

        memcpy(out, &full, known);
        out->struct_size = caller_size;
    }
    tamga_secure_zero(&full, sizeof(full));
    return status;
}

TamgaErrorCode tamga_hw_fingerprint_detect(const char *ns, const tamga_hw_options *opt,
                                           tamga_hw_fingerprint *out, tamga_hw_report *report) {
    size_t count = sizeof(TAMGA_HW_DEFAULT_ORDER) / sizeof(TAMGA_HW_DEFAULT_ORDER[0]);

#if defined(TAMGA_HW_NO_DEFAULT_SOURCES)
    /* The one entry is only there to keep the array non-empty; with no
     * platform reader the default order is empty. */
    count = 0u;
#endif
    return tamga_hw_detect_with(tamga_hw_platform_read, NULL, TAMGA_HW_DEFAULT_ORDER, count, ns,
                                opt, out, report);
}
