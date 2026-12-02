/*
 * hardware_fingerprint -- detect this machine's fingerprint.
 *
 *     hardware_fingerprint <account-uuid> [--allow-os-install-ids]
 *                          [--source <label>]...
 *
 * Prints exactly one line to stdout, `<fingerprint hex> <source label>`, and
 * nothing else, so the output of two SDKs on one machine can be diffed. When
 * no source is usable it prints nothing to stdout, writes the reason for each
 * source it tried to stderr, and exits 1. A usage error exits 2.
 *
 * `--source` pins the source (repeat it to pin several, in order); without it
 * the platform's default order is used.
 */
#include <stdio.h>
#include <string.h>

#include "tamga.h"

static int usage(void) {
    (void)fprintf(stderr, "usage: hardware_fingerprint <account-uuid> [--allow-os-install-ids] "
                          "[--source <label>]...\n");
    return 2;
}

int main(int argc, char **argv) {
    tamga_hw_options options;
    tamga_hw_source pinned[TAMGA_HW_MAX_SOURCES];
    tamga_hw_fingerprint fingerprint;
    tamga_hw_fingerprint_init(&fingerprint);
    tamga_hw_report report;
    tamga_hw_report_init(&report);
    TamgaErrorCode status;
    size_t pinned_count = 0u;
    int i;

    if (argc < 2) {
        return usage();
    }
    tamga_hw_options_init(&options);
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--allow-os-install-ids") == 0) {
            options.allow_os_install_ids = true;
        } else if (strcmp(argv[i], "--source") == 0 && i + 1 < argc &&
                   pinned_count < TAMGA_HW_MAX_SOURCES) {
            if (!tamga_hw_source_from_label(argv[++i], &pinned[pinned_count])) {
                (void)fprintf(stderr, "unknown source label: %s\n", argv[i]);
                return 2;
            }
            pinned_count++;
        } else {
            return usage();
        }
    }
    if (pinned_count > 0u) {
        options.sources = pinned;
        options.source_count = pinned_count;
    }

    status = tamga_hw_fingerprint_detect(argv[1], &options, &fingerprint, &report);
    if (status == TAMGA_OK) {
        (void)printf("%s %s\n", fingerprint.value, tamga_hw_source_label(fingerprint.source));
        return 0;
    }
    if (status == TAMGA_ERR_HW_NO_USABLE_SOURCE) {
        size_t n;
        for (n = 0u; n < report.count; n++) {
            (void)fprintf(stderr, "%s: %s\n", tamga_hw_source_label(report.attempts[n].source),
                          tamga_hw_reason_label(report.attempts[n].reason));
        }
        if (report.count == 0u) {
            (void)fprintf(stderr, "no source is available on this platform\n");
        }
        return 1;
    }
    (void)fprintf(stderr, "%s: %s\n", tamga_error_name(status), tamga_last_error_message());
    return 2;
}
