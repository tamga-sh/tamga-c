/* Building an offline request from device text: the fingerprint and the
 * machine's name, host name and platform are checked for well-formed UTF-8 and
 * for control, format and separator characters, then embedded in the request.
 * The input is split on NUL bytes into those four strings. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "offline/request.h"
#include "tamga.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define FIELDS 4u

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *copy = (char *)malloc(size + 1u);
    const char *field[FIELDS] = {"", NULL, NULL, NULL};
    TamgaOfflineRequestInputs in;
    TamgaOfflineMachineInfo machine;
    TamgaOfflineRequest *request = NULL;
    size_t start = 0u;
    size_t found = 0u;
    size_t i;

    if (copy == NULL) {
        return 0;
    }
    memcpy(copy, data, size);
    copy[size] = '\0';
    for (i = 0u; i <= size && found < FIELDS; i++) {
        if (copy[i] == '\0') {
            field[found++] = copy + start;
            start = i + 1u;
        }
    }
    tamga_offline_machine_info_init(&machine);
    machine.name = field[1];
    machine.hostname = field[2];
    machine.platform = field[3];
    memset(&in, 0, sizeof(in));
    in.kind = TAMGA_OFFLINE_ACTIVATE;
    in.account_id = "01936f3e-0000-7000-8000-00000000a001";
    in.product_id = "01936f3e-0000-7000-8000-00000000d001";
    in.fingerprint = field[0];
    in.scheme = "custom";
    in.machine = &machine;
    in.nonce = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";
    in.iat = 1764460800;
    in.sdk = "tamga-fuzz/1.0.0";
    if (tamga_offline_request_encode(&in, NULL, &request) == TAMGA_OK) {
        /* What was built must be what a stored copy is shown as. */
        TamgaOfflineRequest *again = NULL;

        if (tamga_offline_request_wrap(TAMGA_OFFLINE_ACTIVATE, tamga_offline_request_text(request),
                                       in.nonce, in.account_id, in.fingerprint, NULL,
                                       &again) != TAMGA_OK ||
            strcmp(tamga_offline_request_digest(again), tamga_offline_request_digest(request)) !=
                0) {
            abort();
        }
        tamga_offline_request_free(again);
    }
    tamga_offline_request_free(request);
    free(copy);
    return 0;
}
