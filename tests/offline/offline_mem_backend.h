/*
 * An in-memory state backend for the activator tests, with switches to make it
 * fail the way a real one does.
 */
#ifndef TAMGA_OFFLINE_MEM_BACKEND_H
#define TAMGA_OFFLINE_MEM_BACKEND_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "tamga.h"
#include "tamga_test.h"

typedef struct OtMem {
    unsigned char *bytes;
    size_t len;
    bool has;
    /* When set, `load` answers this instead of the stored record. */
    bool force_load;
    TamgaOfflineStateStatus forced_load_status;
    bool fail_store;
    unsigned loads;
    unsigned stores;
} OtMem;

TT_MAYBE_UNUSED static TamgaOfflineStateStatus ot_mem_load(void *user,
                                                           TamgaOfflineStateResult *result) {
    OtMem *mem = (OtMem *)user;

    mem->loads++;
    if (mem->force_load) {
        tamga_offline_state_result_set_message(result, "forced by the test");
        return mem->forced_load_status;
    }
    if (!mem->has) {
        return TAMGA_OFFLINE_STATE_EMPTY;
    }
    if (tamga_offline_state_result_set_bytes(result, mem->bytes, mem->len) != TAMGA_OK) {
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    return TAMGA_OFFLINE_STATE_OK;
}

TT_MAYBE_UNUSED static TamgaOfflineStateStatus
ot_mem_store(void *user, const unsigned char *bytes, size_t len, TamgaOfflineStateResult *result) {
    OtMem *mem = (OtMem *)user;
    unsigned char *copy;

    if (mem->fail_store) {
        tamga_offline_state_result_set_message(result, "disk full");
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    copy = (unsigned char *)malloc(len > 0u ? len : 1u);
    if (copy == NULL) {
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    memcpy(copy, bytes, len);
    free(mem->bytes);
    mem->bytes = copy;
    mem->len = len;
    mem->has = true;
    mem->stores++;
    return TAMGA_OFFLINE_STATE_OK;
}

TT_MAYBE_UNUSED static void ot_mem_backend(OtMem *mem, TamgaOfflineStateBackend *backend) {
    tamga_offline_state_backend_init(backend);
    backend->user_data = mem;
    backend->load = ot_mem_load;
    backend->store = ot_mem_store;
}

TT_MAYBE_UNUSED static void ot_mem_free(OtMem *mem) {
    free(mem->bytes);
    memset(mem, 0, sizeof(*mem));
}

#endif /* TAMGA_OFFLINE_MEM_BACKEND_H */
