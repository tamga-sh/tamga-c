/*
 * Puts a pending request or an installed bundle's identity straight into a
 * sealed state record, the way an earlier session would have left them, so a
 * test can import a bundle made for a request this process never built.
 */
#ifndef TAMGA_OFFLINE_SEED_H
#define TAMGA_OFFLINE_SEED_H

#include "offline/state.h"
#include "offline_mem_backend.h"
#include "offline_test_util.h"
#include "tamga_mem.h"

typedef struct OtIdentity {
    const char *license_key;
    const char *account_id;
    const char *product_id;
    const char *fingerprint;
} OtIdentity;

typedef struct OtPendingSeed {
    TamgaOfflineKind kind;
    const char *nonce;
    const char *digest;
    int64_t created;
    const char *license_id; /* NULL: none */
    const char *machine_id; /* NULL: none */
} OtPendingSeed;

typedef struct OtInstalledSeed {
    const char *jti;
    int64_t iat;
    const char *license_id;
    const char *machine_id;
} OtInstalledSeed;

/* Loads the record in `mem` (an empty one when there is none), lets `fill` edit
 * it and stores it back. */
typedef bool (*OtSeedFill)(TamgaOfflineState *state, const void *spec);

TT_MAYBE_UNUSED static bool ot_seed_edit(OtMem *mem, const OtIdentity *id, OtSeedFill fill,
                                         const void *spec) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState state;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    bool ok = false;

    if (tamga_offline_sealer_init(&sealer, id->license_key, id->account_id, id->product_id,
                                  id->fingerprint) != TAMGA_OK) {
        return false;
    }
    tamga_offline_state_init(&state);
    if (mem->has && tamga_offline_unseal(&sealer, mem->bytes, mem->len, &state) != TAMGA_OK) {
        goto done;
    }
    if (!fill(&state, spec) ||
        tamga_offline_seal(&sealer, &state, &sealed, &sealed_len) != TAMGA_OK) {
        goto done;
    }
    free(mem->bytes);
    mem->bytes = (unsigned char *)malloc(sealed_len);
    if (mem->bytes == NULL) {
        goto done;
    }
    memcpy(mem->bytes, sealed, sealed_len);
    mem->len = sealed_len;
    mem->has = true;
    ok = true;
done:
    tamga_secure_free(sealed, sealed_len);
    tamga_offline_state_clear(&state);
    tamga_offline_sealer_wipe(&sealer);
    return ok;
}

static bool ot_fill_pending(TamgaOfflineState *state, const void *spec) {
    const OtPendingSeed *seed = (const OtPendingSeed *)spec;
    TamgaOfflinePending pending;

    memset(&pending, 0, sizeof(pending));
    pending.kind = seed->kind;
    (void)snprintf(pending.nonce, sizeof(pending.nonce), "%s", seed->nonce);
    (void)snprintf(pending.digest, sizeof(pending.digest), "%s", seed->digest);
    pending.created = seed->created;
    if (seed->license_id != NULL) {
        pending.has_license_id = true;
        (void)snprintf(pending.license_id, sizeof(pending.license_id), "%s", seed->license_id);
    }
    if (seed->machine_id != NULL) {
        pending.has_machine_id = true;
        (void)snprintf(pending.machine_id, sizeof(pending.machine_id), "%s", seed->machine_id);
    }
    return tamga_offline_state_set_pending(state, &pending, "tor1.seeded");
}

static bool ot_fill_installed(TamgaOfflineState *state, const void *spec) {
    const OtInstalledSeed *seed = (const OtInstalledSeed *)spec;
    TamgaOfflineInstalled installed;

    memset(&installed, 0, sizeof(installed));
    (void)snprintf(installed.jti, sizeof(installed.jti), "%s", seed->jti);
    installed.iat = seed->iat;
    (void)snprintf(installed.license_id, sizeof(installed.license_id), "%s", seed->license_id);
    (void)snprintf(installed.machine_id, sizeof(installed.machine_id), "%s", seed->machine_id);
    return tamga_offline_state_set_installed(state, &installed, "seeded", 6u);
}

TT_MAYBE_UNUSED static bool ot_seed_pending(OtMem *mem, const OtIdentity *id,
                                            const OtPendingSeed *seed) {
    return ot_seed_edit(mem, id, ot_fill_pending, seed);
}

TT_MAYBE_UNUSED static bool ot_seed_installed(OtMem *mem, const OtIdentity *id,
                                              const OtInstalledSeed *seed) {
    return ot_seed_edit(mem, id, ot_fill_installed, seed);
}

#endif /* TAMGA_OFFLINE_SEED_H */
