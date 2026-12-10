/*
 * proof.h -- machine offline proof verification.
 *
 * A lighter alternative to a full checkout for periodic "this machine is
 * still valid" checks in air-gapped environments. The server returns
 *
 *     meta.proof = "v3." + b64url(payload) + "." + b64url(signature)
 *
 * where the signature is ML-DSA-87 (FIPS 204, pure) under the context string
 * "tamga/offline-proof/v3", over the ASCII of the middle segment -- the
 * base64url text, not the decoded JSON -- so the signature is checked before
 * anything is decoded or parsed.
 */
#ifndef TAMGA_PROOF_H
#define TAMGA_PROOF_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"
#include "util/json.h"

/* How far ahead of the clock a proof's `iat` may be. The same sixty seconds the
 * offline files allow, for the same reason. */
#define TAMGA_PROOF_FUTURE_TOLERANCE_SECONDS 60

/**
 * Verifies a v3 proof against a key set, with every expectation in `options`
 * (already resolved: `now_unix` set, `max_age_seconds` validated). On success
 * `*out_payload` owns the parsed payload (tamga_json_free()).
 */
TAMGA_NODISCARD TamgaErrorCode tamga_proof_v3_verify(const char *proof,
                                                     const TamgaSigningKeySet *keys,
                                                     const TamgaProofOptions *options,
                                                     TamgaJson **out_payload);

#endif /* TAMGA_PROOF_H */
