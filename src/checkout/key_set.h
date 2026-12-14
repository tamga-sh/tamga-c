/*
 * key_set.h -- the trusted ML-DSA-87 signing keys an offline file is allowed
 * to have been signed by, indexed by the `kid` its claims name.
 *
 * # What this closes
 *
 * A file checked out before the account rotated its signing key is still
 * authentic. Holding the old key beside the new one keeps it verifying, so a
 * rotation does not lock out files already in the field.
 *
 * # Why trying every key is sound
 *
 * For an offline file or proof every held key is tried against the signature
 * over the still-encoded bytes before any of them is decoded, so the only
 * bytes that reach a decoder, a cipher or the JSON parser are bytes a trusted
 * key has already vouched for. When no key verifies, nothing is decoded at
 * all -- not even to read the `kid` the payload claims -- and the answer is
 * TAMGA_ERR_SIGNATURE_INVALID naming the kids the set holds
 * (tamga_key_set_refuse()). Trying them all is sound because a set can only
 * be built from keys the caller supplies, never from anything the file
 * carries.
 *
 * A signed validation response is the exception: its `keyid` is a signed
 * parameter of the signature itself, and the response layer verifies under
 * that key alone, and only if it is live (tamga_key_set_lookup_live()).
 * A response is live, so it is signed by the active key; a retired key that
 * signed one is not a rotation in progress.
 *
 * # Keys
 *
 * Every key is an ML-DSA-87 SubjectPublicKeyInfo, 2614 bytes of DER, carried
 * as standard base64. Its `kid` is the first eight bytes of SHA-384 over that
 * DER, as lower-case hex -- see crypto/ml_dsa.h.
 */
#ifndef TAMGA_CHECKOUT_KEY_SET_H
#define TAMGA_CHECKOUT_KEY_SET_H

#include <stdbool.h>
#include <stddef.h>

#include "crypto/ml_dsa.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/json.h"

/** Allocates an empty set. */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_create(TamgaSigningKeySet **out_set);

/** Releases a set and every key id in it. NULL-safe. */
void tamga_key_set_destroy(TamgaSigningKeySet *set);

/**
 * Adds one key the caller holds itself, standard base64 of its SPKI DER,
 * indexed by the `kid` computed from it.
 *
 * Strict on purpose: a key that is not base64 of an ML-DSA-87 SPKI is an error
 * rather than a skipped entry. A typo in a key pinned in an application binary
 * has to fail loudly at startup, not quietly produce a set that reports every
 * genuine file in the field as signed by an unknown key.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_add_public_key(TamgaSigningKeySet *set,
                                                            const char *public_key);

/* As above, for a key the account has rotated away from: it vouches for what it
 * signed before (a bundle already installed) but not for anything new. */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_add_retired_public_key(TamgaSigningKeySet *set,
                                                                    const char *public_key);

/**
 * Adds every usable key in a `GET /signing-keys` document.
 *
 * Lenient where tamga_key_set_add_public_key() is strict, and for the opposite
 * reason: this input is the server's whole key history, and one unusable row
 * -- a future algorithm, a key that does not decode -- must
 * not strand every file the account has already signed. Such rows are counted
 * in `*out_skipped` rather than failing the call.
 *
 * Each key is indexed by the `kid` computed from its SPKI. The resource `id`
 * is the server's kid for the same key; a row whose served `id` differs from
 * the computed one is left out and counted in `*out_mismatched` (not in
 * `*out_skipped`), because the pair is not what the server meant to publish.
 * A row is live -- usable for a validation response -- only when its
 * `status` is exactly "active" and it has no `retired` member. Every other
 * row ("retired", "revoked", an unknown or missing status, any `retired`
 * value) is kept but marked: it still verifies files and proofs, and never a
 * validation response.
 *
 * Atomic: on any non-TAMGA_OK return the set is exactly as it was, and none
 * of the three counters is written. A half-merged key set is worse than an
 * unmerged one -- it verifies some files and reports the rest as forged.
 *
 * Every counter is optional.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_add_json(TamgaSigningKeySet *set, const char *json,
                                                      size_t json_len, size_t *out_added,
                                                      size_t *out_skipped, size_t *out_mismatched);

/**
 * The SPKI DER (TAMGA_ML_DSA_87_SPKI_LEN bytes) held under `key_id`, borrowed
 * from the set and valid while it lives, or NULL when there is none.
 *
 * Matching is exact and case-sensitive.
 */
const unsigned char *tamga_key_set_lookup(const TamgaSigningKeySet *set, const char *key_id);

/**
 * As tamga_key_set_lookup(), and NULL as well when the key is not live (see
 * tamga_key_set_add_json()). For validation responses only.
 */
const unsigned char *tamga_key_set_lookup_live(const TamgaSigningKeySet *set, const char *key_id);

/**
 * An independent copy of `set`, for a holder that must outlive the caller's
 * handle -- the client keeps its response-signing keys this way, so freeing
 * the set a caller built does not leave the client pointing at nothing.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_clone(const TamgaSigningKeySet *set,
                                                   TamgaSigningKeySet **out_set);

/** How many usable keys the set holds. */
size_t tamga_key_set_count(const TamgaSigningKeySet *set);

/**
 * Tries every key the set holds against `signature` over `message` under the
 * context string of `context`, and reports the answer in the error slot.
 *
 * TAMGA_OK on the first key that verifies. TAMGA_ERR_OUT_OF_MEMORY when the
 * verifier could not allocate its working memory -- never a verdict. Otherwise
 * tamga_key_set_refuse(set, what), and that one refusal covers every
 * signature that is not the right bytes: NULL (the caller's decode found no
 * base64 there), not exactly the 4627 bytes ML-DSA-87 requires, or one no key
 * verifies. A caller passes whatever its decode produced, and only an
 * allocation failure of that decode is reported separately.
 *
 * For an offline file `message` is the base64 STRING bytes of `enc`, and this
 * runs BEFORE a byte of `enc` is decoded, so on the success path nothing
 * attacker-chosen reaches a decoder, a cipher or the JSON parser. `context` is
 * the format the caller asked to verify -- never anything the file declares.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_verify(
    const TamgaSigningKeySet *set, TamgaSigningContext context, const unsigned char *message,
    size_t message_len, const unsigned char *signature, size_t signature_len, const char *what);

/**
 * As tamga_key_set_verify(), trying only the live keys (see
 * tamga_key_set_add_json()): a signature by a retired key is refused exactly
 * like a forgery. For a bundle being imported, which a retired key can no
 * longer have just issued; an installed bundle is checked against every key
 * with tamga_key_set_verify(), so a rotation cannot brick it.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_key_set_verify_live(
    const TamgaSigningKeySet *set, TamgaSigningContext context, const unsigned char *message,
    size_t message_len, const unsigned char *signature, size_t signature_len, const char *what);

/**
 * The single-key twin of tamga_key_set_verify(), for the entry points that
 * take one public key: TAMGA_ERR_INVALID_BASE64 for a NULL `signature`,
 * TAMGA_ERR_SIGNATURE_INVALID for the wrong length or a signature that does
 * not verify, TAMGA_ERR_OUT_OF_MEMORY as above. `spki` is already validated.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_single_key_verify(const unsigned char *spki, size_t spki_len,
                                                       TamgaSigningContext context,
                                                       const unsigned char *message,
                                                       size_t message_len,
                                                       const unsigned char *signature,
                                                       size_t signature_len, const char *what);

/**
 * The refusal for a signature no held key verified: always
 * TAMGA_ERR_SIGNATURE_INVALID, with a message naming `what` ("licence-file",
 * "machine-file", "offline proof") and the kids the set holds. Nothing the
 * unverified input carries is read to build it.
 */
TamgaErrorCode tamga_key_set_refuse(const TamgaSigningKeySet *set, const char *what);

/**
 * The `kid` a signed payload's `meta` names, borrowed from the tree and valid
 * only while it lives, or NULL when there is none.
 *
 * Borrowed rather than copied into TamgaFileClaims on purpose: the claims
 * struct is a plain value a caller receives by copy and never frees, and an
 * owned pointer in it would be an ownership rule nobody could see.
 */
const char *tamga_claims_key_id(const TamgaJson *meta);

#endif /* TAMGA_CHECKOUT_KEY_SET_H */
