/*
 * response_signature.h -- verifying a signed validation response.
 *
 * The server signs the three validation endpoints when the request carries
 *
 *     Tamga-Accept-Signature: algorithm="ed25519"; nonce="<nonce>"
 *
 * with an RFC 9421 subset: Content-Digest, Signature-Input and Signature, in
 * one exact canonical form. Without it, anything that can answer the request
 * can answer `valid: true` -- a hosts-file entry, a proxy with its own CA -- and
 * TLS alone cannot tell the licence server from something that merely holds a
 * certificate the client's trust store accepts.
 *
 * What is signed is the status, the body's digest, the request method and the
 * request path, and the signature parameters, which carry a fresh nonce. So a
 * recorded response cannot be replayed onto another request, another path or
 * another moment.
 */
#ifndef TAMGA_HTTP_RESPONSE_SIGNATURE_H
#define TAMGA_HTTP_RESPONSE_SIGNATURE_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"

/** The nonce length the SDK generates: 24 CSPRNG bytes as base64url. */
#define TAMGA_SIGNATURE_NONCE_BYTES 24u
#define TAMGA_SIGNATURE_NONCE_CHARS 32u

/** How far `created` may sit from the signed `meta.ts`, in seconds. */
#define TAMGA_SIGNATURE_MAX_SKEW_SECONDS 60

/** What the response layer needs to know about the request it is judging. */
typedef struct TamgaSignedRequest {
    const char *method; /* uppercase */
    const char *url;    /* as sent, scheme and host included */
    const char *nonce;  /* the nonce this request carried */
} TamgaSignedRequest;

/** What the response carried. Any of the three header values may be NULL. */
typedef struct TamgaSignedResponse {
    int status;
    const char *body;
    size_t body_len;
    const char *content_digest;
    const char *signature_input;
    const char *signature;
} TamgaSignedResponse;

/**
 * Fills `out` (TAMGA_SIGNATURE_NONCE_CHARS + 1 bytes) with a fresh base64url
 * nonce from the operating system's CSPRNG. False when no entropy could be
 * read, in which case nothing is sent: an unpredictable nonce is the whole of
 * the replay protection.
 */
TAMGA_NODISCARD bool tamga_signature_nonce_generate(char *out);

/**
 * Verifies a response, in the contract's order:
 *   1. `Signature-Input` matches the exact canonical shape;
 *   2. its nonce is the one this request sent;
 *   3. `Content-Digest` is the SHA-256 of the body bytes;
 *   4. the signature base is rebuilt from the request's own path, cut at the
 *      first `/v1/`, so a reverse proxy that prefixes a path still matches;
 *   5. the signature verifies under `keys` -- the key `keyid` names first, then
 *      every other;
 *   6. `|created - meta.ts| <= 60 s`, both signed. The local clock plays no
 *      part.
 *
 * With none of the three headers present the answer is
 * TAMGA_ERR_RESPONSE_SIGNATURE_MISSING when `require` is set and TAMGA_OK
 * otherwise (an unsigned response from a server that does not sign yet passes
 * through). Headers present but wrong, or only some of them, are always
 * TAMGA_ERR_RESPONSE_SIGNATURE_INVALID.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_response_signature_verify(const TamgaSigningKeySet *keys,
                                                               bool require,
                                                               const TamgaSignedRequest *request,
                                                               const TamgaSignedResponse *response);

#endif /* TAMGA_HTTP_RESPONSE_SIGNATURE_H */
