/*
 * response_signature.h -- verifying a signed validation response.
 *
 * The server signs the three validation endpoints when the request carries
 *
 *     Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="<nonce>"
 *
 * with an RFC 9421 subset under ML-DSA-87 and the context string
 * "tamga/validation-response/v1". A signed 2xx reply replaces its body with
 *
 *     {"meta":{"signed":{"body","content_digest","signature_input","signature"}}}
 *
 * -- the original body in base64 plus the three RFC 9421 field values -- and
 * sends no signature headers: a 4627-byte signature is about 6.2 KB of base64,
 * more than a reverse proxy's default response-header buffer. Without a
 * signature, anything that can answer the request can answer `valid: true` --
 * a hosts-file entry, a proxy with its own CA -- and TLS alone cannot tell the
 * licence server from something that merely holds a certificate the client's
 * trust store accepts.
 *
 * What is signed is the status, the body's digest, the request method, path
 * and body digest, and the signature parameters, which carry a fresh nonce. So
 * a recorded response cannot be replayed onto another request, another path or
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
    /* The EXACT bytes that went on the wire as the body, or NULL / 0 for a
     * request with none. They are hashed here, never read back from anything
     * the response says: the server signs the digest of what it received, and
     * only the sender knows what it sent. */
    const char *body;
    size_t body_len;
} TamgaSignedRequest;

/** What the response carried. */
typedef struct TamgaSignedResponse {
    int status;
    const char *body;
    size_t body_len;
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
 *   1. the body is exactly the envelope: an object whose only member is
 *      `meta`, whose only member is `signed`, holding exactly the four string
 *      members -- no other member at any level and no repeated key -- and
 *      `body` decodes as standard padded base64;
 *   2. `signature_input` matches the exact canonical shape FOR THIS REQUEST:
 *      the five-component form when it carried a body, the four-component
 *      form when it did not. The other form is a failure either way -- a four-
 *      component reply to a request with a body is a downgrade that would let
 *      a relay strip `scope.fingerprint` and forward the unscoped answer;
 *   3. its nonce is the one this request sent;
 *   4. `content_digest` is the SHA-512 of the decoded body;
 *   5. the signature base is rebuilt from the request's own method, path (cut
 *      at the first `/v1/`, so a reverse proxy that prefixes a path still
 *      matches) and, for the five-component form, the SHA-512 of the body
 *      bytes it sent;
 *   6. `signature` decodes to exactly 4627 bytes and verifies under the key
 *      `keyid` names, and that key only: a set without it fails, and no other
 *      held key is tried;
 *   7. `|created - ts| <= 60 s`, both signed: `meta.ts` for a request with a
 *      body, the top-level `ts` of quick-validate's flat reply for one without.
 *      The local clock plays no part.
 *
 * A body that does not name `meta.signed` at all is unsigned: the answer is
 * TAMGA_ERR_RESPONSE_SIGNATURE_MISSING when `require` is set and TAMGA_OK
 * otherwise (an unsigned response from a server that does not sign yet passes
 * through), with `*out_body` NULL. A body that does name it but is anything
 * other than a valid envelope is always TAMGA_ERR_RESPONSE_SIGNATURE_INVALID.
 *
 * On TAMGA_OK for a verified envelope, `*out_body` receives the decoded inner
 * body -- the response the endpoint would have sent unsigned -- allocated with
 * tamga_malloc (NUL-terminated, length in `*out_body_len`). A failure never
 * hands back that body.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_response_signature_verify(
    const TamgaSigningKeySet *keys, bool require, const TamgaSignedRequest *request,
    const TamgaSignedResponse *response, char **out_body, size_t *out_body_len);

#endif /* TAMGA_HTTP_RESPONSE_SIGNATURE_H */
