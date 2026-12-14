/*
 * request.h -- the activation request (`tor1`) of module 21.
 *
 * The text is "tor1." + base64url-without-padding of an ordered JSON object.
 * Member order is part of the wire contract: the server hashes the text
 * exactly as transmitted, so the payload is built in a fixed order, never
 * from a map.
 */
#ifndef TAMGA_OFFLINE_REQUEST_H
#define TAMGA_OFFLINE_REQUEST_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"

#define TAMGA_OFFLINE_REQUEST_PREFIX "tor1."
#define TAMGA_OFFLINE_MAX_REQUEST_BYTES 1536u
/* Bytes of CSPRNG output behind a nonce, and its base64url length. */
#define TAMGA_OFFLINE_NONCE_BYTES 32u
#define TAMGA_OFFLINE_NONCE_LEN 43u
#define TAMGA_OFFLINE_DIGEST_LEN 64u

struct TamgaOfflineRequest {
    TamgaOfflineKind kind;
    char *text;
    size_t text_len;
    char *file_name;
    unsigned char *file_bytes; /* text + '\n', text_len + 1 bytes */
    char *url;                 /* NULL without a page base URL */
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    char digest[TAMGA_OFFLINE_DIGEST_LEN + 1u];
};

typedef struct TamgaOfflineRequestInputs {
    TamgaOfflineKind kind;
    const char *account_id;
    const char *product_id;
    const char *license_id; /* NULL -> null on the wire */
    const char *machine_id; /* NULL -> null on the wire */
    const char *fingerprint;
    const char *scheme;
    const char *source;                     /* NULL -> omitted */
    const TamgaOfflineMachineInfo *machine; /* NULL -> {} */
    const char *nonce;
    int64_t iat;
    const char *sdk; /* "<name>/<version>" */
} TamgaOfflineRequestInputs;

/** The wire spelling of a kind, or NULL for a value that is not one. */
const char *tamga_offline_kind_name(TamgaOfflineKind kind);

/**
 * Free text as the server accepts it: 1 to `max_bytes` bytes of valid UTF-8,
 * not whitespace only, and none of the Unicode categories Cc, Cf, Zl and Zp.
 */
bool tamga_offline_text_is_acceptable(const char *text, size_t max_bytes);

/** A fingerprint as the server accepts it: 1 to 255 bytes of valid UTF-8. */
bool tamga_offline_fingerprint_is_acceptable(const char *fingerprint);

/** A fresh nonce: 32 CSPRNG bytes as 43 base64url characters plus a NUL. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_new_nonce(char out[TAMGA_OFFLINE_NONCE_LEN + 1u]);

/** Whether `nonce` is the canonical spelling of 32 bytes. */
bool tamga_offline_nonce_is_canonical(const char *nonce, size_t len);

/** Builds the request text and its companions. `page_base_url` may be NULL. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_request_encode(const TamgaOfflineRequestInputs *inputs,
                                                            const char *page_base_url,
                                                            TamgaOfflineRequest **out);

/**
 * Derives the file name, file bytes, URL and digest of an already encoded
 * request text; also how a stored request is shown again.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_request_wrap(TamgaOfflineKind kind, const char *text,
                                                          const char *nonce, const char *account_id,
                                                          const char *fingerprint,
                                                          const char *page_base_url,
                                                          TamgaOfflineRequest **out);

#endif /* TAMGA_OFFLINE_REQUEST_H */
