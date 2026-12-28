/*
 * download.c -- streaming artifact downloads that are believed only once the
 * size and checksum the server recorded have been matched.
 */
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "http/client.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/hex.h"
#include "util/random.h"

/* --- the expected digest ------------------------------------------------- */

typedef struct Expected {
    unsigned char digest[TAMGA_SHA512_DIGEST_LEN];
    size_t len; /* 32, 48 or 64: which algorithm */
    bool has_size;
    uint64_t size;
} Expected;

/* Reads a checksum the way the server writes and accepts it: hex when it is all
 * hex digits, base64 (padded or not) otherwise; the digest length names the
 * algorithm. */
static bool parse_checksum(const char *text, Expected *out) {
    size_t len = strlen(text);
    size_t stripped = len;
    size_t i;
    bool is_hex = true;
    size_t decoded_len = 0u;
    unsigned char *decoded;
    TamgaBuf padded;
    char *joined;

    while (stripped > 0u && text[stripped - 1u] == '=') {
        stripped--;
    }
    for (i = 0u; i < stripped; i++) {
        char c = text[i];
        is_hex =
            is_hex && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
    }
    if (is_hex) {
        if (len != 64u && len != 96u && len != 128u) {
            return false;
        }
        out->len = len / 2u;
        return tamga_hex_decode(text, len, out->digest);
    }
    /* The base64 lengths of the same three digests, without padding. */
    if (stripped != 43u && stripped != 64u && stripped != 86u) {
        return false;
    }
    tamga_buf_init(&padded);
    tamga_buf_append(&padded, text, stripped);
    for (i = stripped; (i % 4u) != 0u; i++) {
        tamga_buf_append_byte(&padded, (unsigned char)'=');
    }
    joined = tamga_buf_detach_string(&padded, NULL);
    tamga_buf_free(&padded);
    if (joined == NULL) {
        return false;
    }
    decoded = tamga_base64_decode_alloc(joined, strlen(joined), &decoded_len);
    tamga_string_free(joined);
    if (decoded == NULL) {
        return false;
    }
    if (decoded_len != 32u && decoded_len != 48u && decoded_len != 64u) {
        tamga_free(decoded);
        return false;
    }
    memcpy(out->digest, decoded, decoded_len);
    out->len = decoded_len;
    tamga_free(decoded);
    return true;
}

/* --- the writer between the transport and the sink ----------------------- */

typedef struct Stream {
    TamgaDownloadWriteFn sink;
    void *sink_data;
    const Expected *expected;
    const int *status;
    uint64_t received;
    TamgaSha256 sha256;
    TamgaSha512 sha512;
    TamgaErrorCode failure;
} Stream;

static bool stream_write(void *user_data, const uint8_t *bytes, uintptr_t len) {
    Stream *stream = (Stream *)user_data;

    if (stream->failure != TAMGA_OK || *stream->status != 200) {
        return false; /* an error page is not the artifact */
    }
    if (stream->expected->has_size && (uint64_t)len > stream->expected->size - stream->received) {
        stream->failure = TAMGA_ERR_SIZE_MISMATCH;
        return false;
    }
    if (len == 0u) {
        return true;
    }
    if (stream->expected->len == TAMGA_SHA256_DIGEST_LEN) {
        tamga_sha256_update(&stream->sha256, bytes, (size_t)len);
    } else {
        tamga_sha512_update(&stream->sha512, bytes, (size_t)len);
    }
    stream->received += (uint64_t)len;
    if (!stream->sink(stream->sink_data, bytes, len)) {
        stream->failure = TAMGA_ERR_DOWNLOAD_WRITE;
        return false;
    }
    return true;
}

static bool stream_digest_matches(Stream *stream) {
    unsigned char digest[TAMGA_SHA512_DIGEST_LEN];

    if (stream->expected->len == TAMGA_SHA256_DIGEST_LEN) {
        tamga_sha256_final(&stream->sha256, digest);
    } else if (stream->expected->len == TAMGA_SHA384_DIGEST_LEN) {
        tamga_sha384_final(&stream->sha512, digest);
    } else {
        tamga_sha512_final(&stream->sha512, digest);
    }
    return memcmp(digest, stream->expected->digest, stream->expected->len) == 0;
}

/* Fetches `url` through the client's streaming transport and verifies it. */
static TamgaErrorCode fetch_verified(TamgaClient *client, const char *url, const Expected *expected,
                                     TamgaDownloadWriteFn sink, void *sink_data) {
    TamgaHttpDownloadFn perform = client->download;
    void *perform_data = client->download_user_data;
    Stream stream;
    int status = 0;
    bool completed;

    if (perform == NULL && client->transport != NULL) {
        perform = client->transport->download;
        perform_data = client->transport->user_data;
    }
    if (perform == NULL) {
        return tamga_error_set(TAMGA_ERR_NO_TRANSPORT, "no streaming transport; register one with "
                                                       "tamga_client_set_download_transport()");
    }
    memset(&stream, 0, sizeof(stream));
    stream.sink = sink;
    stream.sink_data = sink_data;
    stream.expected = expected;
    stream.status = &status;
    stream.failure = TAMGA_OK;
    tamga_sha256_init(&stream.sha256);
    if (expected->len == TAMGA_SHA384_DIGEST_LEN) {
        tamga_sha384_init(&stream.sha512);
    } else {
        tamga_sha512_init(&stream.sha512);
    }

    completed = perform(perform_data, url, client->timeout_ms, &status, stream_write, &stream);

    /* The URL carries its signature, so no message below repeats it. */
    if (stream.failure != TAMGA_OK) {
        return tamga_error_set(stream.failure, stream.failure == TAMGA_ERR_SIZE_MISMATCH
                                                   ? "the download is longer than the artifact"
                                                   : "the destination refused the download");
    }
    if (status != 200 && status != 0) {
        return tamga_error_set(TAMGA_ERR_TRANSPORT, "the artifact storage returned HTTP %d",
                               status);
    }
    if (!completed || status == 0) {
        return tamga_error_set(TAMGA_ERR_TRANSPORT, "the download could not be completed");
    }
    if (expected->has_size && stream.received != expected->size) {
        return tamga_error_set(TAMGA_ERR_SIZE_MISMATCH,
                               "the download is shorter than the artifact");
    }
    if (!stream_digest_matches(&stream)) {
        return tamga_error_set(TAMGA_ERR_CHECKSUM_MISMATCH,
                               "the downloaded bytes do not match the artifact's checksum");
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_download_artifact(TamgaClient *client, const char *artifact_id,
                                              uint32_t ttl_seconds, TamgaDownloadWriteFn sink,
                                              void *user_data, TamgaResponse **out_response) {
    TamgaResponse *response = NULL;
    Expected expected;
    const char *url;
    const char *checksum = NULL;
    const char *signature = NULL;
    const char *created = NULL;
    const char *updated = NULL;
    int64_t size = 0;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    if (client == NULL || sink == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and sink are required");
    }
    status = tamga_client_get_artifact_download_url(client, artifact_id, ttl_seconds, &response);
    if (status != TAMGA_OK) {
        goto done;
    }
    memset(&expected, 0, sizeof(expected));
    url = tamga_response_artifact_download_url(response);
    if (url == NULL || (strncmp(url, "https://", 8u) != 0 && strncmp(url, "http://", 7u) != 0)) {
        status =
            tamga_error_set(TAMGA_ERR_INVALID_JSON, "the response carries no http(s) download URL");
        goto done;
    }
    if (!tamga_response_artifact_integrity_at(response, 0u, &checksum, &signature, &created,
                                              &updated) ||
        checksum == NULL || !parse_checksum(checksum, &expected)) {
        status = tamga_error_set(TAMGA_ERR_CHECKSUM_UNAVAILABLE,
                                 "the artifact has no SHA-256, SHA-384 or SHA-512 checksum");
        goto done;
    }
    if (tamga_response_artifact_filesize_at(response, 0u, &size) && size >= 0) {
        expected.has_size = true;
        expected.size = (uint64_t)size;
    }
    status = fetch_verified(client, url, &expected, sink, user_data);

done:
    if (out_response != NULL) {
        *out_response = response;
    } else {
        tamga_response_free(response);
    }
    return status;
}

/* --- into a file --------------------------------------------------------- */

static bool file_sink(void *user_data, const uint8_t *bytes, uintptr_t len) {
    return fwrite(bytes, 1u, (size_t)len, (FILE *)user_data) == (size_t)len;
}

/* "<path>.tamga-part-<16 random hex>", next to the destination so that the
 * final rename stays on one file system. */
static char *temp_path(const char *path) {
    unsigned char bytes[8];
    char suffix[(2u * sizeof(bytes)) + 1u];
    TamgaBuf buf;
    char *result;

    if (!tamga_os_random(bytes, sizeof(bytes))) {
        return NULL;
    }
    tamga_hex_encode(bytes, sizeof(bytes), suffix);
    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, path);
    tamga_buf_append_str(&buf, ".tamga-part-");
    tamga_buf_append_str(&buf, suffix);
    result = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return result;
}

static FILE *create_exclusive(const char *path) {
#if defined(_WIN32)
    FILE *file = NULL;
    return (fopen_s(&file, path, "wbx") == 0) ? file : NULL;
#else
    return fopen(path, "wbx");
#endif
}

/* Puts the bytes on disk before the rename can expose them, and gives them the
 * permission bits (an executable bit, say) of the file they replace. */
static bool make_durable(FILE *file, const char *destination) {
    if (fflush(file) != 0) {
        return false;
    }
#if defined(_WIN32)
    (void)destination;
    return _commit(_fileno(file)) == 0;
#else
    {
        struct stat existing;

        if (stat(destination, &existing) == 0 && S_ISREG(existing.st_mode) &&
            fchmod(fileno(file), existing.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO)) != 0) {
            return false;
        }
    }
    return fsync(fileno(file)) == 0;
#endif
}

static bool replace_file(const char *from, const char *to) {
#if defined(_WIN32)
    return MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING) != 0;
#else
    return rename(from, to) == 0;
#endif
}

TamgaErrorCode tamga_client_download_artifact_to_file(TamgaClient *client, const char *artifact_id,
                                                      uint32_t ttl_seconds, const char *path,
                                                      TamgaResponse **out_response) {
    char *temp;
    FILE *file;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    if (client == NULL || path == NULL || path[0] == '\0') {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and path are required");
    }
    temp = temp_path(path);
    if (temp == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not name the temporary file");
    }
    file = create_exclusive(temp);
    if (file == NULL) {
        tamga_string_free(temp);
        return tamga_error_set(TAMGA_ERR_DOWNLOAD_WRITE, "could not create the temporary file");
    }
    status = tamga_client_download_artifact(client, artifact_id, ttl_seconds, file_sink, file,
                                            out_response);
    if (status == TAMGA_OK && !make_durable(file, path)) {
        status = tamga_error_set(TAMGA_ERR_DOWNLOAD_WRITE, "could not flush the file to disk");
    }
    if (fclose(file) != 0 && status == TAMGA_OK) {
        status = tamga_error_set(TAMGA_ERR_DOWNLOAD_WRITE, "could not finish writing the file");
    }
    if (status == TAMGA_OK && !replace_file(temp, path)) {
        status = tamga_error_set(TAMGA_ERR_DOWNLOAD_WRITE, "could not move the file into place");
    }
    if (status != TAMGA_OK && remove(temp) != 0) {
        (void)tamga_error_set(status, "the download failed and its temporary file remains");
    }
    tamga_string_free(temp);
    return status;
}
