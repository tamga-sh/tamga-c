/*
 * The verified artifact download: the metadata comes from the recording
 * transport, the bytes from a scripted streaming one.
 */
#include <stdio.h>
#include <stdlib.h>
#if defined(_WIN32)
#include <direct.h>
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

#include "tamga_test.h"

#include "mock_transport.h"
#include "tamga_error.h"

#define ARTIFACT_ID "01926b3e-0000-7000-8000-000000000001"
#define URL "https://store.example/bucket/app.bin?X-Amz-Signature=secret"

/* "tamga artifact payload\n" and its digests, from Python's hashlib. */
static const char PAYLOAD[] = "tamga artifact payload\n";
#define SHA256_HEX "5a81a44adaa5d36701a16f0d1ffd0537240d290684f94dfcbb9c829bb25b206a"
#define SHA256_B64 "WoGkStql02cBoW8NH/0FNyQNKQaE+U38u5yCm7JbIGo="
#define SHA384_HEX                                                                                 \
    "34fa35eeb1edebb567a2dce4c94248afc37d56ee85866043ec313a4653343bf5ce42e8f06f2e6d86f414978dcc"   \
    "7e3ed9"
#define SHA512_B64                                                                                 \
    "5yw32HFXvndhf8t/WTo5qYDswzinhM2/c0PILt4PqcrgC+k2MaiPB0aidDh0rdFdB1+uCSJZ0Hu4E3S91WGU0Q"

typedef struct Store {
    int status;
    const char *body;
    size_t chunk;
    bool drop; /* report a broken transfer after the bytes */
    unsigned calls;
    char url[256];
} Store;

typedef struct Sink {
    char bytes[128];
    size_t len;
    bool refuse;
} Sink;

static bool store_download(void *user_data, const char *url, unsigned int timeout_ms,
                           int *out_status, TamgaDownloadWriteFn write, void *write_data) {
    Store *store = (Store *)user_data;
    size_t len = strlen(store->body);
    size_t at = 0u;

    (void)timeout_ms;
    store->calls++;
    (void)snprintf(store->url, sizeof(store->url), "%s", url);
    *out_status = store->status;
    while (at < len) {
        size_t n = (len - at < store->chunk) ? len - at : store->chunk;
        if (!write(write_data, (const uint8_t *)store->body + at, n)) {
            return false;
        }
        at += n;
    }
    return !store->drop;
}

static bool sink_write(void *user_data, const uint8_t *bytes, uintptr_t len) {
    Sink *sink = (Sink *)user_data;

    if (sink->refuse || sink->len + len > sizeof(sink->bytes)) {
        return false;
    }
    memcpy(sink->bytes + sink->len, bytes, len);
    sink->len += len;
    return true;
}

static char g_document[1024];

static const char *document(const char *checksum, const char *filesize, const char *url) {
    (void)snprintf(g_document, sizeof(g_document),
                   "{\"data\":{\"type\":\"artifacts\",\"id\":\"" ARTIFACT_ID "\",\"attributes\":{"
                   "\"filename\":\"app.bin\",\"status\":\"UPLOADED\",\"checksum\":%s,"
                   "\"filesize\":%s,\"redirectUrl\":\"%s\",\"created\":\"2026-01-01T00:00:00Z\","
                   "\"updated\":\"2026-01-01T00:00:00Z\"}}}",
                   checksum, filesize, url);
    return g_document;
}

static TamgaClient *make_client(MockTransport *mock, Store *store) {
    TamgaClient *client = NULL;

    if (tamga_client_new("acct", "api.tamga.sh", &client) != TAMGA_OK ||
        tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "KEY", NULL) != TAMGA_OK ||
        tamga_client_set_transport(client, mock_perform, mock, NULL) != TAMGA_OK ||
        (store != NULL &&
         tamga_client_set_download_transport(client, store_download, store, NULL) != TAMGA_OK)) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

/* Runs one download of PAYLOAD (or `body`) described by the given attributes. */
static TamgaErrorCode run(const char *checksum, const char *filesize, Store *store, Sink *sink) {
    MockTransport mock;
    TamgaClient *client;
    TamgaErrorCode code;

    mock_reset(&mock);
    mock_reply(&mock, 200, document(checksum, filesize, URL));
    client = make_client(&mock, store);
    code = tamga_client_download_artifact(client, ARTIFACT_ID, 0u, sink_write, sink, NULL);
    tamga_client_free(client);
    return code;
}

static Store good_store(void) {
    Store store = {0};
    store.status = 200;
    store.body = PAYLOAD;
    store.chunk = 5u;
    return store;
}

TT_TEST(every_supported_digest_is_verified) {
    static const char *const checksums[] = {"\"" SHA256_HEX "\"", "\"" SHA256_B64 "\"",
                                            "\"" SHA384_HEX "\"", "\"" SHA512_B64 "\""};
    size_t i;

    for (i = 0u; i < sizeof(checksums) / sizeof(checksums[0]); i++) {
        Store store = good_store();
        Sink sink = {{0}, 0u, false};

        TT_ASSERT_EQ_INT(run(checksums[i], "23", &store, &sink), TAMGA_OK);
        TT_ASSERT_EQ_SIZE(sink.len, strlen(PAYLOAD));
        TT_ASSERT_EQ_MEM(sink.bytes, PAYLOAD, sink.len);
        TT_ASSERT_EQ_STR(store.url, URL);
    }
}

TT_TEST(mismatches_are_typed) {
    Store store = good_store();
    Sink sink = {{0}, 0u, false};

    store.body = "tamga artifact payloae\n";
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "23", &store, &sink), TAMGA_ERR_CHECKSUM_MISMATCH);

    store = good_store();
    sink.len = 0u;
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "24", &store, &sink), TAMGA_ERR_SIZE_MISMATCH);

    store = good_store();
    sink.len = 0u;
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "22", &store, &sink), TAMGA_ERR_SIZE_MISMATCH);
    TT_ASSERT(sink.len <= 22u); /* the excess never reaches the caller */

    store = good_store();
    sink.len = 0u;
    store.body = "tamga artifact";
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "null", &store, &sink), TAMGA_ERR_CHECKSUM_MISMATCH);
}

TT_TEST(an_unverifiable_artifact_is_not_downloaded) {
    Store store = good_store();
    Sink sink = {{0}, 0u, false};

    TT_ASSERT_EQ_INT(run("null", "23", &store, &sink), TAMGA_ERR_CHECKSUM_UNAVAILABLE);
    /* SHA-1 */
    TT_ASSERT_EQ_INT(run("\"c1dddf703c3efbba1b28a9e7b0f94d7382f625a9\"", "23", &store, &sink),
                     TAMGA_ERR_CHECKSUM_UNAVAILABLE);
    TT_ASSERT_EQ_INT(store.calls, 0);
}

TT_TEST(storage_and_sink_failures_are_reported) {
    Store store = good_store();
    Sink sink = {{0}, 0u, false};

    store.status = 403;
    store.body = "<Error/>";
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "23", &store, &sink), TAMGA_ERR_TRANSPORT);
    TT_ASSERT_EQ_SIZE(sink.len, 0u);
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "Signature"));

    store = good_store();
    store.drop = true;
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "23", &store, &sink), TAMGA_ERR_TRANSPORT);

    store = good_store();
    sink.len = 0u;
    sink.refuse = true;
    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "23", &store, &sink), TAMGA_ERR_DOWNLOAD_WRITE);
}

TT_TEST(a_custom_transport_without_streaming_cannot_download) {
    Sink sink = {{0}, 0u, false};

    TT_ASSERT_EQ_INT(run("\"" SHA256_HEX "\"", "23", NULL, &sink), TAMGA_ERR_NO_TRANSPORT);
}

TT_TEST(a_non_http_url_is_refused) {
    MockTransport mock;
    Store store = good_store();
    Sink sink = {{0}, 0u, false};
    TamgaClient *client;

    mock_reset(&mock);
    mock_reply(&mock, 200, document("\"" SHA256_HEX "\"", "23", "file:///etc/passwd"));
    client = make_client(&mock, &store);
    TT_ASSERT_EQ_INT(
        tamga_client_download_artifact(client, ARTIFACT_ID, 0u, sink_write, &sink, NULL),
        TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_INT(store.calls, 0);
    tamga_client_free(client);
}

static bool read_file(const char *path, char *out, size_t cap) {
    FILE *file = fopen(path, "rb");
    size_t len;

    if (file == NULL) {
        return false;
    }
    len = fread(out, 1u, cap - 1u, file);
    (void)fclose(file);
    out[len] = '\0';
    return true;
}

/* Entries of `dir` other than "." and "..". */
static size_t entries(const char *dir) {
    size_t count = 0u;
#if defined(_WIN32)
    char pattern[256];
    WIN32_FIND_DATAA found;
    HANDLE search;

    (void)snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    search = FindFirstFileA(pattern, &found);
    if (search == INVALID_HANDLE_VALUE) {
        return 0u;
    }
    do {
        count += strcmp(found.cFileName, ".") != 0 && strcmp(found.cFileName, "..") != 0;
    } while (FindNextFileA(search, &found));
    (void)FindClose(search);
#else
    DIR *open = opendir(dir);
    struct dirent *entry;

    if (open == NULL) {
        return 0u;
    }
    while ((entry = readdir(open)) != NULL) {
        count += strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0;
    }
    (void)closedir(open);
#endif
    return count;
}

TT_TEST(the_file_appears_only_when_it_verifies) {
    static const char DIRECTORY[] = "tamga-download-test";
    static const char PATH[] = "tamga-download-test/app.bin";
    MockTransport mock;
    Store store = good_store();
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char content[128];
    FILE *file;

#if defined(_WIN32)
    (void)_mkdir(DIRECTORY);
#else
    (void)mkdir(DIRECTORY, 0700);
#endif
    (void)remove(PATH);
    file = fopen(PATH, "wb");
    TT_ASSERT_NOT_NULL(file);
    (void)fputs("previous", file);
    (void)fclose(file);
#if !defined(_WIN32)
    TT_ASSERT_EQ_INT(chmod(PATH, 0750), 0);
#endif

    mock_reset(&mock);
    mock_reply(&mock, 200, document("\"" SHA256_HEX "\"", "23", URL));
    client = make_client(&mock, &store);

    store.body = "tamga artifact payloae\n";
    TT_ASSERT_EQ_INT(tamga_client_download_artifact_to_file(client, ARTIFACT_ID, 0u, PATH, NULL),
                     TAMGA_ERR_CHECKSUM_MISMATCH);
    TT_ASSERT(read_file(PATH, content, sizeof(content)));
    TT_ASSERT_EQ_STR(content, "previous");
    TT_ASSERT_EQ_SIZE(entries(DIRECTORY), 1u);

    store.body = PAYLOAD;
    TT_ASSERT_EQ_INT(
        tamga_client_download_artifact_to_file(client, ARTIFACT_ID, 0u, PATH, &response), TAMGA_OK);
    TT_ASSERT(read_file(PATH, content, sizeof(content)));
    TT_ASSERT_EQ_STR(content, PAYLOAD);
    TT_ASSERT_EQ_SIZE(entries(DIRECTORY), 1u);
#if !defined(_WIN32)
    {
        struct stat replaced;
        TT_ASSERT_EQ_INT(stat(PATH, &replaced), 0);
        TT_ASSERT_EQ_INT(replaced.st_mode & 0777, 0750);
    }
#endif
    TT_ASSERT_EQ_SIZE(tamga_response_artifact_count(response), 1u);
    tamga_response_free(response);
    tamga_client_free(client);
    (void)remove(PATH);
}

int main(void) {
    TT_RUN(every_supported_digest_is_verified);
    TT_RUN(mismatches_are_typed);
    TT_RUN(an_unverifiable_artifact_is_not_downloaded);
    TT_RUN(storage_and_sink_failures_are_reported);
    TT_RUN(a_custom_transport_without_streaming_cannot_download);
    TT_RUN(a_non_http_url_is_refused);
    TT_RUN(the_file_appears_only_when_it_verifies);
    return TT_SUMMARY();
}
