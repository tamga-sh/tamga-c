/*
 * The built-in curl transport against a real (loopback) server: a presigned
 * download carries no credential and no environment header, a redirect is not
 * followed, and a request without a body names no Content-Type. The server is a
 * forked child that refuses whatever breaks those rules, so the client's result
 * shows it.
 */
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "tamga_test.h"

#include "tamga.h"

#define ARTIFACT "01926b3e-0000-7000-8000-000000000001"
#define REDIRECTED "01926b3e-0000-7000-8000-000000000009"
#define SHA256_HEX "5a81a44adaa5d36701a16f0d1ffd0537240d290684f94dfcbb9c829bb25b206a"
static const char PAYLOAD[] = "tamga artifact payload\n";

static unsigned g_port;

static void reply(int socket_fd, const char *status, const char *extra, const char *body) {
    char response[2048];
    int len = snprintf(response, sizeof(response),
                       "HTTP/1.1 %s\r\nContent-Length: %zu\r\nConnection: close\r\n%s\r\n%s",
                       status, strlen(body), extra, body);

    if (len > 0) {
        (void)!write(socket_fd, response, (size_t)len);
    }
}

static void serve_one(int socket_fd) {
    char request[4096] = "";
    size_t got = 0u;
    char body[1024];
    bool authorised;

    while (strstr(request, "\r\n\r\n") == NULL && got + 1u < sizeof(request)) {
        ssize_t n = read(socket_fd, request + got, sizeof(request) - 1u - got);
        if (n <= 0) {
            return;
        }
        got += (size_t)n;
        if (got >= sizeof(request)) {
            return;
        }
        request[got] = '\0';
    }
    authorised = strstr(request, "Authorization:") != NULL;
    if (strstr(request, "/actions/increment") != NULL) {
        if (strstr(request, "Content-Type:") != NULL) {
            reply(socket_fd, "415 Unsupported Media Type", "", "{}");
        } else {
            reply(socket_fd, "200 OK", "Content-Type: application/vnd.api+json\r\n",
                  "{\"data\":{}}");
        }
    } else if (strstr(request, "/actions/download") != NULL) {
        const char *target = (strstr(request, REDIRECTED) != NULL) ? "moved" : "blob";

        /* The API request must carry both, or the check below proves nothing. */
        if (!authorised || strstr(request, "Tamga-Environment: sandbox") == NULL) {
            reply(socket_fd, "401 Unauthorized", "", "{}");
            return;
        }
        (void)snprintf(
            body, sizeof(body),
            "{\"data\":{\"type\":\"artifacts\",\"id\":\"" ARTIFACT "\",\"attributes\":{"
            "\"filename\":\"a\",\"checksum\":\"" SHA256_HEX "\",\"filesize\":23,"
            "\"redirectUrl\":\"http://127.0.0.1:%u/%s?sig=1\","
            "\"created\":\"2026-01-01T00:00:00Z\",\"updated\":\"2026-01-01T00:00:00Z\"}}}",
            g_port, target);
        reply(socket_fd, "200 OK", "Content-Type: application/vnd.api+json\r\n", body);
    } else if (authorised || strstr(request, "Tamga-") != NULL) {
        reply(socket_fd, "400 Bad Request", "", "credential sent to storage");
    } else if (strstr(request, "GET /moved") != NULL) {
        reply(socket_fd, "302 Found", "Location: /blob\r\n", "");
    } else {
        reply(socket_fd, "200 OK", "", PAYLOAD);
    }
}

static pid_t start_server(void) {
    struct sockaddr_in address;
    socklen_t length = sizeof(address);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    pid_t child;

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(listener, 8) != 0 ||
        getsockname(listener, (struct sockaddr *)&address, &length) != 0) {
        return -1;
    }
    g_port = ntohs(address.sin_port);
    child = fork();
    if (child == 0) {
        (void)alarm(60); /* never outlive a parent that died */
        for (;;) {
            int connection = accept(listener, NULL, NULL);
            if (connection >= 0) {
                serve_one(connection);
                (void)close(connection);
            }
        }
    }
    (void)close(listener);
    return child;
}

typedef struct Sink {
    char bytes[64];
    size_t len;
} Sink;

static bool sink_write(void *user_data, const uint8_t *bytes, uintptr_t len) {
    Sink *sink = (Sink *)user_data;

    if (sink->len + len > sizeof(sink->bytes)) {
        return false;
    }
    memcpy(sink->bytes + sink->len, bytes, len);
    sink->len += len;
    return true;
}

TT_TEST(the_download_sends_no_credential_and_follows_nothing) {
    TamgaClient *client = NULL;
    Sink sink = {{0}, 0u};
    Sink moved = {{0}, 0u};
    char host[64];

    (void)snprintf(host, sizeof(host), "http://127.0.0.1:%u", g_port);
    TT_ASSERT_EQ_INT(tamga_client_new("acct", host, &client), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "KEY", NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_environment(client, "sandbox"), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_download_artifact(client, ARTIFACT, 0u, sink_write, &sink, NULL),
                     TAMGA_OK);
    TT_ASSERT_EQ_SIZE(sink.len, strlen(PAYLOAD));
    TT_ASSERT_EQ_MEM(sink.bytes, PAYLOAD, sink.len);

    TT_ASSERT_REFUSED_AT(
        tamga_client_download_artifact(client, REDIRECTED, 0u, sink_write, &moved, NULL),
        TAMGA_ERR_TRANSPORT, "HTTP 302");
    TT_ASSERT_EQ_SIZE(moved.len, 0u);
    tamga_client_free(client);
}

TT_TEST(a_request_without_a_body_names_no_content_type) {
    TamgaClient *client = NULL;
    TamgaResponse *response = NULL;
    char host[64];

    (void)snprintf(host, sizeof(host), "http://127.0.0.1:%u", g_port);
    TT_ASSERT_EQ_INT(tamga_client_new("acct", host, &client), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "KEY", NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_client_increment_entitlement_usage(client, ARTIFACT, ARTIFACT, 0u, &response),
        TAMGA_OK);
    tamga_response_free(response);
    tamga_client_free(client);
}

int main(void) {
    pid_t server = start_server();

    if (server < 0) {
        (void)fprintf(stderr, "could not start the loopback server\n");
        return 1;
    }
    TT_RUN(the_download_sends_no_credential_and_follows_nothing);
    TT_RUN(a_request_without_a_body_names_no_content_type);
    (void)kill(server, SIGKILL);
    (void)waitpid(server, NULL, 0);
    return TT_SUMMARY();
}
