/*
 * backend.c -- the state backend result object, the file backend's adapter to
 * the callback interface, and the default state directory.
 */
#include "offline/backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "offline/state.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/uuid.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(_WIN32)
#define TAMGA_PATH_SEP '\\'
#else
#define TAMGA_PATH_SEP '/'
#endif

/* --- the result object ------------------------------------------------------- */

void tamga_offline_state_result_init(TamgaOfflineStateResult *result) {
    memset(result, 0, sizeof(*result));
}

void tamga_offline_state_result_clear(TamgaOfflineStateResult *result) {
    if (result->bytes != NULL) {
        tamga_secure_free(result->bytes, result->len);
    }
    tamga_offline_state_result_init(result);
}

void tamga_offline_state_result_adopt(TamgaOfflineStateResult *result, unsigned char *bytes,
                                      size_t len) {
    if (result->bytes != NULL) {
        tamga_secure_free(result->bytes, result->len);
    }
    result->bytes = bytes;
    result->len = len;
    result->has_bytes = true;
}

TamgaErrorCode tamga_offline_state_result_set_bytes(TamgaOfflineStateResult *result,
                                                    const unsigned char *bytes, size_t len) {
    unsigned char *copy;

    tamga_error_clear();
    if (result == NULL || (bytes == NULL && len > 0u)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    copy = (unsigned char *)tamga_malloc(len > 0u ? len : 1u);
    if (copy == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state record");
    }
    if (len > 0u) {
        memcpy(copy, bytes, len);
    }
    tamga_offline_state_result_adopt(result, copy, len);
    return TAMGA_OK;
}

void tamga_offline_state_result_set_message(TamgaOfflineStateResult *result, const char *message) {
    size_t len;

    if (result == NULL) {
        return;
    }
    if (message == NULL) {
        result->message[0] = '\0';
        return;
    }
    len = strlen(message);
    if (len >= sizeof(result->message)) {
        len = sizeof(result->message) - 1u;
    }
    memcpy(result->message, message, len);
    result->message[len] = '\0';
}

void tamga_offline_state_backend_init(TamgaOfflineStateBackend *backend) {
    if (backend == NULL) {
        return;
    }
    memset(backend, 0, sizeof(*backend));
    backend->struct_size = sizeof(*backend);
}

/* --- the file backend -------------------------------------------------------- */

static bool is_separator(char c) {
#if defined(_WIN32)
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

static char *join_path(const char *base, const char *name) {
    size_t dir_len = strlen(base);
    size_t name_len = strlen(name);
    size_t total;
    char *path;
    const char sep[2] = {TAMGA_PATH_SEP, '\0'};
    bool needs_sep = dir_len > 0u && !is_separator(base[dir_len - 1u]);

    if (!tamga_checked_add(dir_len, name_len, &total) || !tamga_checked_add(total, 2u, &total)) {
        return NULL;
    }
    path = (char *)tamga_malloc(total);
    if (path == NULL) {
        return NULL;
    }
    (void)snprintf(path, total, "%s%s%s", base, needs_sep ? sep : "", name);
    return path;
}

/* The directory as an absolute path, so a later chdir() cannot move the state
 * (A32). NULL when memory or the working directory cannot be had. */
static char *absolute_dir(const char *dir) {
#if defined(_WIN32)
    DWORD needed = GetFullPathNameA(dir, 0u, NULL, NULL);
    char *full;

    if (needed == 0u) {
        return NULL;
    }
    full = (char *)tamga_malloc((size_t)needed + 1u);
    if (full == NULL) {
        return NULL;
    }
    if (GetFullPathNameA(dir, needed + 1u, full, NULL) == 0u) {
        tamga_free(full);
        return NULL;
    }
    return full;
#else
    char cwd[4096];

    if (dir[0] == '/') {
        return tamga_strdup(dir);
    }
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        return NULL;
    }
    return join_path(cwd, dir);
#endif
}

TamgaErrorCode tamga_offline_file_backend_new(const char *dir, TamgaOfflineFileBackend **out) {
    return tamga_offline_file_backend_new_named(dir, TAMGA_OFFLINE_STATE_FILE_NAME, out);
}

TamgaErrorCode tamga_offline_file_backend_new_named(const char *dir, const char *file_name,
                                                    TamgaOfflineFileBackend **out) {
    TamgaOfflineFileBackend *backend;

    if (out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (dir == NULL || dir[0] == '\0') {
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID, "the state directory is empty");
    }
    backend = (TamgaOfflineFileBackend *)tamga_calloc(1u, sizeof(*backend));
    if (backend == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state backend");
    }
    backend->dir = absolute_dir(dir);
    if (backend->dir == NULL) {
        tamga_offline_file_backend_free(backend);
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID,
                               "the state directory could not be made absolute");
    }
    backend->path = join_path(backend->dir, file_name);
    if (backend->path == NULL) {
        tamga_offline_file_backend_free(backend);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state backend");
    }
    *out = backend;
    return TAMGA_OK;
}

void tamga_offline_file_backend_free(TamgaOfflineFileBackend *backend) {
    if (backend == NULL) {
        return;
    }
    tamga_free(backend->dir);
    tamga_free(backend->path);
    tamga_free(backend);
}

TamgaOfflineStateStatus tamga_offline_file_backend_load(void *self,
                                                        TamgaOfflineStateResult *result) {
    const TamgaOfflineFileBackend *backend = (const TamgaOfflineFileBackend *)self;
    unsigned char *bytes = NULL;
    size_t len = 0u;
    TamgaOfflineStateStatus status = tamga_offline_fs_load(
        backend->path, &bytes, &len, result->message, sizeof(result->message));

    if (status == TAMGA_OFFLINE_STATE_OK) {
        tamga_offline_state_result_adopt(result, bytes, len);
    }
    return status;
}

TamgaOfflineStateStatus tamga_offline_file_backend_store(void *self, const unsigned char *bytes,
                                                         size_t len,
                                                         TamgaOfflineStateResult *result) {
    const TamgaOfflineFileBackend *backend = (const TamgaOfflineFileBackend *)self;

    return tamga_offline_fs_store(backend->dir, backend->path, bytes, len, result->message,
                                  sizeof(result->message));
}

/* --- the default directory --------------------------------------------------- */

static const char *non_empty_env(const char *name) {
    const char *value = getenv(name);

    return (value != NULL && value[0] != '\0') ? value : NULL;
}

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__ANDROID__)
static bool is_absolute(const char *path) {
    return path[0] == '/';
}
#endif

/* The per-user data directory the platform keeps application data in, or NULL. */
static char *default_base(void) {
#if defined(__ANDROID__)
    return NULL;
#elif defined(_WIN32)
    const char *base = non_empty_env("LOCALAPPDATA");

    return base != NULL ? tamga_strdup(base) : NULL;
#elif defined(__APPLE__)
#if TARGET_OS_IPHONE
    return NULL;
#else
    const char *home = non_empty_env("HOME");

    return home != NULL ? join_path(home, "Library/Application Support") : NULL;
#endif
#else
    const char *xdg = non_empty_env("XDG_DATA_HOME");
    const char *home;

    if (xdg != NULL && is_absolute(xdg)) {
        return tamga_strdup(xdg);
    }
    home = non_empty_env("HOME");
    return home != NULL ? join_path(home, ".local/share") : NULL;
#endif
}

TamgaErrorCode tamga_offline_default_state_dir(const char *account_id, const char *product_id,
                                               char **out_dir) {
    char account[TAMGA_UUID_STRING_SIZE];
    char product[TAMGA_UUID_STRING_SIZE];
    char *base;
    char *tamga;
    char *with_account;
    char *dir;

    tamga_error_clear();
    if (out_dir == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_dir = NULL;
    if (account_id == NULL || product_id == NULL || !tamga_uuid_normalize(account_id, account) ||
        !tamga_uuid_normalize(product_id, product)) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID,
                               "the account and product identifiers must be UUIDs");
    }
    base = default_base();
    if (base == NULL) {
        return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID,
                               "this platform has no default state directory (or its environment "
                               "variable is unset); pass state_dir");
    }
    tamga = join_path(base, "tamga");
    with_account = tamga != NULL ? join_path(tamga, account) : NULL;
    dir = with_account != NULL ? join_path(with_account, product) : NULL;
    tamga_free(base);
    tamga_free(tamga);
    tamga_free(with_account);
    if (dir == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the state directory");
    }
    *out_dir = dir;
    return TAMGA_OK;
}
