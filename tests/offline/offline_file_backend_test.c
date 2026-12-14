/*
 * The state file backend: atomic writes, permissions, refusal to follow links or
 * touch non-regular entries, the size cap, and the temp-file sweep.
 */
#include "offline_fs_util.h"
#include "offline_test_util.h"

#include "offline/backend.h"
#include "offline/state.h"
#include "tamga_mem.h"

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#endif

static TamgaOfflineFileBackend *backend_in(const char *dir) {
    TamgaOfflineFileBackend *backend = NULL;

    OT_CHECK(tamga_offline_file_backend_new(dir, &backend) == TAMGA_OK);
    return backend;
}

static TamgaOfflineStateStatus store_bytes(TamgaOfflineFileBackend *b, const char *text,
                                           char *message, size_t cap) {
    TamgaOfflineStateResult result;
    TamgaOfflineStateStatus status;

    tamga_offline_state_result_init(&result);
    status =
        tamga_offline_file_backend_store(b, (const unsigned char *)text, strlen(text), &result);
    if (message != NULL) {
        (void)snprintf(message, cap, "%s", result.message);
    }
    tamga_offline_state_result_clear(&result);
    return status;
}

/* Loads and compares with `expected` (NULL: expects the given non-OK status). */
static TamgaOfflineStateStatus load_text(TamgaOfflineFileBackend *b, char *out, size_t cap,
                                         size_t *out_len, char *message, size_t message_cap) {
    TamgaOfflineStateResult result;
    TamgaOfflineStateStatus status;

    tamga_offline_state_result_init(&result);
    status = tamga_offline_file_backend_load(b, &result);
    if (status == TAMGA_OFFLINE_STATE_OK && result.len < cap) {
        memcpy(out, result.bytes, result.len);
        out[result.len] = '\0';
        *out_len = result.len;
    }
    if (message != NULL) {
        (void)snprintf(message, message_cap, "%s", result.message);
    }
    tamga_offline_state_result_clear(&result);
    return status;
}

static void write_file(const char *path, const char *text, size_t len) {
    FILE *f = fopen(path, "wb");

    OT_CHECK(f != NULL);
    if (f != NULL) {
        OT_CHECK(fwrite(text, 1u, len, f) == len);
        (void)fclose(f);
    }
}

TT_TEST(a_record_round_trips_through_the_file) {
    char dir[512];
    char out[64];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_EMPTY);
    TT_ASSERT_EQ_INT(store_bytes(b, "first", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_STR(out, "first");
    TT_ASSERT_EQ_INT(store_bytes(b, "second, longer", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_STR(out, "second, longer");
    TT_ASSERT_EQ_STR(b->path + strlen(dir), OT_SEP TAMGA_OFFLINE_STATE_FILE_NAME);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(the_default_state_file_is_named_for_this_sdk) {
    char dir[512];
    char out[64];
    char other[600];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;

    /* A43: the name is wire-adjacent. Another SDK keeps its own record in the same
     * directory, so this one must neither read nor overwrite that file. */
    TT_ASSERT_EQ_STR(TAMGA_OFFLINE_STATE_FILE_NAME, "offline-state-c-v1.bin");
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(other, sizeof(other), "%s" OT_SEP "offline-state-rust-v1.bin", dir);
    write_file(other, "another sdk's record", 20u);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_STR(b->path + strlen(dir), OT_SEP "offline-state-c-v1.bin");
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_EMPTY);
    TT_ASSERT_EQ_INT(store_bytes(b, "ours", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_STR(out, "ours");
    {
        char kept[32] = {0};
        FILE *fp = fopen(other, "rb");

        TT_ASSERT_NOT_NULL(fp);
        TT_ASSERT_EQ_SIZE(fread(kept, 1u, sizeof(kept) - 1u, fp), 20u);
        (void)fclose(fp);
        TT_ASSERT_EQ_STR(kept, "another sdk's record");
    }
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(an_empty_file_loads_as_zero_bytes) {
    char dir[512];
    char path[600];
    char out[8];
    size_t len = 99u;
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(path, sizeof(path), "%s" OT_SEP TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    write_file(path, "", 0u);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_SIZE(len, 0u);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_store_that_cannot_land_reports_the_backend_failure_and_leaves_no_temp_file) {
    char dir[512];
    char blocker[600];
    char nested[700];
    char message[256];
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(blocker, sizeof(blocker), "%s" OT_SEP "a-file", dir);
    write_file(blocker, "x", 1u);
    /* The directory the record belongs in is a regular file. */
    (void)snprintf(nested, sizeof(nested), "%s" OT_SEP "sub", blocker);
    b = backend_in(nested);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(store_bytes(b, "data", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT(message[0] != '\0');
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(the_result_helpers_copy_and_bound_their_input) {
    TamgaOfflineStateResult result;
    char long_message[600];
    const unsigned char bytes[3] = {1u, 2u, 3u};

    tamga_offline_state_result_init(&result);
    TT_ASSERT_EQ_INT(tamga_offline_state_result_set_bytes(&result, bytes, 3u), TAMGA_OK);
    TT_ASSERT(result.has_bytes);
    TT_ASSERT_EQ_SIZE(result.len, 3u);
    TT_ASSERT(result.bytes != bytes);
    TT_ASSERT_EQ_INT(tamga_offline_state_result_set_bytes(&result, bytes, 2u), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(result.len, 2u);
    TT_ASSERT_EQ_INT(tamga_offline_state_result_set_bytes(&result, NULL, 0u), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(result.len, 0u);
    TT_ASSERT_EQ_INT(tamga_offline_state_result_set_bytes(&result, NULL, 5u),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_offline_state_result_set_bytes(NULL, bytes, 1u),
                     TAMGA_ERR_NULL_ARGUMENT);
    memset(long_message, 'm', sizeof(long_message) - 1u);
    long_message[sizeof(long_message) - 1u] = '\0';
    tamga_offline_state_result_set_message(&result, long_message);
    TT_ASSERT_EQ_SIZE(strlen(result.message), TAMGA_OFFLINE_STATE_MESSAGE_CAP - 1u);
    tamga_offline_state_result_set_message(&result, NULL);
    TT_ASSERT_EQ_SIZE(strlen(result.message), 0u);
    tamga_offline_state_result_set_message(NULL, "ignored");
    tamga_offline_state_result_clear(&result);
    TT_ASSERT_NULL(result.bytes);
}

TT_TEST(a_new_backend_needs_a_directory) {
    TamgaOfflineFileBackend *b = NULL;

    TT_ASSERT_EQ_INT(tamga_offline_file_backend_new(NULL, &b), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_file_backend_new("", &b), TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_file_backend_new("x", NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(b);
    tamga_offline_file_backend_free(NULL);
}

#if !defined(_WIN32)

static int mode_of(const char *path) {
    struct stat st;

    return lstat(path, &st) == 0 ? (int)(st.st_mode & 0777) : -1;
}

static size_t count_entries_with_prefix(const char *dir, const char *prefix) {
    DIR *handle = opendir(dir);
    const struct dirent *entry;
    size_t n = 0u;

    if (handle == NULL) {
        return 0u;
    }
    while ((entry = readdir(handle)) != NULL) {
        if (strncmp(entry->d_name, prefix, strlen(prefix)) == 0) {
            n++;
        }
    }
    (void)closedir(handle);
    return n;
}

TT_TEST(the_file_is_private_and_a_created_directory_chain_is_private_too) {
    char dir[512];
    char nested[700];
    char path[800];
    char level2[700];
    TamgaOfflineFileBackend *b;
    mode_t old = umask(0);

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(nested, sizeof(nested), "%s/a/b", dir);
    (void)snprintf(level2, sizeof(level2), "%s/a", dir);
    b = backend_in(nested);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(store_bytes(b, "x", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    (void)snprintf(path, sizeof(path), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, nested);
    TT_ASSERT_EQ_INT(mode_of(path), 0600);
    TT_ASSERT_EQ_INT(mode_of(nested), 0700);
    TT_ASSERT_EQ_INT(mode_of(level2), 0700);
    (void)umask(old);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(an_existing_directory_keeps_its_owners_mode) {
    char dir[512];
    char shared[600];
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(shared, sizeof(shared), "%s/shared", dir);
    TT_ASSERT_EQ_INT(mkdir(shared, 0755), 0);
    TT_ASSERT_EQ_INT(chmod(shared, 0755), 0);
    b = backend_in(shared);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(store_bytes(b, "x", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(mode_of(shared), 0755);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_successful_write_leaves_no_temp_file) {
    char dir[512];
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(store_bytes(b, "one", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(store_bytes(b, "two", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_SIZE(count_entries_with_prefix(dir, ".offline-state"), 0u);
    TT_ASSERT_EQ_SIZE(count_entries_with_prefix(dir, "offline-state"), 1u);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_symbolic_link_is_never_followed_and_a_store_replaces_the_link_itself) {
    char dir[512];
    char target[600];
    char link_path[600];
    char out[32];
    char message[256];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;
    FILE *f;
    char check[16] = "";

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(target, sizeof(target), "%s/elsewhere", dir);
    write_file(target, "target-bytes", 12u);
    (void)snprintf(link_path, sizeof(link_path), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    TT_ASSERT_EQ_INT(symlink(target, link_path), 0);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(message, "symbolic link"));
    /* A30: the link itself is renamed over, so the A1 recovery can succeed. */
    TT_ASSERT_EQ_INT(store_bytes(b, "replacement", message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    f = fopen(target, "rb");
    TT_ASSERT_NOT_NULL(f);
    TT_ASSERT_EQ_SIZE(fread(check, 1u, 12u, f), 12u);
    (void)fclose(f);
    TT_ASSERT_EQ_STR(check, "target-bytes");
    {
        struct stat st;

        TT_ASSERT_EQ_INT(lstat(link_path, &st), 0);
        TT_ASSERT(S_ISREG(st.st_mode));
    }
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_SIZE(len, 11u);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_directory_at_the_state_path_is_invalid_to_read_and_never_replaced) {
    char dir[512];
    char at[600];
    char message[256];
    char out[8];
    size_t len = 0u;
    struct stat st;
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(at, sizeof(at), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    TT_ASSERT_EQ_INT(mkdir(at, 0700), 0);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_INVALID);
    TT_ASSERT_EQ_INT(store_bytes(b, "x", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    /* A6b: the path is named and the way out is said. */
    TT_ASSERT_NOT_NULL(strstr(message, TAMGA_OFFLINE_STATE_FILE_NAME));
    TT_ASSERT_NOT_NULL(strstr(message, "remove it"));
    TT_ASSERT_EQ_INT(lstat(at, &st), 0);
    TT_ASSERT(S_ISDIR(st.st_mode));
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_fifo_at_the_state_path_does_not_block_the_read) {
    char dir[512];
    char at[600];
    char message[256];
    struct stat st;
    char out[8];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(at, sizeof(at), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    TT_ASSERT_EQ_INT(mkfifo(at, 0600), 0);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_INVALID);
    TT_ASSERT_EQ_INT(store_bytes(b, "x", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(message, TAMGA_OFFLINE_STATE_FILE_NAME));
    TT_ASSERT_EQ_INT(lstat(at, &st), 0);
    TT_ASSERT(S_ISFIFO(st.st_mode));
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_socket_at_the_state_path_is_invalid_to_read_and_never_replaced) {
    char dir[512];
    char at[600];
    char message[256];
    char out[8];
    size_t len = 0u;
    struct stat st;
    struct sockaddr_un addr;
    TamgaOfflineFileBackend *b;
    int sock;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(at, sizeof(at), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    TT_ASSERT(sock >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    TT_ASSERT(strlen(at) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, at, strlen(at) + 1u);
    TT_ASSERT_EQ_INT(bind(sock, (const struct sockaddr *)&addr, sizeof(addr)), 0);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_INVALID);
    TT_ASSERT_EQ_INT(store_bytes(b, "x", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(message, "remove it"));
    TT_ASSERT_EQ_INT(lstat(at, &st), 0);
    TT_ASSERT(S_ISSOCK(st.st_mode));
    (void)close(sock);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(the_directory_is_made_absolute_when_the_backend_is_built) {
    char dir[512];
    char cwd[1024];
    char old[1024];
    char message[256];
    TamgaOfflineFileBackend *b;
    char *base;

    /* A32: a later chdir() must not move the state. */
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    TT_ASSERT(getcwd(old, sizeof(old)) != NULL);
    TT_ASSERT_EQ_INT(chdir(dir), 0);
    b = backend_in("relative-state");
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT(b->dir[0] == '/');
    TT_ASSERT(b->path[0] == '/');
    TT_ASSERT_EQ_INT(chdir("/"), 0);
    TT_ASSERT_EQ_INT(store_bytes(b, "kept", message, sizeof(message)), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(chdir(old), 0);
    base = (char *)malloc(1100u);
    TT_ASSERT_NOT_NULL(base);
    (void)snprintf(base, 1100u, "%s/relative-state/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    TT_ASSERT_EQ_INT(mode_of(base) >= 0, 1);
    (void)cwd;
    free(base);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(the_lock_file_is_private_never_followed_and_never_made_in_a_missing_directory) {
    char dir[512];
    char missing[640];
    char lock_path[640];
    char message[256];
    char target[640];
    TamgaOfflineFsLock *lock = NULL;
    struct stat st;

    /* A35 */
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(missing, sizeof(missing), "%s/not-there", dir);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(missing, false, 100, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_NULL(lock);
    TT_ASSERT(lstat(missing, &st) != 0);

    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, false, 100, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_NOT_NULL(lock);
    tamga_offline_fs_unlock(lock);
    (void)snprintf(lock_path, sizeof(lock_path), "%s/.offline-state-v1.lock", dir);
    TT_ASSERT_EQ_INT(lstat(lock_path, &st), 0);
    TT_ASSERT(S_ISREG(st.st_mode));
    TT_ASSERT_EQ_INT((int)(st.st_mode & 0777), 0600);

    /* a link at the lock path is not followed */
    TT_ASSERT_EQ_INT(unlink(lock_path), 0);
    (void)snprintf(target, sizeof(target), "%s/elsewhere", dir);
    write_file(target, "precious", 8u);
    TT_ASSERT_EQ_INT(symlink(target, lock_path), 0);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, false, 100, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(lock);
    TT_ASSERT(strstr(message, "lock") != NULL);
    TT_ASSERT_EQ_INT(unlink(lock_path), 0);

    /* nor is a FIFO opened and waited on */
    TT_ASSERT_EQ_INT(mkfifo(lock_path, 0600), 0);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, false, 100, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(lock);
    ot_remove_tree(dir);
}

TT_TEST(the_state_lock_excludes_a_second_holder_until_it_is_released) {
    char dir[512];
    char message[256];
    TamgaOfflineFsLock *first = NULL;
    TamgaOfflineFsLock *second = NULL;

    /* A27 */
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 1000, &first, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_NOT_NULL(first);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 100, &second, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(second);
    TT_ASSERT_NOT_NULL(strstr(message, "locked"));
    /* A38: the wait is bounded by the deadline, neither skipped nor endless. */
    {
        struct timespec t0;
        struct timespec t1;
        long elapsed_ms;

        TT_ASSERT_EQ_INT(clock_gettime(CLOCK_MONOTONIC, &t0), 0);
        TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 300, &second, message, sizeof(message)),
                         TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_EQ_INT(clock_gettime(CLOCK_MONOTONIC, &t1), 0);
        elapsed_ms =
            ((long)(t1.tv_sec - t0.tv_sec) * 1000L) + ((t1.tv_nsec - t0.tv_nsec) / 1000000L);
        TT_ASSERT(elapsed_ms >= 290); /* the deadline is in whole milliseconds */
        TT_ASSERT(elapsed_ms < 5000);
        TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 0, &second, message, sizeof(message)),
                         TAMGA_OFFLINE_STATE_ERROR);
    }
    tamga_offline_fs_unlock(first);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 100, &second, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_OK);
    tamga_offline_fs_unlock(second);
    tamga_offline_fs_unlock(NULL);
    ot_remove_tree(dir);
}

TT_TEST(a_file_over_two_mebibytes_is_invalid_and_exactly_two_is_read) {
    char dir[512];
    char path[600];
    char out[8];
    size_t len = 0u;
    char message[256];
    TamgaOfflineFileBackend *b;
    TamgaOfflineStateResult result;
    unsigned char *big = (unsigned char *)calloc(TAMGA_OFFLINE_MAX_STATE_BYTES + 1u, 1u);

    TT_ASSERT_NOT_NULL(big);
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(path, sizeof(path), "%s/" TAMGA_OFFLINE_STATE_FILE_NAME, dir);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    write_file(path, (const char *)big, TAMGA_OFFLINE_MAX_STATE_BYTES + 1u);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(message, "2 MiB"));
    write_file(path, (const char *)big, TAMGA_OFFLINE_MAX_STATE_BYTES);
    tamga_offline_state_result_init(&result);
    TT_ASSERT_EQ_INT(tamga_offline_file_backend_load(b, &result), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_SIZE(result.len, TAMGA_OFFLINE_MAX_STATE_BYTES);
    tamga_offline_state_result_clear(&result);
    free(big);
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

static void set_age(const char *path, long seconds_ago) {
    struct timeval times[2];
    struct timeval now;

    (void)gettimeofday(&now, NULL);
    times[0].tv_sec = now.tv_sec - seconds_ago;
    times[0].tv_usec = 0;
    times[1] = times[0];
    OT_CHECK(utimes(path, times) == 0);
}

TT_TEST(a_leftover_temp_file_is_never_read_and_the_stale_ones_are_swept_on_the_next_write) {
    char dir[512];
    char stale[700];
    char fresh[700];
    char foreign[700];
    char lookalike_dir[700];
    char out[32];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(stale, sizeof(stale), "%s/.offline-state-c-v1.bin.0011223344556677.tmp", dir);
    (void)snprintf(fresh, sizeof(fresh), "%s/.offline-state-c-v1.bin.8899aabbccddeeff.tmp", dir);
    (void)snprintf(foreign, sizeof(foreign), "%s/.other-file.tmp", dir);
    (void)snprintf(lookalike_dir, sizeof(lookalike_dir), "%s/.offline-state-c-v1.bin.dir.tmp", dir);
    write_file(stale, "half-written", 12u);
    write_file(fresh, "being-written", 13u);
    write_file(foreign, "not ours", 8u);
    set_age(stale, 120);
    set_age(foreign, 120);
    TT_ASSERT_EQ_INT(mkdir(lookalike_dir, 0700), 0);
    set_age(lookalike_dir, 120);
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);

    /* The interrupted write left only temp files: nothing is stored. */
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_EMPTY);
    TT_ASSERT_EQ_INT(store_bytes(b, "real", NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_INT(access(stale, F_OK), -1);
    TT_ASSERT_EQ_INT(access(fresh, F_OK), 0);
    TT_ASSERT_EQ_INT(access(foreign, F_OK), 0);
    TT_ASSERT_EQ_INT(access(lookalike_dir, F_OK), 0);
    TT_ASSERT_EQ_INT(load_text(b, out, sizeof(out), &len, NULL, 0u), TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_EQ_STR(out, "real");
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

#if !defined(_WIN32)
TT_TEST(permission_failures_are_backend_errors_that_name_the_path) {
    char dir[512];
    char state[700];
    char message[512];
    char text[64];
    size_t len = 0u;
    TamgaOfflineFileBackend *b;
    TamgaOfflineFsLock *lock = NULL;

    /* Skipped when the process can ignore permissions (root). */
    if (geteuid() == 0) {
        return;
    }
    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(store_bytes(b, "data", message, sizeof(message)), TAMGA_OFFLINE_STATE_OK);
    (void)snprintf(state, sizeof(state), "%s", b->path);

    /* A file that cannot be opened for reading. */
    TT_ASSERT_EQ_INT(chmod(state, 0), 0);
    TT_ASSERT_EQ_INT(load_text(b, text, sizeof(text), &len, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(message, "cannot open"));
    TT_ASSERT_EQ_INT(chmod(state, 0600), 0);

    /* A directory the record cannot be written into, and one that cannot be locked in. */
    TT_ASSERT_EQ_INT(chmod(dir, 0500), 0);
    TT_ASSERT_EQ_INT(store_bytes(b, "more", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(message, "cannot create a temporary file"));
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 50, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(lock);
    TT_ASSERT_NOT_NULL(strstr(message, "lock"));
    TT_ASSERT_EQ_INT(chmod(dir, 0700), 0);

    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}

TT_TEST(a_state_directory_that_cannot_be_created_is_a_backend_error) {
    char dir[512];
    char blocker[600];
    char nested[700];
    char message[512];
    TamgaOfflineFsLock *lock = NULL;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    (void)snprintf(blocker, sizeof(blocker), "%s" OT_SEP "a-file", dir);
    write_file(blocker, "x", 1u);
    (void)snprintf(nested, sizeof(nested), "%s" OT_SEP "sub", blocker);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(nested, true, 50, &lock, message, sizeof(message)),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(lock);
    TT_ASSERT_NOT_NULL(strstr(message, "cannot create the state directory"));
    ot_remove_tree(dir);
}

TT_TEST(a_state_path_that_is_a_directory_cannot_be_replaced_and_is_named) {
    char dir[512];
    char message[512];
    TamgaOfflineFileBackend *b;

    TT_ASSERT(ot_make_temp_dir(dir, sizeof(dir)));
    b = backend_in(dir);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(mkdir(b->path, 0700), 0);
    TT_ASSERT_EQ_INT(store_bytes(b, "data", message, sizeof(message)), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(message, b->path));
    tamga_offline_file_backend_free(b);
    ot_remove_tree(dir);
}
#endif

TT_TEST(the_default_state_directory_follows_the_platform_convention) {
    char *dir = NULL;
    const char *account = "01936F3E-0000-7000-8000-00000000A001";
    const char *product = "01936f3e-0000-7000-8000-00000000d001";
    const char *old_home = getenv("HOME");
    const char *old_xdg = getenv("XDG_DATA_HOME");
    char saved_home[512] = "";
    char saved_xdg[512] = "";
    int had_xdg = old_xdg != NULL;

    if (old_home != NULL) {
        (void)snprintf(saved_home, sizeof(saved_home), "%s", old_home);
    }
    if (old_xdg != NULL) {
        (void)snprintf(saved_xdg, sizeof(saved_xdg), "%s", old_xdg);
    }
    TT_ASSERT_EQ_INT(setenv("HOME", "/home/someone", 1), 0);
#if defined(__APPLE__)
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir), TAMGA_OK);
    TT_ASSERT_EQ_STR(dir, "/home/someone/Library/Application Support/tamga/"
                          "01936f3e-0000-7000-8000-00000000a001/"
                          "01936f3e-0000-7000-8000-00000000d001");
    tamga_free(dir);
#elif defined(__ANDROID__)
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
#else
    TT_ASSERT_EQ_INT(setenv("XDG_DATA_HOME", "/data/xdg", 1), 0);
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir), TAMGA_OK);
    TT_ASSERT_EQ_STR(dir, "/data/xdg/tamga/01936f3e-0000-7000-8000-00000000a001/"
                          "01936f3e-0000-7000-8000-00000000d001");
    tamga_free(dir);
    /* A relative XDG_DATA_HOME is ignored, as the XDG specification says. */
    TT_ASSERT_EQ_INT(setenv("XDG_DATA_HOME", "relative/dir", 1), 0);
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir), TAMGA_OK);
    TT_ASSERT_EQ_STR(dir, "/home/someone/.local/share/tamga/01936f3e-0000-7000-8000-00000000a001/"
                          "01936f3e-0000-7000-8000-00000000d001");
    tamga_free(dir);
    TT_ASSERT_EQ_INT(unsetenv("XDG_DATA_HOME"), 0);
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir), TAMGA_OK);
    TT_ASSERT_NOT_NULL(strstr(dir, "/.local/share/tamga/"));
    tamga_free(dir);
    TT_ASSERT_EQ_INT(unsetenv("HOME"), 0);
    dir = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, &dir),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_NULL(dir);
#endif
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir("nope", product, &dir),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, NULL, &dir),
                     TAMGA_ERR_OFFLINE_CONFIG_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_default_state_dir(account, product, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    if (old_home != NULL) {
        (void)setenv("HOME", saved_home, 1);
    }
    if (had_xdg) {
        (void)setenv("XDG_DATA_HOME", saved_xdg, 1);
    }
}

#endif /* !_WIN32 */

int main(void) {
    TT_RUN(a_record_round_trips_through_the_file);
    TT_RUN(the_default_state_file_is_named_for_this_sdk);
    TT_RUN(an_empty_file_loads_as_zero_bytes);
    TT_RUN(a_store_that_cannot_land_reports_the_backend_failure_and_leaves_no_temp_file);
    TT_RUN(the_result_helpers_copy_and_bound_their_input);
    TT_RUN(a_new_backend_needs_a_directory);
#if !defined(_WIN32)
    TT_RUN(the_file_is_private_and_a_created_directory_chain_is_private_too);
    TT_RUN(an_existing_directory_keeps_its_owners_mode);
    TT_RUN(a_successful_write_leaves_no_temp_file);
    TT_RUN(a_symbolic_link_is_never_followed_and_a_store_replaces_the_link_itself);
    TT_RUN(a_directory_at_the_state_path_is_invalid_to_read_and_never_replaced);
    TT_RUN(a_fifo_at_the_state_path_does_not_block_the_read);
    TT_RUN(a_socket_at_the_state_path_is_invalid_to_read_and_never_replaced);
    TT_RUN(the_directory_is_made_absolute_when_the_backend_is_built);
    TT_RUN(the_lock_file_is_private_never_followed_and_never_made_in_a_missing_directory);
    TT_RUN(the_state_lock_excludes_a_second_holder_until_it_is_released);
    TT_RUN(a_file_over_two_mebibytes_is_invalid_and_exactly_two_is_read);
    TT_RUN(a_leftover_temp_file_is_never_read_and_the_stale_ones_are_swept_on_the_next_write);
#if !defined(_WIN32)
    TT_RUN(permission_failures_are_backend_errors_that_name_the_path);
    TT_RUN(a_state_directory_that_cannot_be_created_is_a_backend_error);
    TT_RUN(a_state_path_that_is_a_directory_cannot_be_replaced_and_is_named);
#endif
    TT_RUN(the_default_state_directory_follows_the_platform_convention);
#endif
    return TT_SUMMARY();
}
