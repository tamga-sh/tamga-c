/*
 * The state file backend with its system calls made to fail: a full disk, a read
 * error, a file system that cannot lock, and an allocator that runs out. Every
 * one must come back as a backend error that names what failed, leave the
 * previous record in place, and leave no temp file or lock behind.
 *
 * Built with TAMGA_FS_FAULT_SEAM so file_backend_posix.c calls the wrappers of
 * tests/support/offline_fs_fault_seam.h.
 */
#include "tamga_test.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "offline/backend.h"
#include "offline/offline_fs_util.h"
#include "support/failing_alloc.h"
#include "support/offline_fs_fault_seam.h"
#include "tamga_mem.h"

#define MSG 512

static const unsigned char RECORD[] = "sealed-record";

static void paths(char *dir, size_t dir_cap, char *state, size_t state_cap) {
    TT_ASSERT(ot_make_temp_dir(dir, dir_cap));
    (void)snprintf(state, state_cap, "%s" OT_SEP "state.bin", dir);
}

static size_t entries(const char *dir) {
    DIR *d = opendir(dir);
    const struct dirent *e;
    size_t n = 0u;

    while (d != NULL && (e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') {
            n++;
        }
    }
    if (d != NULL) {
        (void)closedir(d);
    }
    return n;
}

static TamgaOfflineStateStatus store(const char *dir, const char *state, char *msg) {
    return tamga_offline_fs_store(dir, state, RECORD, sizeof(RECORD) - 1u, msg, MSG);
}

static TamgaOfflineStateStatus load(const char *state, char *msg) {
    unsigned char *bytes = NULL;
    size_t len = 0u;
    TamgaOfflineStateStatus status = tamga_offline_fs_load(state, &bytes, &len, msg, MSG);

    tamga_free(bytes);
    return status;
}

TT_TEST(a_failed_write_fsync_or_rename_is_a_named_backend_error_and_leaves_no_temp_file) {
    char dir[512];
    char state[640];
    char msg[MSG];
    static const struct {
        FsFaultOp op;
        int err;
        const char *needle;
    } faults[] = {
        {FS_FAULT_WRITE, ENOSPC, "cannot write the state file"},
        {FS_FAULT_FSYNC, EIO, "cannot write the state file"},
        {FS_FAULT_RENAME, EXDEV, "cannot replace"},
    };
    size_t i;

    paths(dir, sizeof(dir), state, sizeof(state));
    TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_OK);
    for (i = 0u; i < sizeof(faults) / sizeof(faults[0]); i++) {
        fs_fault_arm(faults[i].op, 1u, faults[i].err);
        TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_NOT_NULL(strstr(msg, faults[i].needle));
        fs_fault_disarm();
        /* The earlier record is intact and nothing else is left in the directory. */
        TT_ASSERT_EQ_SIZE(entries(dir), 1u);
        TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_OK);
    }
    ot_remove_tree(dir);
}

TT_TEST(a_failed_stat_or_read_is_a_named_backend_error) {
    char dir[512];
    char state[640];
    char msg[MSG];

    paths(dir, sizeof(dir), state, sizeof(state));
    TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_OK);

    fs_fault_arm(FS_FAULT_FSTAT, 1u, EIO);
    TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(msg, "cannot inspect"));
    fs_fault_disarm();

    fs_fault_arm(FS_FAULT_READ, 1u, EIO);
    TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NOT_NULL(strstr(msg, "cannot read"));
    fs_fault_disarm();

    /* The file shrank under the reader: end of file before the size it had. */
    fs_fault_arm(FS_FAULT_READ_EOF, 1u, 0);
    TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_OK);
    fs_fault_disarm();
    ot_remove_tree(dir);
}

TT_TEST(a_regular_state_file_that_fails_to_open_is_a_backend_error_never_tampered) {
    char dir[512];
    char state[640];
    char msg[MSG];
    static const int errnos[] = {ENXIO, ENODEV, EOPNOTSUPP, ELOOP};
    size_t i;

    /* A30b: a flaky mount must not send the owner to the recovery that overwrites the record. */
    paths(dir, sizeof(dir), state, sizeof(state));
    TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_OK);
    for (i = 0u; i < sizeof(errnos) / sizeof(errnos[0]); i++) {
        fs_fault_arm(FS_FAULT_OPEN, 1u, errnos[i]);
        TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_NOT_NULL(strstr(msg, "cannot open"));
        fs_fault_disarm();
    }
    ot_remove_tree(dir);
}

TT_TEST(a_file_system_that_cannot_lock_fails_closed_with_a_clear_error) {
    char dir[512];
    char state[640];
    char msg[MSG];
    TamgaOfflineFsLock *lock = NULL;

    paths(dir, sizeof(dir), state, sizeof(state));
    fs_fault_arm(FS_FAULT_FLOCK, 1u, ENOLCK);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 50, &lock, msg, MSG),
                     TAMGA_OFFLINE_STATE_ERROR);
    TT_ASSERT_NULL(lock);
    TT_ASSERT_NOT_NULL(strstr(msg, "cannot lock"));
    fs_fault_disarm();
    /* An interrupted attempt is retried against the one deadline, then succeeds. */
    fs_fault_arm(FS_FAULT_FLOCK, 1u, EINTR);
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 2000, &lock, msg, MSG),
                     TAMGA_OFFLINE_STATE_OK);
    TT_ASSERT_NOT_NULL(lock);
    tamga_offline_fs_unlock(lock);
    fs_fault_disarm();
    ot_remove_tree(dir);
}

TT_TEST(every_allocation_the_backend_makes_can_fail_cleanly) {
    char dir[512];
    char state[640];
    char msg[MSG];
    TamgaOfflineFsLock *lock = NULL;
    unsigned long n;
    unsigned long total;

    paths(dir, sizeof(dir), state, sizeof(state));
    TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_OK);

    tamga_test_alloc_reset();
    (void)load(state, msg);
    total = tamga_test_alloc_calls;
    for (n = 1u; n <= total; n++) {
        tamga_test_alloc_reset();
        tamga_test_alloc_fail_at = n;
        TT_ASSERT_EQ_INT(load(state, msg), TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_EQ_INT((int)tamga_test_alloc_live, 0);
    }

    tamga_test_alloc_reset();
    (void)store(dir, state, msg);
    total = tamga_test_alloc_calls;
    for (n = 1u; n <= total; n++) {
        tamga_test_alloc_reset();
        tamga_test_alloc_fail_at = n;
        TT_ASSERT_EQ_INT(store(dir, state, msg), TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_EQ_INT((int)tamga_test_alloc_live, 0);
    }
    TT_ASSERT_EQ_SIZE(entries(dir), 1u);

    tamga_test_alloc_reset();
    TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 50, &lock, msg, MSG), TAMGA_OFFLINE_STATE_OK);
    tamga_offline_fs_unlock(lock);
    total = tamga_test_alloc_calls;
    for (n = 1u; n <= total; n++) {
        tamga_test_alloc_reset();
        tamga_test_alloc_fail_at = n;
        TT_ASSERT_EQ_INT(tamga_offline_fs_lock(dir, true, 50, &lock, msg, MSG),
                         TAMGA_OFFLINE_STATE_ERROR);
        TT_ASSERT_EQ_INT((int)tamga_test_alloc_live, 0);
    }
    tamga_test_alloc_reset();
    ot_remove_tree(dir);
}

int main(void) {
    TT_RUN(a_failed_write_fsync_or_rename_is_a_named_backend_error_and_leaves_no_temp_file);
    TT_RUN(a_regular_state_file_that_fails_to_open_is_a_backend_error_never_tampered);
    TT_RUN(a_failed_stat_or_read_is_a_named_backend_error);
    TT_RUN(a_file_system_that_cannot_lock_fails_closed_with_a_clear_error);
    TT_RUN(every_allocation_the_backend_makes_can_fail_cleanly);
    return TT_SUMMARY();
}
