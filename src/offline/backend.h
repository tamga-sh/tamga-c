/*
 * backend.h -- the result object a state backend callback fills in, and the
 * built-in file backend.
 */
#ifndef TAMGA_OFFLINE_BACKEND_H
#define TAMGA_OFFLINE_BACKEND_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"

#define TAMGA_OFFLINE_STATE_FILE_NAME "offline-state-c-v1.bin"
#define TAMGA_OFFLINE_STATE_MESSAGE_CAP 256u

struct TamgaOfflineStateResult {
    unsigned char *bytes;
    size_t len;
    bool has_bytes;
    char message[TAMGA_OFFLINE_STATE_MESSAGE_CAP];
};

void tamga_offline_state_result_init(TamgaOfflineStateResult *result);
/** Releases the bytes (zeroed first: they are a sealed record, not a secret,
 *  but there is no reason to leave them behind). */
void tamga_offline_state_result_clear(TamgaOfflineStateResult *result);
/** Takes ownership of a tamga_malloc'd buffer. */
void tamga_offline_state_result_adopt(TamgaOfflineStateResult *result, unsigned char *bytes,
                                      size_t len);

/* --- the file backend ------------------------------------------------------- */

typedef struct TamgaOfflineFileBackend {
    char *dir; /* absolute (A32) */
    char *path;
} TamgaOfflineFileBackend;

/** A backend keeping its file in `dir` (created on first write). */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_file_backend_new(const char *dir,
                                                              TamgaOfflineFileBackend **out);
/** As tamga_offline_file_backend_new() with another record name. */
TAMGA_NODISCARD TamgaErrorCode tamga_offline_file_backend_new_named(const char *dir,
                                                                    const char *file_name,
                                                                    TamgaOfflineFileBackend **out);
void tamga_offline_file_backend_free(TamgaOfflineFileBackend *backend);

TamgaOfflineStateStatus tamga_offline_file_backend_load(void *self,
                                                        TamgaOfflineStateResult *result);
TamgaOfflineStateStatus tamga_offline_file_backend_store(void *self, const unsigned char *bytes,
                                                         size_t len,
                                                         TamgaOfflineStateResult *result);

/*
 * The platform half, in file_backend_posix.c or file_backend_windows.c. A
 * failure message goes into `message` (capacity `cap`) and never holds record
 * bytes.
 *
 * load: reads at most TAMGA_OFFLINE_MAX_STATE_BYTES from a regular file; never
 *   follows a symbolic link; a directory, link, FIFO or oversize file is
 *   INVALID, a missing file is EMPTY.
 * store: writes `dir`/`path` atomically (temp file in the same directory, flush,
 *   rename), creating `dir` private. A symbolic link at `path` is replaced (the
 *   link itself, never its target); any other non-regular entry is never
 *   replaced or deleted.
 */
TamgaOfflineStateStatus tamga_offline_fs_load(const char *path, unsigned char **out,
                                              size_t *out_len, char *message, size_t cap);
TamgaOfflineStateStatus tamga_offline_fs_store(const char *dir, const char *path,
                                               const unsigned char *bytes, size_t len,
                                               char *message, size_t cap);

/*
 * The state directory's advisory lock (A27): `flock` on a sibling lock file, or
 * LockFileEx on Windows. A holder serialises every read-modify-write of the
 * record across threads and processes; the kernel drops it with the process, so
 * a crashed holder never strands the directory. Polls for up to `timeout_ms`,
 * then fails with a message that says the directory is locked; a file system
 * that cannot lock fails too, never silently unlocked. The lock file is opened
 * without following links or blocking and must be a regular file (mode 0600).
 * With `create_dir` false a missing directory is not made: nothing exists to
 * protect, so the call succeeds with `*out` NULL.
 */
typedef struct TamgaOfflineFsLock TamgaOfflineFsLock;

TamgaOfflineStateStatus tamga_offline_fs_lock(const char *dir, bool create_dir, int timeout_ms,
                                              TamgaOfflineFsLock **out, char *message, size_t cap);
/** Releases and frees the lock; NULL is fine. */
void tamga_offline_fs_unlock(TamgaOfflineFsLock *lock);

#endif /* TAMGA_OFFLINE_BACKEND_H */
