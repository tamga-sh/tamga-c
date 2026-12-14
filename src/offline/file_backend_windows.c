/*
 * file_backend_windows.c -- the state file on Windows.
 *
 * The same contract as file_backend_posix.c: a temp file in the same
 * directory, flushed and moved over the state file, never following a reparse
 * point (a symbolic link or junction) and never replacing or deleting a
 * directory or other non-regular entry. A move over a state file that another
 * process holds open for an instant (an antivirus scan, a backup) fails with
 * access denied or a sharing violation, so it is retried briefly.
 */
#include "offline/backend.h"

#if defined(_WIN32)

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

#include "offline/state.h"
#include "tamga_mem.h"
#include "util/hex.h"
#include "util/random.h"

#define TEMP_PREFIX L".offline-state-c-v1.bin."
#define TEMP_SUFFIX L".tmp"
#define TEMP_PATTERN L".offline-state-c-v1.bin.*.tmp"
#define RENAME_ATTEMPTS 5
#define RENAME_RETRY_DELAY_MS 50u
/* 60 seconds in FILETIME units (100 ns). */
#define STALE_TEMP_AGE_TICKS ((ULONGLONG)60u * 10000000u)

static void say(char *message, size_t cap, const char *what, DWORD code) {
    if (cap > 0u) {
        (void)snprintf(message, cap, "%s (Windows error %lu)", what, (unsigned long)code);
    }
}

static wchar_t *to_wide(const char *utf8) {
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    wchar_t *wide;

    if (needed <= 0) {
        return NULL;
    }
    wide = (wchar_t *)tamga_malloc((size_t)needed * sizeof(wchar_t));
    if (wide == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, wide, needed) <= 0) {
        tamga_free(wide);
        return NULL;
    }
    return wide;
}

static bool is_not_found(DWORD code) {
    return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
}

static const char *describe_attributes(DWORD attributes) {
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
        return "the state path is a symbolic link or junction";
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
        return "the state path is a directory";
    }
    return "the state path is not a regular file";
}

static bool is_regular(DWORD attributes) {
    return (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0u;
}

TamgaOfflineStateStatus tamga_offline_fs_load(const char *path, unsigned char **out,
                                              size_t *out_len, char *message, size_t cap) {
    wchar_t *wide = to_wide(path);
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file;
    LARGE_INTEGER size;
    unsigned char *buf;
    size_t total = 0u;

    if (wide == NULL) {
        say(message, cap, "the state path is not valid UTF-8", 0u);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    /* Everything is decided on the opened handle (never an earlier look at the
     * path), so a state file a concurrent store legitimately renamed over it is
     * not mistaken for tampering. */
    file = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING,
                       FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    tamga_free(wide);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD code = GetLastError();

        if (is_not_found(code)) {
            return TAMGA_OFFLINE_STATE_EMPTY;
        }
        say(message, cap, "cannot open the state file", code);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (!GetFileInformationByHandle(file, &info)) {
        DWORD code = GetLastError();

        (void)CloseHandle(file);
        say(message, cap, "cannot inspect the state file", code);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (!is_regular(info.dwFileAttributes)) {
        (void)CloseHandle(file);
        say(message, cap, describe_attributes(info.dwFileAttributes), 0u);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        (ULONGLONG)size.QuadPart > TAMGA_OFFLINE_MAX_STATE_BYTES) {
        (void)CloseHandle(file);
        say(message, cap, "the state file is not a regular file or is larger than 2 MiB", 0u);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    buf = (unsigned char *)tamga_malloc((size_t)size.QuadPart + 1u);
    if (buf == NULL) {
        (void)CloseHandle(file);
        say(message, cap, "out of memory reading the state file", 0u);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    while (total < (size_t)size.QuadPart + 1u) {
        DWORD got = 0u;
        size_t want = ((size_t)size.QuadPart + 1u) - total;

        if (!ReadFile(file, buf + total, (DWORD)want, &got, NULL)) {
            DWORD code = GetLastError();

            (void)CloseHandle(file);
            tamga_free(buf);
            say(message, cap, "cannot read the state file", code);
            return TAMGA_OFFLINE_STATE_ERROR;
        }
        if (got == 0u) {
            break;
        }
        total += (size_t)got;
    }
    (void)CloseHandle(file);
    if (total > (size_t)size.QuadPart) {
        tamga_free(buf);
        say(message, cap, "the state file changed while it was being read", 0u);
        return TAMGA_OFFLINE_STATE_INVALID;
    }
    *out = buf;
    *out_len = total;
    return TAMGA_OFFLINE_STATE_OK;
}

/* Creates `dir` and any missing parent. Returns 0 or a Windows error code. */
static DWORD make_dir(const wchar_t *dir) {
    size_t len = wcslen(dir);
    wchar_t *copy = (wchar_t *)tamga_malloc((len + 1u) * sizeof(wchar_t));
    size_t i;
    DWORD result = 0u;
    DWORD attributes;

    if (copy == NULL) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    memcpy(copy, dir, (len + 1u) * sizeof(wchar_t));
    for (i = 1u; i < len && result == 0u; i++) {
        if (copy[i] == L'\\' || copy[i] == L'/') {
            wchar_t saved = copy[i];

            /* "C:\" and a UNC root cannot be created and need not be. */
            if (copy[i - 1u] != L':' && copy[i - 1u] != L'\\' && copy[i - 1u] != L'/') {
                copy[i] = L'\0';
                if (!CreateDirectoryW(copy, NULL) && GetLastError() != ERROR_ALREADY_EXISTS &&
                    GetLastError() != ERROR_ACCESS_DENIED) {
                    result = GetLastError();
                }
                copy[i] = saved;
            }
        }
    }
    if (result == 0u && !CreateDirectoryW(copy, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        result = GetLastError();
    }
    if (result == 0u) {
        attributes = GetFileAttributesW(copy);
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0u) {
            result = ERROR_DIRECTORY;
        }
    }
    tamga_free(copy);
    return result;
}

static void sweep_stale_temp_files(const wchar_t *dir) {
    size_t dir_len = wcslen(dir);
    size_t pattern_len = wcslen(TEMP_PATTERN);
    wchar_t *pattern = (wchar_t *)tamga_malloc((dir_len + 1u + pattern_len + 1u) * sizeof(wchar_t));
    WIN32_FIND_DATAW found;
    HANDLE handle;
    FILETIME now_ft;
    ULARGE_INTEGER now;
    size_t seen = 0u;

    if (pattern == NULL) {
        return;
    }
    memcpy(pattern, dir, dir_len * sizeof(wchar_t));
    pattern[dir_len] = L'\\';
    memcpy(pattern + dir_len + 1u, TEMP_PATTERN, (pattern_len + 1u) * sizeof(wchar_t));
    GetSystemTimeAsFileTime(&now_ft);
    now.LowPart = now_ft.dwLowDateTime;
    now.HighPart = now_ft.dwHighDateTime;
    handle = FindFirstFileW(pattern, &found);
    tamga_free(pattern);
    if (handle == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        ULARGE_INTEGER written;

        written.LowPart = found.ftLastWriteTime.dwLowDateTime;
        written.HighPart = found.ftLastWriteTime.dwHighDateTime;
        if (is_regular(found.dwFileAttributes) && now.QuadPart > written.QuadPart &&
            now.QuadPart - written.QuadPart > STALE_TEMP_AGE_TICKS) {
            size_t name_len = wcslen(found.cFileName);
            wchar_t *candidate =
                (wchar_t *)tamga_malloc((dir_len + 1u + name_len + 1u) * sizeof(wchar_t));

            if (candidate != NULL) {
                memcpy(candidate, dir, dir_len * sizeof(wchar_t));
                candidate[dir_len] = L'\\';
                memcpy(candidate + dir_len + 1u, found.cFileName,
                       (name_len + 1u) * sizeof(wchar_t));
                (void)DeleteFileW(candidate);
                tamga_free(candidate);
            }
        }
    } while (FindNextFileW(handle, &found) && seen++ < 4096u);
    (void)FindClose(handle);
}

static bool write_all(HANDLE file, const unsigned char *bytes, size_t len) {
    size_t done = 0u;

    while (done < len) {
        DWORD wrote = 0u;
        size_t want = len - done;

        if (want > 0x40000000u) {
            want = 0x40000000u;
        }
        if (!WriteFile(file, bytes + done, (DWORD)want, &wrote, NULL) || wrote == 0u) {
            return false;
        }
        done += (size_t)wrote;
    }
    return true;
}

TamgaOfflineStateStatus tamga_offline_fs_store(const char *dir, const char *path,
                                               const unsigned char *bytes, size_t len,
                                               char *message, size_t cap) {
    wchar_t *wdir = to_wide(dir);
    wchar_t *wpath = to_wide(path);
    wchar_t *temp = NULL;
    WIN32_FILE_ATTRIBUTE_DATA existing;
    unsigned char suffix[8];
    char hex[(2u * sizeof(suffix)) + 1u];
    wchar_t whex[(2u * sizeof(suffix)) + 1u];
    size_t dir_len;
    size_t temp_cap;
    size_t used;
    size_t i;
    HANDLE file;
    DWORD code = 0u;
    int attempt;
    TamgaOfflineStateStatus status = TAMGA_OFFLINE_STATE_ERROR;

    if (wdir == NULL || wpath == NULL) {
        say(message, cap, "the state path is not valid UTF-8", 0u);
        goto done;
    }
    /* Never replace, and never delete, something that is neither a regular file
     * nor a link: a file link is renamed over itself, never followed (A30). */
    if (GetFileAttributesExW(wpath, GetFileExInfoStandard, &existing) &&
        !is_regular(existing.dwFileAttributes) &&
        !(((existing.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) &&
          ((existing.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0u))) {
        if (cap > 0u) {
            (void)snprintf(message, cap,
                           "%s: %s; the SDK never deletes it, remove it by hand and retry", path,
                           describe_attributes(existing.dwFileAttributes));
        }
        goto done;
    }
    code = make_dir(wdir);
    if (code != 0u) {
        say(message, cap, "cannot create the state directory", code);
        goto done;
    }
    sweep_stale_temp_files(wdir);
    if (!tamga_os_random(suffix, sizeof(suffix))) {
        say(message, cap, "the operating system's random number generator failed", 0u);
        goto done;
    }
    tamga_hex_encode(suffix, sizeof(suffix), hex);
    for (i = 0u; i < sizeof(hex); i++) {
        whex[i] = (wchar_t)(unsigned char)hex[i];
    }
    dir_len = wcslen(wdir);
    temp_cap = dir_len + 1u + wcslen(TEMP_PREFIX) + wcslen(whex) + wcslen(TEMP_SUFFIX) + 1u;
    temp = (wchar_t *)tamga_malloc(temp_cap * sizeof(wchar_t));
    if (temp == NULL) {
        say(message, cap, "out of memory writing the state file", 0u);
        goto done;
    }
    memcpy(temp, wdir, dir_len * sizeof(wchar_t));
    used = dir_len;
    temp[used++] = L'\\';
    memcpy(temp + used, TEMP_PREFIX, wcslen(TEMP_PREFIX) * sizeof(wchar_t));
    used += wcslen(TEMP_PREFIX);
    memcpy(temp + used, whex, wcslen(whex) * sizeof(wchar_t));
    used += wcslen(whex);
    memcpy(temp + used, TEMP_SUFFIX, (wcslen(TEMP_SUFFIX) + 1u) * sizeof(wchar_t));

    file = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        say(message, cap, "cannot create a temporary file in the state directory", GetLastError());
        goto done;
    }
    if (!write_all(file, bytes, len) || !FlushFileBuffers(file)) {
        code = GetLastError();
        (void)CloseHandle(file);
        (void)DeleteFileW(temp);
        say(message, cap, "cannot write the state file", code);
        goto done;
    }
    (void)CloseHandle(file);
    for (attempt = 0; attempt < RENAME_ATTEMPTS; attempt++) {
        if (MoveFileExW(temp, wpath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            status = TAMGA_OFFLINE_STATE_OK;
            break;
        }
        code = GetLastError();
        if ((code != ERROR_ACCESS_DENIED && code != ERROR_SHARING_VIOLATION) ||
            attempt + 1 == RENAME_ATTEMPTS) {
            break;
        }
        Sleep(RENAME_RETRY_DELAY_MS);
    }
    if (status != TAMGA_OFFLINE_STATE_OK) {
        (void)DeleteFileW(temp);
        say(message, cap, "cannot replace the state file", code);
    }

done:
    tamga_free(wdir);
    tamga_free(wpath);
    tamga_free(temp);
    return status;
}

#define LOCK_FILE_NAME L".offline-state-v1.lock"
#define LOCK_POLL_MS 5

struct TamgaOfflineFsLock {
    HANDLE file;
};

TamgaOfflineStateStatus tamga_offline_fs_lock(const char *dir, bool create_dir, int timeout_ms,
                                              TamgaOfflineFsLock **out, char *message, size_t cap) {
    wchar_t *wdir = to_wide(dir);
    wchar_t *path = NULL;
    TamgaOfflineFsLock *lock = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    OVERLAPPED range;
    size_t dir_len;
    size_t name_len = wcslen(LOCK_FILE_NAME);
    DWORD code;
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)(timeout_ms > 0 ? timeout_ms : 0);

    *out = NULL;
    if (wdir == NULL) {
        say(message, cap, "the state path is not valid UTF-8", 0u);
        return TAMGA_OFFLINE_STATE_ERROR;
    }
    if (create_dir) {
        code = make_dir(wdir);
        if (code != 0u) {
            say(message, cap, "cannot create the state directory", code);
            tamga_free(wdir);
            return TAMGA_OFFLINE_STATE_ERROR;
        }
    }
    dir_len = wcslen(wdir);
    path = (wchar_t *)tamga_malloc((dir_len + 1u + name_len + 1u) * sizeof(wchar_t));
    lock = (TamgaOfflineFsLock *)tamga_calloc(1u, sizeof(*lock));
    if (path == NULL || lock == NULL) {
        say(message, cap, "out of memory locking the state directory", 0u);
        goto fail;
    }
    memcpy(path, wdir, dir_len * sizeof(wchar_t));
    path[dir_len] = L'\\';
    memcpy(path + dir_len + 1u, LOCK_FILE_NAME, (name_len + 1u) * sizeof(wchar_t));
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        code = GetLastError();
        if (!create_dir && (code == ERROR_PATH_NOT_FOUND || code == ERROR_FILE_NOT_FOUND)) {
            /* No directory yet: no record to protect. */
            tamga_free(wdir);
            tamga_free(path);
            tamga_free(lock);
            return TAMGA_OFFLINE_STATE_OK;
        }
        say(message, cap, "cannot open the lock file in the state directory", code);
        goto fail;
    }
    if (GetFileType(file) != FILE_TYPE_DISK) {
        say(message, cap, "the lock file is not a regular file", 0u);
        goto fail;
    }
    for (;;) {
        memset(&range, 0, sizeof(range));
        if (LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0u, 1u, 0u,
                       &range)) {
            break;
        }
        code = GetLastError();
        if (code != ERROR_LOCK_VIOLATION) {
            say(message, cap, "cannot lock the state directory", code);
            goto fail;
        }
        if (GetTickCount64() >= deadline) {
            say(message, cap, "the state directory is locked by another holder", 0u);
            goto fail;
        }
        Sleep(LOCK_POLL_MS);
    }
    lock->file = file;
    *out = lock;
    tamga_free(wdir);
    tamga_free(path);
    return TAMGA_OFFLINE_STATE_OK;

fail:
    if (file != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(file);
    }
    tamga_free(wdir);
    tamga_free(path);
    tamga_free(lock);
    return TAMGA_OFFLINE_STATE_ERROR;
}

void tamga_offline_fs_unlock(TamgaOfflineFsLock *lock) {
    OVERLAPPED range;

    if (lock == NULL) {
        return;
    }
    memset(&range, 0, sizeof(range));
    (void)UnlockFileEx(lock->file, 0u, 1u, 0u, &range);
    (void)CloseHandle(lock->file);
    tamga_free(lock);
}

#endif /* _WIN32 */
