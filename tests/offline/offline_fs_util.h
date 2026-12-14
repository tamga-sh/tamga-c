/*
 * Scratch directories for the offline tests: created under the system temp
 * directory with an unpredictable name and removed, contents and all, by
 * ot_remove_tree().
 */
#ifndef TAMGA_OFFLINE_FS_UTIL_H
#define TAMGA_OFFLINE_FS_UTIL_H

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tamga_test.h"

#if defined(_WIN32)
#include <windows.h>
#define OT_SEP "\\"
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#define OT_SEP "/"
#endif

/* Creates a fresh empty directory; false on failure. */
TT_MAYBE_UNUSED static bool ot_make_temp_dir(char *out, size_t cap) {
#if defined(_WIN32)
    char base[MAX_PATH];
    DWORD n = GetTempPathA((DWORD)sizeof(base), base);
    static unsigned counter = 0u;

    if (n == 0u || n >= sizeof(base)) {
        return false;
    }
    counter++;
    (void)snprintf(out, cap, "%stamga-offline-%lu-%llu-%u", base,
                   (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64(),
                   counter);
    return CreateDirectoryA(out, NULL) != 0;
#else
    const char *tmp = getenv("TMPDIR");

    (void)snprintf(out, cap, "%s/tamga-offline-XXXXXX",
                   (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
    return mkdtemp(out) != NULL;
#endif
}

/* Removes `dir` and everything under it. Links are removed, never followed. */
TT_MAYBE_UNUSED static void ot_remove_tree(const char *dir) {
#if defined(_WIN32)
    char pattern[MAX_PATH + 4];
    WIN32_FIND_DATAA found;
    HANDLE handle;

    (void)snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    handle = FindFirstFileA(pattern, &found);
    if (handle != INVALID_HANDLE_VALUE) {
        do {
            char child[MAX_PATH * 2];

            if (strcmp(found.cFileName, ".") == 0 || strcmp(found.cFileName, "..") == 0) {
                continue;
            }
            (void)snprintf(child, sizeof(child), "%s\\%s", dir, found.cFileName);
            if ((found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u &&
                (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0u) {
                ot_remove_tree(child);
            } else {
                (void)DeleteFileA(child);
            }
        } while (FindNextFileA(handle, &found));
        (void)FindClose(handle);
    }
    (void)RemoveDirectoryA(dir);
#else
    DIR *handle = opendir(dir);
    const struct dirent *entry;

    if (handle != NULL) {
        while ((entry = readdir(handle)) != NULL) {
            char child[4096];
            struct stat st;

            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            (void)snprintf(child, sizeof(child), "%s/%s", dir, entry->d_name);
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                (void)chmod(child, 0700);
                ot_remove_tree(child);
            } else {
                (void)unlink(child);
            }
        }
        (void)closedir(handle);
    }
    (void)rmdir(dir);
#endif
}

#endif /* TAMGA_OFFLINE_FS_UTIL_H */
