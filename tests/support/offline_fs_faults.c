/* The wrappers behind tests/support/offline_fs_fault_seam.h. Built without the seam. */
#include "support/offline_fs_fault_seam.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>

#undef open
#undef fstat
#undef read
#undef write
#undef fsync
#undef rename
#undef flock

static FsFaultOp g_op = FS_FAULT_NONE;
static unsigned g_nth = 0u;
static int g_err = 0;

void fs_fault_arm(FsFaultOp op, unsigned nth, int err) {
    g_op = op;
    g_nth = nth;
    g_err = err;
}

void fs_fault_disarm(void) {
    g_op = FS_FAULT_NONE;
}

/* True when this call is the one to fail; the fault fires once. */
static int fires(FsFaultOp op) {
    if (g_op != op) {
        return 0;
    }
    if (--g_nth != 0u) {
        return 0;
    }
    g_op = FS_FAULT_NONE;
    return 1;
}

int fs_fault_open(const char *path, int flags, ...) {
    mode_t mode = 0;

    if ((flags & O_CREAT) != 0) {
        va_list ap;

        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (fires(FS_FAULT_OPEN)) {
        errno = g_err;
        return -1;
    }
    return open(path, flags, mode);
}

int fs_fault_fstat(int fd, struct stat *st) {
    if (fires(FS_FAULT_FSTAT)) {
        errno = g_err;
        return -1;
    }
    return fstat(fd, st);
}

ssize_t fs_fault_read(int fd, void *buf, size_t n) {
    if (fires(FS_FAULT_READ)) {
        errno = g_err;
        return -1;
    }
    if (fires(FS_FAULT_READ_EOF)) {
        return 0;
    }
    return read(fd, buf, n);
}

ssize_t fs_fault_write(int fd, const void *buf, size_t n) {
    if (fires(FS_FAULT_WRITE)) {
        errno = g_err;
        return -1;
    }
    return write(fd, buf, n);
}

int fs_fault_fsync(int fd) {
    if (fires(FS_FAULT_FSYNC)) {
        errno = g_err;
        return -1;
    }
    return fsync(fd);
}

int fs_fault_rename(const char *from, const char *to) {
    if (fires(FS_FAULT_RENAME)) {
        errno = g_err;
        return -1;
    }
    return rename(from, to);
}

int fs_fault_flock(int fd, int op) {
    if (fires(FS_FAULT_FLOCK)) {
        errno = g_err;
        return -1;
    }
    return flock(fd, op);
}
