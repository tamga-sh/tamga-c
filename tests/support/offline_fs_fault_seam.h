/*
 * The syscall seam of the state file backend. Compiled into file_backend_posix.c
 * only by the whitebox test that defines TAMGA_FS_FAULT_SEAM; a normal build
 * never sees this header, so the backend calls the C library directly.
 *
 * Each wrapper either fails the chosen call (the Nth one made after arming) with
 * an errno of the test's choosing or forwards to the real call.
 */
#ifndef TAMGA_TEST_OFFLINE_FS_FAULT_SEAM_H
#define TAMGA_TEST_OFFLINE_FS_FAULT_SEAM_H

#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

typedef enum FsFaultOp {
    FS_FAULT_NONE = 0,
    FS_FAULT_OPEN,
    FS_FAULT_FSTAT,
    FS_FAULT_READ,
    FS_FAULT_READ_EOF, /* read() reports end of file early instead of failing */
    FS_FAULT_WRITE,
    FS_FAULT_FSYNC,
    FS_FAULT_RENAME,
    FS_FAULT_FLOCK
} FsFaultOp;

/* Fails the `nth` (1-based) call of `op` with `err`; arming again replaces it. */
void fs_fault_arm(FsFaultOp op, unsigned nth, int err);
void fs_fault_disarm(void);

int fs_fault_open(const char *path, int flags, ...);
int fs_fault_fstat(int fd, struct stat *st);
ssize_t fs_fault_read(int fd, void *buf, size_t n);
ssize_t fs_fault_write(int fd, const void *buf, size_t n);
int fs_fault_fsync(int fd);
int fs_fault_rename(const char *from, const char *to);
int fs_fault_flock(int fd, int op);

#undef open
#undef fstat
#undef read
#undef write
#undef fsync
#undef rename
#undef flock
#define open fs_fault_open
#define fstat(fd, st) fs_fault_fstat((fd), (st))
#define read(fd, buf, n) fs_fault_read((fd), (buf), (n))
#define write(fd, buf, n) fs_fault_write((fd), (buf), (n))
#define fsync(fd) fs_fault_fsync((fd))
#define rename(from, to) fs_fault_rename((from), (to))
#define flock(fd, op) fs_fault_flock((fd), (op))

#endif
