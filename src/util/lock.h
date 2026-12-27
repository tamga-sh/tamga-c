/*
 * lock.h -- the one mutual-exclusion primitive the library needs, statically
 * initialisable so that no one-time setup call is required.
 */
#ifndef TAMGA_UTIL_LOCK_H
#define TAMGA_UTIL_LOCK_H

#if defined(_WIN32)
#include <windows.h>

typedef SRWLOCK TamgaLock;
#define TAMGA_LOCK_INIT SRWLOCK_INIT

static inline void tamga_lock_init(TamgaLock *lock) {
    InitializeSRWLock(lock);
}
static inline void tamga_lock_acquire(TamgaLock *lock) {
    AcquireSRWLockExclusive(lock);
}
static inline void tamga_lock_release(TamgaLock *lock) {
    ReleaseSRWLockExclusive(lock);
}
static inline void tamga_lock_destroy(TamgaLock *lock) {
    (void)lock;
}
#else
#include <pthread.h>

typedef pthread_mutex_t TamgaLock;
#define TAMGA_LOCK_INIT PTHREAD_MUTEX_INITIALIZER

static inline void tamga_lock_init(TamgaLock *lock) {
    (void)pthread_mutex_init(lock, NULL);
}
static inline void tamga_lock_acquire(TamgaLock *lock) {
    (void)pthread_mutex_lock(lock);
}
static inline void tamga_lock_release(TamgaLock *lock) {
    (void)pthread_mutex_unlock(lock);
}
static inline void tamga_lock_destroy(TamgaLock *lock) {
    (void)pthread_mutex_destroy(lock);
}
#endif

#endif /* TAMGA_UTIL_LOCK_H */
