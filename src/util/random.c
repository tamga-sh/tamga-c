#include "util/random.h"

#include <stdlib.h>

#if defined(_WIN32)
#include <windows.h>

#include <bcrypt.h>
#elif defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(HAVE_GETRANDOM)
#include <sys/random.h>
#endif
#if defined(TAMGA_RANDOM_TEST_SEAM)
#include "support/random_seam.h"
#endif
#endif

#if defined(_WIN32)

bool tamga_os_random(unsigned char *out, size_t len) {
    while (len > 0u) {
        ULONG chunk = (len > 0x10000000u) ? 0x10000000u : (ULONG)len;

        if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, out, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            return false;
        }
        out += chunk;
        len -= chunk;
    }
    return true;
}

#elif defined(__linux__)

/* Only for a libc or a kernel without getrandom() (glibc before 2.25, Android before API
 * 28, a kernel before 3.17). The descriptor is closed on exec, so it never leaks into a
 * child process while the read is in flight. */
static bool read_urandom(unsigned char *out, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    bool ok = fd >= 0;

    while (ok && len > 0u) {
        ssize_t got = read(fd, out, len);

        if (got < 0 && errno == EINTR) {
            continue;
        }
        ok = got > 0;
        if (ok) {
            out += (size_t)got;
            len -= (size_t)got;
        }
    }
    if (fd >= 0) {
        (void)close(fd);
    }
    return ok;
}

bool tamga_os_random(unsigned char *out, size_t len) {
#if defined(HAVE_GETRANDOM)
#if defined(TAMGA_RANDOM_TEST_SEAM)
    if (tamga_test_random_skip_getrandom) {
        return read_urandom(out, len);
    }
#endif
    /* getrandom() needs no descriptor, so a process that has run out of them can
     * still draw a nonce. */
    while (len > 0u) {
        ssize_t got = getrandom(out, len, 0u);

        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            return read_urandom(out, len);
        }
        out += (size_t)got;
        len -= (size_t)got;
    }
    return true;
#else
    return read_urandom(out, len);
#endif
}

#else

/* Apple and the BSDs: arc4random_buf() cannot fail and opens nothing. */
bool tamga_os_random(unsigned char *out, size_t len) {
    if (len > 0u) {
        arc4random_buf(out, len);
    }
    return true;
}

#endif
