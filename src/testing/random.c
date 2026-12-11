/*
 * random.c -- the operating system's CSPRNG, one call per platform. libtamga
 * itself reads entropy only for a response nonce; this is the test signer's own
 * reader, so that file stays untouched.
 */
/* getrandom() needs _DEFAULT_SOURCE under -std=c11; the build defines it for this
 * target on Linux (CMakeLists.txt), not this file, so it is not a reserved
 * identifier declared in source. */
#include "testing/testing_internal.h"

#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <windows.h>

#include <bcrypt.h>
#elif defined(__linux__)
#include <errno.h>
#include <sys/random.h>
#endif

#if defined(_WIN32)

bool tamga_testing_random(unsigned char *out, size_t len) {
    if (out == NULL || len > (size_t)0xFFFFFFFFu) {
        return false;
    }
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
}

#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)

bool tamga_testing_random(unsigned char *out, size_t len) {
    if (out == NULL) {
        return false;
    }
    arc4random_buf(out, len);
    return true;
}

#else

/* No getrandom, or it is not available at run time (a kernel older than 3.17):
 * the device node, read unbuffered so stdio keeps no copy of the entropy. */
static bool tamga_testing_random_from_device(unsigned char *out, size_t len) {
    FILE *source = fopen("/dev/urandom", "rb");
    bool ok;

    if (source == NULL) {
        return false;
    }
    (void)setvbuf(source, NULL, _IONBF, 0u);
    ok = fread(out, 1u, len, source) == len;
    (void)fclose(source);
    return ok;
}

bool tamga_testing_random(unsigned char *out, size_t len) {
#if defined(__linux__)
    size_t done = 0u;

    if (out == NULL) {
        return false;
    }
    while (done < len) {
        ssize_t got = getrandom(&out[done], len - done, 0u);

        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return tamga_testing_random_from_device(out, len);
        }
        done += (size_t)got;
    }
    return true;
#else
    return out != NULL && tamga_testing_random_from_device(out, len);
#endif
}

#endif
