#include "util/random.h"

#include <stdio.h>

#if defined(_WIN32)
#include <windows.h>
/* RtlGenRandom, exported by advapi32 under this name and absent from the
 * public headers. Used by every major runtime for exactly this purpose, and
 * unlike BCryptGenRandom it needs no extra import library. */
BOOLEAN NTAPI SystemFunction036(PVOID buffer, ULONG length);
#endif

bool tamga_os_random(unsigned char *out, size_t len) {
#if defined(_WIN32)
    while (len > 0u) {
        ULONG chunk = (len > 0x10000000u) ? 0x10000000u : (ULONG)len;

        if (SystemFunction036(out, chunk) == 0) {
            return false;
        }
        out += chunk;
        len -= chunk;
    }
    return true;
#else
    FILE *source;
    bool ok;

    if (len == 0u) {
        return true;
    }
    source = fopen("/dev/urandom", "rb");
    if (source == NULL) {
        return false;
    }
    /* Unbuffered, so stdio does not pull a whole page of entropy into a heap
     * buffer that is freed without being erased. */
    (void)setvbuf(source, NULL, _IONBF, 0u);
    ok = fread(out, 1u, len, source) == len;
    (void)fclose(source);
    return ok;
#endif
}
