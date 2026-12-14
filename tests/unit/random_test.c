/* The operating system's random source. */
#include "tamga_test.h"

#include "util/random.h"

#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

TT_TEST(it_fills_the_buffer_with_different_bytes_each_time) {
    unsigned char a[32];
    unsigned char b[32];

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    TT_ASSERT(tamga_os_random(a, sizeof(a)));
    TT_ASSERT(tamga_os_random(b, sizeof(b)));
    TT_ASSERT(memcmp(a, b, sizeof(a)) != 0);
    TT_ASSERT(tamga_os_random(a, 0u));
}

#if !defined(_WIN32)
TT_TEST(it_needs_no_file_descriptor_of_its_own) {
    enum { LIMIT = 48, SLOTS = 64 };
    struct rlimit original;
    struct rlimit lowered;
    int held[SLOTS];
    int count = 0;
    int i;
    unsigned char bytes[32];
    bool ok;

    /* With every descriptor in use an entropy read that opens /dev/urandom fails, and so
     * does the activation that needed a nonce. */
    TT_ASSERT(getrlimit(RLIMIT_NOFILE, &original) == 0);
    lowered = original;
    lowered.rlim_cur = (original.rlim_max < LIMIT) ? original.rlim_max : (rlim_t)LIMIT;
    TT_ASSERT(setrlimit(RLIMIT_NOFILE, &lowered) == 0);
    for (; count < SLOTS; count++) {
        held[count] = open("/dev/null", O_RDONLY);
        if (held[count] < 0) {
            break;
        }
    }
    ok = tamga_os_random(bytes, sizeof(bytes));
    for (i = 0; i < count; i++) {
        (void)close(held[i]);
    }
    TT_ASSERT(setrlimit(RLIMIT_NOFILE, &original) == 0);
    TT_ASSERT(count < SLOTS);
    TT_ASSERT(ok);
}
#endif

int main(void) {
    TT_RUN(it_fills_the_buffer_with_different_bytes_each_time);
#if !defined(_WIN32)
    TT_RUN(it_needs_no_file_descriptor_of_its_own);
#endif
    return TT_SUMMARY();
}
