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

/* The whitebox build (Linux) compiles random.c with a switch that skips getrandom(), the
 * path of a libc or kernel without it, and runs the tests on both paths. */
#if defined(TAMGA_RANDOM_TEST_SEAM)
#include "support/random_seam.h"
#endif

static void fills_with_different_bytes_each_time(void) {
    unsigned char a[32];
    unsigned char b[32];
    unsigned char large[5000];
    unsigned char zeros[sizeof(large)];

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(large, 0, sizeof(large));
    memset(zeros, 0, sizeof(zeros));
    TT_ASSERT(tamga_os_random(a, sizeof(a)));
    TT_ASSERT(tamga_os_random(b, sizeof(b)));
    TT_ASSERT(memcmp(a, b, sizeof(a)) != 0);
    TT_ASSERT(tamga_os_random(a, 0u));
    /* More than one read's worth, so a short read is looped over. */
    TT_ASSERT(tamga_os_random(large, sizeof(large)));
    TT_ASSERT(memcmp(large, zeros, sizeof(large)) != 0);
}

TT_TEST(it_fills_the_buffer_with_different_bytes_each_time) {
    fills_with_different_bytes_each_time();
}

#if !defined(_WIN32) && (defined(TAMGA_RANDOM_NEEDS_NO_FD) || defined(TAMGA_RANDOM_TEST_SEAM))
enum DrawResult { DRAW_SETUP_FAILED, DRAW_FAILED, DRAW_SUCCEEDED };

/* Asks for 32 bytes while every descriptor is in use, then gives them back. */
static enum DrawResult draw_with_no_descriptor_left(void) {
    enum { LIMIT = 48, SLOTS = 64 };
    struct rlimit original;
    struct rlimit lowered;
    int held[SLOTS];
    int count = 0;
    int i;
    unsigned char bytes[32];
    bool drew;

    if (getrlimit(RLIMIT_NOFILE, &original) != 0) {
        return DRAW_SETUP_FAILED;
    }
    lowered = original;
    lowered.rlim_cur = (original.rlim_max < LIMIT) ? original.rlim_max : (rlim_t)LIMIT;
    if (setrlimit(RLIMIT_NOFILE, &lowered) != 0) {
        return DRAW_SETUP_FAILED;
    }
    for (; count < SLOTS; count++) {
        held[count] = open("/dev/null", O_RDONLY);
        if (held[count] < 0) {
            break;
        }
    }
    drew = tamga_os_random(bytes, sizeof(bytes));
    for (i = 0; i < count; i++) {
        (void)close(held[i]);
    }
    if (setrlimit(RLIMIT_NOFILE, &original) != 0 || count == SLOTS) {
        return DRAW_SETUP_FAILED;
    }
    return drew ? DRAW_SUCCEEDED : DRAW_FAILED;
}
#endif

#if !defined(_WIN32) && defined(TAMGA_RANDOM_NEEDS_NO_FD)
TT_TEST(it_needs_no_file_descriptor_of_its_own) {
    /* With every descriptor in use an entropy read that opens /dev/urandom fails, and so
     * does the activation that needed a nonce. Not asserted where the build has no
     * getrandom() and the fallback is the only path. */
    TT_ASSERT_EQ_INT(draw_with_no_descriptor_left(), DRAW_SUCCEEDED);
}
#endif

#if defined(TAMGA_RANDOM_TEST_SEAM)
TT_TEST(without_getrandom_it_reads_urandom_and_still_fills_the_buffer) {
    /* CSEC2-L2: the path of an old glibc, an Android before API 28, a kernel before 3.17. */
    tamga_test_random_skip_getrandom = true;
    fills_with_different_bytes_each_time();
    tamga_test_random_skip_getrandom = false;
}

TT_TEST(without_getrandom_a_process_out_of_descriptors_gets_an_error_not_bytes) {
    enum DrawResult result;

    /* Only the fallback opens a descriptor, so a failure here shows it is the path in use. */
    tamga_test_random_skip_getrandom = true;
    result = draw_with_no_descriptor_left();
    tamga_test_random_skip_getrandom = false;
    TT_ASSERT_EQ_INT(result, DRAW_FAILED);
}
#endif

int main(void) {
    TT_RUN(it_fills_the_buffer_with_different_bytes_each_time);
#if !defined(_WIN32) && defined(TAMGA_RANDOM_NEEDS_NO_FD)
    TT_RUN(it_needs_no_file_descriptor_of_its_own);
#endif
#if defined(TAMGA_RANDOM_TEST_SEAM)
    TT_RUN(without_getrandom_it_reads_urandom_and_still_fills_the_buffer);
    TT_RUN(without_getrandom_a_process_out_of_descriptors_gets_an_error_not_bytes);
#endif
    return TT_SUMMARY();
}
