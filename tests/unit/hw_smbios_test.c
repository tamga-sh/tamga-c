/*
 * The SMBIOS plumbing that does not depend on the shared vectors: splitting a
 * Windows `RSMB` blob into version and table. The firmware's `Length` field is
 * a claim, and each case below is a way for it to lie.
 */
#include "tamga_test.h"

#include "util/hw_internal.h"

#include <string.h>

/* RawSMBIOSData header: Used20CallingMethod, Major, Minor, DmiRevision, Length. */
static size_t make_blob(unsigned char *out, uint8_t major, uint8_t minor, uint32_t declared,
                        size_t table_bytes) {
    size_t i;

    out[0] = 0;
    out[1] = major;
    out[2] = minor;
    out[3] = 0;
    out[4] = (unsigned char)(declared & 0xFFu);
    out[5] = (unsigned char)((declared >> 8) & 0xFFu);
    out[6] = (unsigned char)((declared >> 16) & 0xFFu);
    out[7] = (unsigned char)((declared >> 24) & 0xFFu);
    for (i = 0u; i < table_bytes; i++) {
        out[8u + i] = (unsigned char)(0xA0u + i);
    }
    return 8u + table_bytes;
}

TT_TEST(a_well_formed_blob_splits_into_version_and_table) {
    unsigned char blob[64];
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len = make_blob(blob, 3, 4, 16u, 16u);

    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_INT(major, 3);
    TT_ASSERT_EQ_INT(minor, 4);
    TT_ASSERT_EQ_SIZE(table_len, 16u);
    TT_ASSERT(table == blob + 8);
}

TT_TEST(a_length_smaller_than_the_buffer_bounds_the_table) {
    unsigned char blob[64];
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len = make_blob(blob, 2, 6, 10u, 30u);

    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_SIZE(table_len, 10u);
}

TT_TEST(an_empty_table_is_a_valid_split) {
    unsigned char blob[16];
    const unsigned char *table = NULL;
    size_t table_len = 99u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len = make_blob(blob, 2, 6, 0u, 0u);

    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_SIZE(table_len, 0u);
}

TT_TEST(a_length_larger_than_the_buffer_is_clamped_to_what_is_present) {
    unsigned char blob[64];
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len = make_blob(blob, 3, 0, 17u, 16u);

    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_SIZE(table_len, 16u);
    len = make_blob(blob, 3, 0, 0xFFFFFFFFu, 16u);
    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_SIZE(table_len, 16u);
    len = make_blob(blob, 3, 0, 0x80000000u, 0u);
    TT_ASSERT(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    TT_ASSERT_EQ_SIZE(table_len, 0u);
}

TT_TEST(a_blob_shorter_than_its_header_is_refused_at_every_length) {
    unsigned char blob[64];
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len;

    (void)make_blob(blob, 3, 0, 0u, 0u);
    for (len = 0u; len < TAMGA_HW_RAW_SMBIOS_HEADER_LEN; len++) {
        TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, &table_len));
    }
}

TT_TEST(null_arguments_are_refused) {
    unsigned char blob[16];
    const unsigned char *table = NULL;
    size_t table_len = 0u;
    uint8_t major = 0;
    uint8_t minor = 0;
    size_t len = make_blob(blob, 3, 0, 0u, 0u);

    TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(NULL, len, &major, &minor, &table, &table_len));
    TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(blob, len, NULL, &minor, &table, &table_len));
    TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(blob, len, &major, NULL, &table, &table_len));
    TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(blob, len, &major, &minor, NULL, &table_len));
    TT_ASSERT_FALSE(tamga_hw_smbios_split_raw(blob, len, &major, &minor, &table, NULL));
}

int main(void) {
    TT_RUN(a_well_formed_blob_splits_into_version_and_table);
    TT_RUN(a_length_smaller_than_the_buffer_bounds_the_table);
    TT_RUN(an_empty_table_is_a_valid_split);
    TT_RUN(a_length_larger_than_the_buffer_is_clamped_to_what_is_present);
    TT_RUN(a_blob_shorter_than_its_header_is_refused_at_every_length);
    TT_RUN(null_arguments_are_refused);
    return TT_SUMMARY();
}
