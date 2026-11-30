/*
 * ECDSA P-256 verification tests.
 *
 * The fixtures are OpenSSL-produced (tests/fixtures/keys/generate.sh), so
 * every positive case verifies material this implementation did not create.
 *
 * The case that matters most is the last one: an attacker-supplied key that
 * declares the wrong curve while carrying a point of exactly the right shape.
 * A cross-repo audit of this SDK family found that gap live in three
 * independent implementations, so it gets an explicit regression test rather
 * than trust in the parser.
 */
#include "tamga_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/ecdsa.h"

#define BUF_CAP 256

typedef struct EcFixtures {
    unsigned char p256_spki[BUF_CAP];
    size_t p256_spki_len;
    unsigned char k256_spki[BUF_CAP];
    size_t k256_spki_len;
    unsigned char message[BUF_CAP];
    size_t message_len;
    unsigned char signature[BUF_CAP];
    size_t signature_len;
} EcFixtures;

static bool load(EcFixtures *f) {
    f->p256_spki_len = tt_read_fixture("keys/p256.spki.der", f->p256_spki, sizeof(f->p256_spki));
    f->k256_spki_len =
        tt_read_fixture("keys/secp256k1.spki.der", f->k256_spki, sizeof(f->k256_spki));
    f->message_len = tt_read_fixture("keys/message.txt", f->message, sizeof(f->message));
    f->signature_len = tt_read_fixture("keys/sig_ecdsa.bin", f->signature, sizeof(f->signature));
    return f->p256_spki_len != (size_t)-1 && f->k256_spki_len != (size_t)-1 &&
           f->message_len != (size_t)-1 && f->signature_len != (size_t)-1;
}

/* Both EC SubjectPublicKeyInfo encodings end with the 65-byte uncompressed
 * point, so this is where the key material lives in either fixture. */
static const unsigned char *point_of(const unsigned char *spki, size_t len) {
    return &spki[len - 65u];
}

TT_TEST(accepts_a_real_signature_via_spki) {
    EcFixtures f;
    TT_ASSERT(load(&f));
    TT_ASSERT(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                      f.signature, f.signature_len));
}

/* The machine-file format supplies the key as a bare uncompressed point, not
 * as SPKI, so that path needs its own coverage. */
TT_TEST(accepts_a_real_signature_via_a_raw_point) {
    EcFixtures f;
    TT_ASSERT(load(&f));
    TT_ASSERT(tamga_ecdsa_p256_verify(point_of(f.p256_spki, f.p256_spki_len), 65u, f.message,
                                      f.message_len, f.signature, f.signature_len));
}

TT_TEST(rejects_a_tampered_message) {
    EcFixtures f;
    TT_ASSERT(load(&f));
    f.message[0] ^= 0x01u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            f.signature, f.signature_len));
}

TT_TEST(rejects_a_tampered_signature) {
    EcFixtures f;
    TT_ASSERT(load(&f));
    /* The last byte is inside s. */
    f.signature[f.signature_len - 1u] ^= 0x01u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            f.signature, f.signature_len));
}

TT_TEST(rejects_a_wrong_public_key) {
    EcFixtures f;
    unsigned char altered[BUF_CAP];

    TT_ASSERT(load(&f));
    memcpy(altered, f.p256_spki, f.p256_spki_len);
    /* Perturbing the point almost certainly moves it off the curve, which is
     * itself a rejection path worth exercising. */
    altered[f.p256_spki_len - 1u] ^= 0x01u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(altered, f.p256_spki_len, f.message, f.message_len,
                                            f.signature, f.signature_len));
}

/* The signature is ASN.1 DER, not a fixed-width r||s pair. Accepting the raw
 * form would mean accepting two encodings for one signature. */
TT_TEST(rejects_a_raw_concatenated_signature) {
    EcFixtures f;
    unsigned char raw[64];

    TT_ASSERT(load(&f));
    memset(raw, 0x11, sizeof(raw));
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            raw, sizeof(raw)));
}

TT_TEST(rejects_malformed_signature_encodings) {
    EcFixtures f;
    unsigned char altered[BUF_CAP];

    TT_ASSERT(load(&f));

    /* trailing byte after a complete SEQUENCE */
    memcpy(altered, f.signature, f.signature_len);
    altered[f.signature_len] = 0x00u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            altered, f.signature_len + 1u));

    /* truncated */
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            f.signature, f.signature_len - 1u));

    /* wrong outer tag */
    memcpy(altered, f.signature, f.signature_len);
    altered[0] = 0x31u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            altered, f.signature_len));

    /* empty */
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            f.signature, 0u));
}

/* r and s must lie in [1, n-1]. A verifier that skips the range check accepts
 * signatures nobody's private key produced. */
TT_TEST(rejects_out_of_range_scalars) {
    EcFixtures f;
    /* SEQUENCE { INTEGER 0, INTEGER 1 } */
    static const unsigned char zero_r[] = {0x30u, 0x06u, 0x02u, 0x01u, 0x00u, 0x02u, 0x01u, 0x01u};
    /* SEQUENCE { INTEGER 1, INTEGER 0 } */
    static const unsigned char zero_s[] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x00u};
    /* SEQUENCE { INTEGER n, INTEGER 1 } -- exactly the group order */
    static const unsigned char r_equals_n[] = {
        0x30u, 0x28u, 0x02u, 0x21u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u,
        0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
        0xffu, 0xbcu, 0xe6u, 0xfau, 0xadu, 0xa7u, 0x17u, 0x9eu, 0x84u, 0xf3u,
        0xb9u, 0xcau, 0xc2u, 0xfcu, 0x63u, 0x25u, 0x51u, 0x02u, 0x01u, 0x01u};

    TT_ASSERT(load(&f));
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            zero_r, sizeof(zero_r)));
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            zero_s, sizeof(zero_s)));
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                            r_equals_n, sizeof(r_equals_n)));
}

/*
 * THE curve-confusion regression test.
 *
 * The fixture is a structurally valid secp256k1 SubjectPublicKeyInfo -- right
 * shape, right tags, secp256k1 curve OID -- with its 65-byte uncompressed
 * point replaced by the real P-256 public key. A secp256k1 point is also 65
 * bytes, so nothing about the encoding looks wrong.
 *
 * A verifier that reads the point and ignores the OID accepts this and
 * verifies successfully, because the point and the signature genuinely match.
 * That is exactly the vulnerability: the key's declared curve is
 * attacker-controlled, so an implementation that honours the declaration
 * instead of pinning the curve can be steered onto a weaker one. It must be
 * rejected even though the underlying arithmetic would have succeeded.
 */
TT_TEST(rejects_a_key_declaring_the_wrong_curve) {
    EcFixtures f;
    unsigned char confused[BUF_CAP];

    TT_ASSERT(load(&f));

    memcpy(confused, f.k256_spki, f.k256_spki_len);
    memcpy(&confused[f.k256_spki_len - 65u], point_of(f.p256_spki, f.p256_spki_len), 65u);

    /* The same point, presented honestly, verifies. */
    TT_ASSERT(tamga_ecdsa_p256_verify(f.p256_spki, f.p256_spki_len, f.message, f.message_len,
                                      f.signature, f.signature_len));

    /* And the point inside the forged blob is genuinely a working P-256 key:
     * fed in directly, with no curve claim attached, it verifies. This is
     * what makes the assertion below meaningful -- the rejection has to come
     * from the OID check, not from the point being malformed or the DER
     * failing to parse. Without this line the test would still pass if the
     * splice had simply produced garbage. */
    TT_ASSERT(tamga_ecdsa_p256_verify(&confused[f.k256_spki_len - 65u], 65u, f.message,
                                      f.message_len, f.signature, f.signature_len));

    /* Presented under a false curve OID, it must not. */
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(confused, f.k256_spki_len, f.message, f.message_len,
                                            f.signature, f.signature_len));
}

TT_TEST(rejects_malformed_key_encodings) {
    EcFixtures f;
    unsigned char raw[65];

    TT_ASSERT(load(&f));

    /* A compressed point is a legal EC encoding but is deliberately
     * unsupported here -- nothing in this protocol emits one. */
    memcpy(raw, point_of(f.p256_spki, f.p256_spki_len), sizeof(raw));
    raw[0] = 0x02u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(raw, sizeof(raw), f.message, f.message_len, f.signature,
                                            f.signature_len));

    /* Right length, wrong leading byte. */
    memcpy(raw, point_of(f.p256_spki, f.p256_spki_len), sizeof(raw));
    raw[0] = 0x00u;
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(raw, sizeof(raw), f.message, f.message_len, f.signature,
                                            f.signature_len));

    /* Truncated point. */
    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(point_of(f.p256_spki, f.p256_spki_len), 64u, f.message,
                                            f.message_len, f.signature, f.signature_len));

    TT_ASSERT_FALSE(
        tamga_ecdsa_p256_verify(NULL, 65u, f.message, f.message_len, f.signature, f.signature_len));
}

/* The generator records how many vectors it kept; reading that beats probing
 * for a missing file, which the fixture reader (rightly) reports as an
 * error. */
static unsigned int vector_count(void) {
    char manifest[4096];
    size_t len = tt_read_fixture("keys/vectors/manifest.txt", (unsigned char *)manifest,
                                 sizeof(manifest) - 1u);
    const char *marker;
    if (len == (size_t)-1) {
        return 0u;
    }
    manifest[len] = '\0';
    marker = strstr(manifest, "count=");
    return (marker != NULL) ? (unsigned int)strtoul(marker + 6, NULL, 10) : 0u;
}

/*
 * A public key of -G makes G + Q the point at infinity, so the double-scalar
 * multiplication adds the point at infinity to its accumulator. That path
 * used to copy the accumulator onto itself with memcpy(), which is undefined
 * behaviour for identical source and destination and aborts under
 * AddressSanitizer. The signature here is arbitrary -- what matters is that
 * its two scalars share set bits, so the sum is actually added -- and it
 * must simply be rejected.
 */
TT_TEST(a_key_that_cancels_the_generator_is_rejected_without_overlapping_copies) {
    static const unsigned char negated_generator[65] = {
        0x04u, 0x6bu, 0x17u, 0xd1u, 0xf2u, 0xe1u, 0x2cu, 0x42u, 0x47u, 0xf8u, 0xbcu, 0xe6u, 0xe5u,
        0x63u, 0xa4u, 0x40u, 0xf2u, 0x77u, 0x03u, 0x7du, 0x81u, 0x2du, 0xebu, 0x33u, 0xa0u, 0xf4u,
        0xa1u, 0x39u, 0x45u, 0xd8u, 0x98u, 0xc2u, 0x96u, 0xb0u, 0x1cu, 0xbdu, 0x1cu, 0x01u, 0xe5u,
        0x80u, 0x65u, 0x71u, 0x18u, 0x14u, 0xb5u, 0x83u, 0xf0u, 0x61u, 0xe9u, 0xd4u, 0x31u, 0xccu,
        0xa9u, 0x94u, 0xceu, 0xa1u, 0x31u, 0x34u, 0x49u, 0xbfu, 0x97u, 0xc8u, 0x40u, 0xaeu, 0x0au};
    unsigned char signature[2u + 2u + 32u + 2u + 32u] = {0x30u, 0x44u, 0x02u, 0x20u};
    static const unsigned char message[] = {'a', 'b', 'c'};
    size_t i;

    for (i = 4u; i < 36u; i++) {
        signature[i] = 0x7fu;
    }
    signature[36] = 0x02u;
    signature[37] = 0x20u;
    for (i = 38u; i < sizeof(signature); i++) {
        signature[i] = 0x7fu;
    }

    TT_ASSERT_FALSE(tamga_ecdsa_p256_verify(negated_generator, sizeof(negated_generator), message,
                                            sizeof(message), signature, sizeof(signature)));
}

/*
 * The vector set, not the single signature above.
 *
 * One key and one message per scheme is exactly the weakness NIST's CAVP
 * SigVer sets exist to remove: a verifier can be wrong for a whole class of
 * operand and still verify one signature. CAVP's own files are not vendored
 * here -- they are large, and their provenance would need tracking -- so
 * tests/fixtures/keys/generate.sh produces the same coverage locally, and for
 * ECDSA it BINS the signatures by encoded r/s length so the awkward
 * encodings are present by construction rather than by luck:
 *
 *   33 bytes  r or s with its top bit set, so DER carries a leading 0x00
 *   31 bytes  r or s short, so DER stripped a leading zero
 *   32 bytes  the ordinary case
 *
 * A parser that mishandles either edge verifies the ordinary case and fails
 * these. tests/fixtures/keys/vectors/manifest.txt records which is which.
 */
TT_TEST(verifies_every_committed_vector) {
    unsigned char spki[BUF_CAP];
    size_t spki_len;
    unsigned int n;
    unsigned int checked = 0u;
    unsigned int total = vector_count();

    /* A silently empty or unregenerated fixture directory would make this
     * test vacuous, so the floor is asserted before anything is read. */
    TT_ASSERT(total >= 12u);

    spki_len = tt_read_fixture("keys/vectors/p256.spki.der", spki, sizeof(spki));
    TT_ASSERT(spki_len != (size_t)-1);

    for (n = 1u; n <= total; n++) {
        char msg_path[64];
        char sig_path[64];
        unsigned char msg[BUF_CAP];
        unsigned char sig[BUF_CAP];
        size_t msg_len;
        size_t sig_len;

        (void)snprintf(msg_path, sizeof(msg_path), "keys/vectors/msg_%u.bin", n);
        (void)snprintf(sig_path, sizeof(sig_path), "keys/vectors/ecdsa_%u.bin", n);
        msg_len = tt_read_fixture(msg_path, msg, sizeof(msg));
        TT_ASSERT(msg_len != (size_t)-1);
        sig_len = tt_read_fixture(sig_path, sig, sizeof(sig));
        TT_ASSERT(sig_len != (size_t)-1);

        if (!tamga_ecdsa_p256_verify(spki, spki_len, msg, msg_len, sig, sig_len)) {
            tt_failures_++;
            (void)fprintf(stderr, "FAIL %s: vector %u did not verify\n", tt_current_, n);
            return;
        }
        checked++;
    }
    TT_ASSERT_EQ_SIZE((size_t)checked, (size_t)total);
}

int main(void) {
    TT_RUN(accepts_a_real_signature_via_spki);
    TT_RUN(accepts_a_real_signature_via_a_raw_point);
    TT_RUN(rejects_a_tampered_message);
    TT_RUN(rejects_a_tampered_signature);
    TT_RUN(rejects_a_wrong_public_key);
    TT_RUN(rejects_a_raw_concatenated_signature);
    TT_RUN(rejects_malformed_signature_encodings);
    TT_RUN(rejects_out_of_range_scalars);
    TT_RUN(rejects_a_key_declaring_the_wrong_curve);
    TT_RUN(rejects_malformed_key_encodings);
    TT_RUN(a_key_that_cancels_the_generator_is_rejected_without_overlapping_copies);
    TT_RUN(verifies_every_committed_vector);
    return TT_SUMMARY();
}
