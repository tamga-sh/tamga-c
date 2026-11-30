/*
 * The documentation is part of the security contract here, so it is tested.
 *
 * The trust anchor rule exists because the natural reading of "a key set can
 * be pinned or fetched" is that the two are equivalent options -- and for an
 * application installed on a customer's machine they are not: a fetched key
 * set lets whatever answers the request, or whoever edits the config, add the
 * attacker's own key and sign any licence. These checks fail if the rule is
 * dropped from the README or from the doc comments of the two functions that
 * obtain a fetched key set, or if the advice it replaced creeps back in.
 */
#include "tamga_test.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define DOC_CAP (512u * 1024u)

static char g_readme[DOC_CAP];
static char g_header[DOC_CAP];

static bool load(const char *relative, char *out) {
    char path[1024];
    FILE *file;
    size_t len;

    (void)snprintf(path, sizeof(path), "%s/../../%s", TAMGA_FIXTURES_DIR, relative);
    file = fopen(path, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "cannot open %s\n", path);
        return false;
    }
    len = fread(out, 1u, DOC_CAP - 1u, file);
    (void)fclose(file);
    /* A Windows checkout may convert line endings; the phrases below span
     * lines, so compare without the carriage returns. */
    {
        size_t read_at;
        size_t write_at = 0u;

        for (read_at = 0u; read_at < len; read_at++) {
            if (out[read_at] != '\r') {
                out[write_at++] = out[read_at];
            }
        }
        len = write_at;
    }
    out[len] = '\0';
    return len > 0u;
}

/* The doc comment that ends just before the first occurrence of `declaration`. */
static bool comment_before_contains(const char *text, const char *declaration, const char *needle) {
    const char *at = strstr(text, declaration);
    const char *start;
    size_t len;
    char block[16384];

    if (at == NULL) {
        return false;
    }
    start = at;
    while (start > text && !(start[0] == '/' && start[1] == '*' && start[2] == '*')) {
        start--;
    }
    len = (size_t)(at - start);
    if (len >= sizeof(block)) {
        len = sizeof(block) - 1u;
    }
    memcpy(block, start, len);
    block[len] = '\0';
    return strstr(block, needle) != NULL;
}

TT_TEST(the_readme_states_the_trust_anchor_rule) {
    TT_ASSERT(load("README.md", g_readme));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "Secure integration checklist"));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "**Trust anchor rule.**"));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "only trustworthy in a\n   backend the vendor controls"));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "keys compiled into its build"));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "must never merge fetched keys"));
    TT_ASSERT_NOT_NULL(strstr(g_readme, "shipping the new public key in a\n   release *before*"));
}

TT_TEST(the_functions_that_obtain_a_fetched_key_set_carry_the_rule) {
    TT_ASSERT(load("include/tamga.h", g_header));
    TT_ASSERT(
        comment_before_contains(g_header, "tamga_signing_key_set_add_json(", "TRUST ANCHOR RULE"));
    TT_ASSERT(comment_before_contains(g_header, "tamga_client_list_signing_keys(TamgaClient",
                                      "TRUST ANCHOR RULE"));
    TT_ASSERT(comment_before_contains(g_header, "tamga_signing_key_set_add_public_key(",
                                      "compiled into"));
}

TT_TEST(the_advice_the_rule_replaced_is_gone) {
    TT_ASSERT(load("README.md", g_readme));
    TT_ASSERT(load("include/tamga.h", g_header));
    TT_ASSERT_NULL(strstr(g_readme, "good to go"));
    TT_ASSERT_NULL(strstr(g_readme, "refresh it, or ship an update"));
    TT_ASSERT_NULL(strstr(g_header, "Refetch\n *     the key set or ship an update"));
    TT_ASSERT_NULL(strstr(g_header, "refetching the keys or shipping an update"));
    TT_ASSERT_NULL(strstr(g_header, "ignored for plain files"));
    TT_ASSERT_NULL(strstr(g_header, "ignored\n *   for `\"base64+ed25519+v2\"` (plain)"));
}

int main(void) {
    TT_RUN(the_readme_states_the_trust_anchor_rule);
    TT_RUN(the_functions_that_obtain_a_fetched_key_set_carry_the_rule);
    TT_RUN(the_advice_the_rule_replaced_is_gone);
    return TT_SUMMARY();
}
