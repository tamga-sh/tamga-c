/*
 * bundle_fuzz.h -- the one declaration of the fuzz-only bundle entry point.
 *
 * The definition (bundle.c) is compiled only into the fuzz library, which defines
 * TAMGA_FUZZ_ENTRY privately; neither libtamga nor any other target has the symbol.
 * Including this header from anything but a fuzz harness or bundle.c is a link error.
 */
#ifndef TAMGA_OFFLINE_BUNDLE_FUZZ_H
#define TAMGA_OFFLINE_BUNDLE_FUZZ_H

#include <stddef.h>

#include "offline/bundle.h"

/* The payload reader with the signature taken away. */
TamgaErrorCode tamga_offline_bundle_read_payload_unsigned(const char *json, size_t len,
                                                          TamgaOfflineBundle **out);

#endif /* TAMGA_OFFLINE_BUNDLE_FUZZ_H */
