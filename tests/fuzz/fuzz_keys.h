/*
 * The ML-DSA-87 public keys the fuzz seeds are signed with, as base64 SPKI.
 *
 * Copied from tests/fixtures/hardening/constants.txt and
 * tests/fixtures/server-machine-files/manifest.json: a harness runs from any
 * directory, so it carries its keys rather than reading the fixtures. Holding
 * the signing key is what lets a seed verify on the first run, so the fuzzer
 * reaches the checks that only run after a signature has passed.
 */
#ifndef TAMGA_FUZZ_KEYS_H
#define TAMGA_FUZZ_KEYS_H

#include <stdbool.h>

#include "tamga.h"

/* kid 47c1e92a562defc9: tests/fixtures/hardening/, the hardening seeds */
static const char FUZZ_HARDENING_KEY_B64[] =
    "MIIKMjALBglghkgBZQMEAxMDggohAFlill2OVM8nNSSEa/A/m4VSyhC0EOOOVohzF4sMbW6qKJBEE8x/"
    "XWM6JagXvlHNQluGDsB12mKGwWzOfA9gG9Z8tcLRyXEgKulzSF41I81Nmwo95mVz3/e/MvngkuNRF2Zp"
    "2Gt9XubovzgPUTMfG8/brXjahqY9t2QiueENQb7WYPWhwkKOyhVRFqlNPZebzZ+mtwKmzxDC9hXJ5Q0M"
    "EJJmVRjsUhKmQBb4q6JzeUsbG5htrujIzaLlktJpadN4vygkuM6IwFeUBr1npUJts2l8X7QgxN2gT0ZI"
    "wsC8fUJk+LjbL0tOJ2XUVdeo7jUzTA27IhJ/Miiu1ruX4dUhwsjHTNaAyW7fZFLI1xY5XlqL4xtuZgDw"
    "fmQ05Ed6+MZAp4odVCa4Rjyz7hKfyW2j+CaAxyMiKTrWRxcTj7jYsWZlXOwq4GsMsQ45f5yYkwFhqE26"
    "5d/xjhJb22PhaDsAMJ/nVRtSoa+KzZcefv1ma//5SSMwfcvyWrUEPfr4ixn0cM9DK5O4eTlZryLxBvT+"
    "sMPHv7eYg5ZI67uzo3s5YCmOvRS/AdYGjQS5TQ77A9T/PrPci6kWRcrkKffZYbMaDwtanH/rylkg8fur"
    "A7KQWPTtkvLYIh3WruWyV7F2h0OObSpOsFNX2mcGS3NjVCWDmEYFRYkRBp/G8OuDBfwHa/SwS64FSmYx"
    "Qrj1eizrn/FP6xc5EJHLHXBIfesuDJB9+Bu9AQVuPMrzi/s6QQkWdqG94o2O5azkBZqXqvhEkGIR5HRY"
    "7yQSp4AEFsY8nXfNCq6tiY+hqXQqBCS/B7YQqWlYb1CBebSDiVWmCqiK8Ko/8K0PF207/ORoPds0jJF+"
    "MsDvkouDPKZtGMRiNvxGdA8DIPCjrdZfWQJLM5Yw9csSzfn2a87CwvK+3WLLF5ovh3xEv8XmaGFODc3K"
    "M07h45RUNujQ5MFvuNGFYH5PmIKZJwd6Kjzd4EGmBxv7aLLmFeQUhZ+8gCSTLZI5xgGuc+WalOP7En5W"
    "4sCT51MByrCOj/DgyQ4OVh2SVsiZx95rpo51qPPGOpd2VPjhla85BGx+xmc0YyZmEh0Uh8YQ0rAGzbUq"
    "FCVgAh0dQM1+9Etr7wg8EPiTfpws2xTseKV4Qm/F9xhdSywOk6R6TYQi8Xh91+T8MWSxBRsZVZJ3Inkl"
    "urVlCdZei+nxmcyQdS+LbCxqw082cYpc03f8Xp7ETL0g8+f1WsaJ/OKt1ZEy4A3qbuC5OkUvFZlwKfVc"
    "8aWyod14AwmgfUDh0VR+/43giPTLx9BG1Qeba6q+iMwtERunSvTbrIz1ukDjOjfxvtEoZcdRGZmwHTDQ"
    "23q9hdF5aePHCK4+RozkEb5OcKYLrNDjefZjUA6EBjWRjuIcJdyV5j727WmGvxmf49VWfv2h9eGZ8g/3"
    "8au+ZhpCUgg5B6d0TtBFeKRd9OfyVk5sEgHfbN+T6h6H024sNeGxxd9/x/7ls1BnMkTmJ6fz+n/aB9Pv"
    "mMBIF9DocsL2TE5snHyaYNpJ/2fd7E0hgEVBgPy21pj07IJ0y2XI0RHCZTuQ3AxtnhovKlsOKTFje/Uc"
    "U1b0672c+K89HvvCd1tRdi6vySKGwCIdkzUrbXccpPsTloWGNho6gqbW3L4tff9kPULb+06yi0Q3VdbN"
    "+7RJdlLXxVop9kOnJT3/wXgj8F8T/X1SfCAQUZzg20Yp+FcdI9kkdmA/XAfq2NvGuXyIASkLHxiiiGkW"
    "h6pN+ylorRJqEcS0KALFahXlpdkAXu3bQHw+IOGC5nZfQpCnJMKimr+7rXK9VNfayBJEqTJ/Ah6FK49t"
    "6JQJOWs1W6X2uptgu3lGdw+ijSUxT0QSmOjcQ6g5De5XF1GpY47dzdEiosAGIpT+EZWMRp3YA26zbWTx"
    "57XRgl5H+uFnbxEuzWAU2gK1QjjdHWgBHlp/RqH1lhVqdq41+d1+oTLQJagRpKR69m9jMRZSlGzW8cFk"
    "+HpYQmTI1JwDwBeE0Z9qAdMGhMJRXXESLpqheU4MgMi59TkmXJec8WP8eruAP4KhUpqI0cTVfTsKjIGL"
    "t9TK5wWBifVxfoWcJ9X8TyMlqoSKtT355qEueNtFIouPCJIPJYN96g0nnwwai6GS34jxnTHPXqNpNmif"
    "YhDTso6qCC9ErqwmtA4HkJy+xK2vzxqt2ouKG1HMNABvE5wGbuQKB4VtQbaQ7706Z+QmrPgkY10ifCjl"
    "L+UUr1imUDqgD2ka6aKvxRqTYIVt2rTnw2J6RcX0Gi0AM/x6gqxB+MU9/xKALo3K73XUoQVh//HRbZeO"
    "ak4uIAEUfCwLzGfib2ODwzOl+5v9n4BsZxtjFM7gXkbJrl7AW6+FFYNRB4/QmorfV48XFBe5DDmk+miy"
    "6Fzg0j7G7FUTkHsc/eL97ZojWSid/iFjoF2fS/kSmEuhB4ffCRKQzJ/n/UZBOMkD+jocYzPABLE3IeMx"
    "Eq0WLnnr/NmpGY+X26cqAbWuGqc2jbeuXQhWSKQDX7LN/IU8h1lGbViXG3guZxG8YRfb+Z0NFHvMMshG"
    "oICWD7HEbT0ZFvKwvoB15Ow8Ajmc1gJOdKv/jTYIjO4LnmcT39W71MN40it2wZoS5W1GGnaITIJAINYz"
    "+FR4Uh7gCnedYacMSj8u4u0x0reLJNoDvJ6URPoug+0dsHoD1F8IKXsq3ZCq421tjiYg069p8RycSfUm"
    "Ane832Mpp4AHvcBbSDpyKpZ25PuxWbR4LWadbhaQGybVKWKJhk6p22i2HaIyMt/qvo8fO6BVltADaQvT"
    "oOpvYBp3NNznDaAgdBZyP2StjsH0VF1cYwpM8YQtuo5yfi1sBFj1KZMXmd37l1rssHqGQay4C+puOqfF"
    "DotzypAoGy8SBW0SchSp4w1QSKCvxPivXdTnYYmSAsVkcC9xu3+zu6IgWeNAwN1M7DmmIM4q2+/eRxFh"
    "91BdWl+Sd4ckRQaPFjx2zgKAD/cmgKXsR5y4tO/qnqZqOdvW5Yr3Zxe3aZ8oGTNMFhP299bzAvmzaLFB"
    "BmEK88IVx+y0JSfGIeupk2I2dmJ/EzNSqkf640oOAm5lJLzi8Gl6q3vSAWHg2TRbRKni0PQn5fhMo8RT"
    "vf+QcE4x0jvWdXTVLafjJlNcVJaCUwyiTTMpVts2/zBn+iRZaFhw5ZmvdSG7YzY3yMhv1JJzEU4DifUG"
    "2XAy8ZxbMPuJaMnQWbYyieNcXcgLGja9+T5wQ7tr62pdHwTsuaZkt50iKV/cXnz46KrX7k0cNVxD+vPT"
    "1KyCrt3EWwTjLB4aWZcp0WpD4Th5MPrv2YsSkdv5DOIMj6m6LIpestvnNsc4whhrG4lqYMCLHMQFu5DL"
    "GnmW6lRP0u9sw7LwPOQiLEH4I9Wndvjfsgxy+NZgnTxcsJRktF8n21jTKH6JnSWjW7JIQEN2HYR2mKH1"
    "Mbcr+lh1JslA9I9J1VL5zsolk510FDX1ixLTt2H18lSRGQ==";

/* kid c868977f10072d0e: the hardening fixtures' second key, standing in for a rotation */
static const char FUZZ_HARDENING_OTHER_KEY_B64[] =
    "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";

/* kid 182e3400effd0d0f: tests/fixtures/server-machine-files/ */
static const char FUZZ_SERVER_MACHINE_KEY_B64[] =
    "MIIKMjALBglghkgBZQMEAxMDggohAETG0aJkt4ws0XesRnHRz32BSj71eYnF7M4RgdlW5mjIgX51DmJG"
    "aLTXB7DJ2C+akqAntdQSMZHeXtuWAGOnjcTCKCJ5mOllyLOnyijninP8W5hZ8/aq2aCS7+0gzhMY/CAk"
    "jvkxhx9VSJkoUYUaBbpaZ+jE/TKuUZSaFcp1c/E9FUV0+qn5ZnHpElQR8teoo872/WNSdM7S7nyPJRJp"
    "79mm1KKprSVIa9JRa3tmpZLUo0+HBif6SDFya5ZZ81H67wBdkpMcmngIwEqT1odHfx+u/TecwAkjd+KL"
    "IcPwrTAMK442uBxClK3o1khXbGEh693P3+SxgU1X4752JK2UYqbGSen09WeAyTzbNCGVWjoj1F6Cw1+4"
    "U5rthVywPhdpgZmf+c8T9vdc1aTdRuM5YpoQX+qQAiKCjw3bFQsfcXPoNSv7SKS/GB0jfroo0SCDKHp8"
    "VUJ+ezUUNQVE2bly4nZpysOsueuBVnAEv+QiQMpPXFZv4fqoOrThWwK3pzxPph+yBPyQ8TJiY/t5CDsx"
    "nyyoZgXks3YXY2i5GWxQxr2+z0tLutzS15/bnio63QIaKVVqJkPnN2geXJJKVH66s0OgMEmtVLZ46WeO"
    "npSKJzGs469fMkTCPTUhiOAOXxqCecQyOVo+axbTKvC3GRTR4sSkdXp1NNRFW6x0ukGiaqsQDtPHmhPK"
    "zEBkIls24JKh6wwDsHdaViSjVXrW6W/5Nx5GBt2pNFsuwUkSuNZXvKYT9NC0ZfOtYBAVbbHL+WvjJkRq"
    "TXQWFfnohzNnLemssFJvIa9fBxMTBFRVTnMsfvHY9ug+FYv3OMrw/ZIAvhXy8i+8CSXR5wmgg9WOH1cM"
    "oa+TsaWGA6atE9RhDQ5+AmvtbHzJUPtDA96+2FchVNgwzwSJqLeylFVmiB9GyHVX6RFlUhiSrx5zY1Ik"
    "AqMFDtURzTvOvCPCteL76PFQQ06Q5YRtpCAfpU5XJQX2vCm41/OSDKqq+95QrkF5eQZF6y+fExc2kscp"
    "hMEC8Nbdj6WgE/yQB0bkwX0BcfF3w1mHWlvajZfzQgRiADaxDGbrDgf/9p5mDudPDm4hsqtRZT6U71YB"
    "9KF8rpfjtX1DjngoQMc1R+WDsvgpADhcQsCH5NcFjuej0w+Adg7iEAFz8JSpNPGLQcswthHG8j8VN7FI"
    "8qJ5b/1yDUIz2XmqhZppyQ960sP3uC3U9LtMkhzX7J+LQwkF9vBUGbrmVqHrpdA1eYLG67fRV1tpnV9p"
    "v18F2r7X1BtdWZHfpLy3++lfDDZviCxKHXxxa4bfW3TUf3/8sQoebSqYKmwMCvg+whXatO3ezF+Ey/bY"
    "ILV3yhG0BVKYuE+TF92AxyFVg5EIUqZzlQ3kmFUE58hDAjej7/CdfnlxtrdNXGUEfvKolk1VegsKxDmM"
    "6XFrzatUhu0NCTHIaaMqjICRKpxKi3K9330F5Da+xOKwQyGHEVutKZQ/WdX6vaoq5542kLxKMgtJoTFA"
    "oCCVv8AuTsx3NFAYYhlQVrNuNOa38gKiRuJSNBLlPp/9K7b2Oyy0+Y2n9s3bQtJ1072aVxzla8ZuRDlZ"
    "dOzdmbq3+TaqEjCNtQCEo9iuCxNOEvG2cqOcQuGPHvFeyc+svaACmJdlDWmnkX0nuKyk6FE5YEqezwdo"
    "5VW5cpMiTX17jNSejCSN2q8GxI1xGA72d1bT5PqtlEuBQyca7wIZTZff6mnF03YoR+tLjJfV7ATNZeNE"
    "FQD7/TpBdrwjQtNhGb997kLenOsP5t43UEzA8tr4n/Ir1pt4prpgc+uuT97nGDyyFBaCCckqgiRufO+w"
    "kDTIAIRsFoa288gd1YJw2f1bwtKDcaWFlhsjB9kbyoys0JiAREnK69T6aBsKXMLXHvugijJ1f8Lp9GZ+"
    "zOIpnshBKjOVSRYVAMkam/E26Ck81nnNCTfjOpZVEWYfnjJcU9Gmo8OOXln9s6kcAKUhyqe5IsHCncVZ"
    "BDaEoKHipPrgTBt0HnJ37ZDwRa3whrnHRD8oW2Vz4Sy6WsHeYXXhBI83YZQ9zHtnwEeJI45PnSWnz14q"
    "xFtZwZOsBaVn0ITB3Nd5mi4FtEezR0aabN+KVwmdAdroyyqgEmc3XMHV1BfCJjCpAVCoA0ibcM5e2FAH"
    "CYlJvreLnVtGhTqKRzEVAHtsVkQdrvUdusZLRNnuXAa0VYL2fEIhEcPohGmzgWPNRWPzug9gsFsjKHvU"
    "S+HgfdDOIFbH4avy6DWmL08wmEwQz6Swb/9eNjw2YFzE8CjU+DjozTPczwQLe7U7enGj9h/h8UD9TUOD"
    "UN5eq+Wt1998LLPGeHPvG48vtjLaogaibjDFZAh4IBQFfltmPclkhgE9pr+Gpv68EfovqOMVdTbwEcHm"
    "QhwsKYf0K2xKfq7IMiNCHBimVk8X8nnd76mIrRC4VTB5bBjp5PaaEC+clozngziltd1Bz+R+nK/PMbI6"
    "xdrlqNTT0vP9R3yjkcnV5+mxFPPODLl/6g3WJb3DmsAwsQq38DBY9Z2m8KHHvUFfQ4SyYsSGqQeD95bE"
    "7sSh/0ymxldtVwrkP6kYIpxGi9f54AT/7j8Zlck0UEZ7ACVAWuLO+brN/AAdr+xWOb1TFLBNs1qBjY9p"
    "c/57lolelB6hefyLwuDHzp5tWpVGQVmp+BiwepD6S+ngOdqUd+e8MSrDCJN2grgbX37MsIKeHw9IS0b4"
    "8jt3MOSL27QZnjKLCj/Nb2LwLsSLkzim9X9rK0bpZY3TSsDpJwSV7FZK7zOyMf45wjLFbNKqsmOIuV0V"
    "o9uoU0LDcU/LytcYimMxOudnjdJFucTIah0MqvsBU70JSx9+THUjCWNEx5Nmrkr4loYxaKa2UN7nrGsI"
    "s4QFCDOWSpLq1zCQ72pxO2ioOD5EkAYthyxN8bjL5QIyAhtFEIoCZBq9w5HXtEsDSGz/fFdP6KH1o9Mx"
    "KvjhrQnNqcyfVdYScUHvYY1II8N/n92jiW48wXHMW/glb4xe9+YS1+CLkWdQBvXO3FKxKXSpvKPLNPCi"
    "dCjHfJHi6pWZo54NQc30drUWqWpVI8ADkZdbO0VuGrIQHSHsPaO3dM+InRXkgQSyg2ZAGrwo3CsdJjgw"
    "pipJ8suMh6STyeW72lefvD5cuYw7M7RU+FPYFCDyXGgPbMYm8in5vPZG37KCpLKp8OCCVuqQuB+4v20T"
    "nwCrzDLhptGflFrQxUqgmorwbvyIVifCXxrJySICylN0/hp/bDsPGCukW2gw8dHYA/PQbKJotrNeyBuB"
    "oiKcsRkkox52sdekUMw1bg4VlqyuxO4aHGwHrK9hXEUFoI2XXtt3XDIX9dWiqUX+Cm0g2FebkwbRPUdn"
    "BoAJl0QLrLn2r9RhjZ6jdSR5lCqAPRYdZsWPyRZcNFqMHLEtdaTWt8twoBXAKu9bSYE0GHOfD9Eyhhb1"
    "IHP079D1koPExJPXr0Lo81RdSDEMe01ecf3/iOgz8AhZuA==";

/* tests/fixtures/offline/offline-bundle-v1.json: the key its `ok` bundles are signed with */
static const char FUZZ_OFFLINE_BUNDLE_KEY_B64[] =
    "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";

/* tests/fixtures/offline/offline-bundle-v1.json: the second key of the trusted set */
static const char FUZZ_OFFLINE_BUNDLE_OTHER_KEY_B64[] =
    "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";

/*
 * A key set of up to two keys (NULL for none), built once and kept for the
 * life of the process: a fresh set on every call would spend each iteration
 * on setup rather than on the input. It stays reachable through the caller's
 * static pointer, so it is never reported as a leak.
 */
static inline TamgaSigningKeySet *fuzz_key_set_of(const char *first, const char *second) {
    TamgaSigningKeySet *set = NULL;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK) {
        return NULL;
    }
    if ((first != NULL && tamga_signing_key_set_add_public_key(set, first) != TAMGA_OK) ||
        (second != NULL && tamga_signing_key_set_add_public_key(set, second) != TAMGA_OK)) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

#endif /* TAMGA_FUZZ_KEYS_H */
