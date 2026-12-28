// lara_ed25519.c — replaces lara-f2's Swift CryptoKit hook
// (lara_swift_ed25519_verify) with TweetNaCl's public-domain ed25519 verify.
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "tweetnacl.h"

void randombytes(unsigned char *x, unsigned long long xlen) {
    if (x && xlen) memset(x, 0, (size_t)xlen);
}

bool lara_swift_ed25519_verify(const uint8_t *pub, const uint8_t *msg,
                               size_t msgLen, const uint8_t *sig, size_t sigLen) {
    if (!pub || !sig || sigLen != 64) return false;
    if (msgLen && !msg) return false;
    unsigned long long n = 64ULL + (unsigned long long)msgLen;
    unsigned char *sm = (unsigned char *)malloc((size_t)n);
    unsigned char *m = (unsigned char *)malloc((size_t)n + 1);
    if (!sm || !m) { free(sm); free(m); return false; }
    memcpy(sm, sig, 64);
    if (msgLen) memcpy(sm + 64, msg, msgLen);
    unsigned long long mlen = 0;
    int r = crypto_sign_open(m, &mlen, sm, n, pub);
    free(sm); free(m);
    return r == 0;
}
