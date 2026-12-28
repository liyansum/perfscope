#ifndef TWEETNACL_H
#define TWEETNACL_H
#include <stdint.h>
int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long n,
                     const unsigned char *pk);
#endif
