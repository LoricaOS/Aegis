#ifndef AEGIS_CRYPTROOT_H
#define AEGIS_CRYPTROOT_H
#include "blkdev.h"
#include "cryptroot_crypto.h"
typedef struct { blkdev_t *parent; cryptroot_xts_ctx_t xts; } crypt_priv_t;
/* Temporary, unregistered view for an exclusively claimed offline volume. */
int cryptroot_view(blkdev_t *parent, const uint8_t key[64], blkdev_t *view,
                   crypt_priv_t *state);
/* Return the original device name for plaintext media, "cryptroot" after a
 * successful unlock, or NULL when an encrypted device cannot be unlocked. */
const char *cryptroot_open(const char *devname);
#endif
