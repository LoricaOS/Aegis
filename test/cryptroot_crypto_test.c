#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../kernel/fs/cryptroot_crypto.h"

static int matches_hex(const uint8_t *bytes, const char *expected, size_t count)
{
    static const char hex[] = "0123456789abcdef";
    if (strlen(expected) != count * 2)
        return 0;
    for (size_t i = 0; i < count; i++)
        if (hex[bytes[i] >> 4] != expected[2 * i] ||
            hex[bytes[i] & 15] != expected[2 * i + 1])
            return 0;
    return 1;
}

int main(void)
{
    uint8_t key[64], salt[16] = "salt";
    cryptroot_pbkdf2((const uint8_t *)"password", 8, salt, 1, key);
    if (!matches_hex(key, "3267a06614b9d090bc3e684eebdb6af8ee753cf80b7f7f7cf5e676c65422d054"
                          "c3768ac71225a68d960ce3c695e6b0513b4802812b545751707cc550ac0d45a0", 64))
        return 1;

    /* Python hashlib.pbkdf2_hmac and hmac.digest, salt zero-padded to 16
     * bytes. Check the installer's work factor and both halves of the key. */
    uint8_t verify[32];
    cryptroot_pbkdf2((const uint8_t *)"password", 8, salt, 100000, key);
    if (!matches_hex(key, "30b21944d0a92aff52c714d73cc8ed3e917f2fc02d6c548dbe59b09dc082449b"
                          "5e4cff9fe7741b358c5009ec092071e995543d441b51c8d88c2cf0c84d9c99c4", 64))
        return 4;
    cryptroot_verifier(key, verify);
    if (!matches_hex(verify, "a731adc5fb48e3739df24432523a1913456004fed22282be5fbf0dbe6c2e2e4c", 32))
        return 5;
    uint8_t pw[65];
    for (size_t i = 0; i < sizeof(pw); ++i) pw[i] = (uint8_t)i;
    cryptroot_pbkdf2(pw, 64, salt, 2, key);
    if (!matches_hex(key, "b745e36ff50a6854ebd031db47da69e19bb98181caf9d871aa02e2c2ea220802"
                          "e1962b3cd9eb4f80d5e90ca74d11d0b26991a61025b87d72eda441ac8b36676d", 64))
        return 6;
    cryptroot_pbkdf2(pw, 65, salt, 3, key);
    if (!matches_hex(key, "d7cd78a77c7997755ed4ef41753f34d10dc673ba5eb9ac026817188778692452"
                          "67b129a99d3be28ff6e04a2d39568a2e82620e7cbe027f02c16a176b6a845ec9", 64))
        return 7;

    static const char plaintext[] = "0123456789abcdef0123456789abcdef";
    uint8_t data[sizeof(plaintext) - 1];
    memcpy(data, plaintext, sizeof(data));
    for (size_t i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)i;
    cryptroot_xts_ctx_t ctx;
    cryptroot_xts_init(&ctx, key);
    cryptroot_xts(&ctx, data, sizeof(data), 5, 1);
    if (!matches_hex(data, "a8f5c3ecbc0111003e7cdb3b0678bb8844f42eee4a7ec348da7d35ac4a75fef5", sizeof(data)))
        return 2;
    cryptroot_xts(&ctx, data, sizeof(data), 5, 0);
    if (memcmp(data, plaintext, sizeof(data)))
        return 3;

    puts("cryptroot-crypto: PASS (PBKDF2 and AES-256-XTS vectors)");
    return 0;
}
