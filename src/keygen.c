#include "keygen.h"

#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Generate a UUID v4 string */
void keygen_generate_id(char *id_out) {
    uint8_t b[16];
    RAND_bytes(b, sizeof(b));

    /* Set UUID version 4 and variant bits */
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;

    snprintf(id_out, KEY_ID_SIZE,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2],  b[3],
             b[4], b[5], b[6],  b[7],
             b[8], b[9], b[10], b[11],
             b[12], b[13], b[14], b[15]);
}

/* Generate an AES-256 key (32 cryptographically random bytes) */
int keygen_aes(GeneratedKey *out) {
    memset(out, 0, sizeof(*out));
    keygen_generate_id(out->id);
    out->type    = KEY_TYPE_AES;
    out->key_len = AES_KEY_SIZE;

    out->key_data = malloc(AES_KEY_SIZE);
    if (!out->key_data) return -1;

    if (RAND_bytes(out->key_data, AES_KEY_SIZE) != 1) {
        free(out->key_data);
        out->key_data = NULL;
        return -1;
    }
    return 0;
}

/* Generate an RSA-2048 key pair; private/public stored as DER */
int keygen_rsa(GeneratedKey *out) {
    memset(out, 0, sizeof(*out));
    keygen_generate_id(out->id);
    out->type = KEY_TYPE_RSA;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) return -1;

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, RSA_KEY_BITS) <= 0 ||
        EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }
    EVP_PKEY_CTX_free(ctx);

    /* Serialize private key → DER */
    int priv_len = i2d_PrivateKey(pkey, NULL);
    if (priv_len <= 0) { EVP_PKEY_free(pkey); return -1; }
    out->key_data = malloc((size_t)priv_len);
    if (!out->key_data) { EVP_PKEY_free(pkey); return -1; }
    uint8_t *tmp = out->key_data;
    out->key_len = (size_t)i2d_PrivateKey(pkey, &tmp);

    /* Serialize public key → DER */
    int pub_len = i2d_PUBKEY(pkey, NULL);
    if (pub_len <= 0) { free(out->key_data); EVP_PKEY_free(pkey); return -1; }
    out->pub_data = malloc((size_t)pub_len);
    if (!out->pub_data) { free(out->key_data); EVP_PKEY_free(pkey); return -1; }
    uint8_t *tmp2 = out->pub_data;
    out->pub_len  = (size_t)i2d_PUBKEY(pkey, &tmp2);

    EVP_PKEY_free(pkey);
    return 0;
}

void keygen_free(GeneratedKey *key) {
    if (!key) return;
    if (key->key_data) { free(key->key_data); key->key_data = NULL; }
    if (key->pub_data) { free(key->pub_data); key->pub_data = NULL; }
}
