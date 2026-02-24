#ifndef KEYGEN_H
#define KEYGEN_H

#include <stddef.h>
#include <stdint.h>

#define AES_KEY_SIZE  32    /* 256 bits */
#define RSA_KEY_BITS  2048
#define KEY_ID_SIZE   37    /* UUID: 8-4-4-4-12 + null */

typedef enum {
    KEY_TYPE_AES,
    KEY_TYPE_RSA
} KeyType;

typedef struct {
    char     id[KEY_ID_SIZE];
    KeyType  type;
    uint8_t *key_data;   /* AES: raw bytes | RSA: DER private key */
    size_t   key_len;
    uint8_t *pub_data;   /* RSA: DER public key | AES: NULL */
    size_t   pub_len;
} GeneratedKey;

int  keygen_aes(GeneratedKey *out);
int  keygen_rsa(GeneratedKey *out);
void keygen_free(GeneratedKey *key);
void keygen_generate_id(char *id_out);  /* UUID v4 */

#endif /* KEYGEN_H */
