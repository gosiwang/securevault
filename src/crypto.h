#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

#define AES_IV_SIZE 16  /* 128-bit IV for AES-CBC */

/*
 * Encrypt input_path using AES-256-CBC.
 * The 16-byte random IV is prepended to output_path.
 * key must be exactly 32 bytes.
 * Returns 0 on success, -1 on error.
 */
int crypto_encrypt_file(const char *input_path, const char *output_path,
                        const uint8_t *key, size_t key_len);

/*
 * Decrypt input_path (must have IV prepended) using AES-256-CBC.
 * Returns 0 on success, -1 on error.
 */
int crypto_decrypt_file(const char *input_path, const char *output_path,
                        const uint8_t *key, size_t key_len);

#endif /* CRYPTO_H */
