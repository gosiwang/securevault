#include "crypto.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUFFER_SIZE 4096

int crypto_encrypt_file(const char *input_path, const char *output_path,
                        const uint8_t *key, size_t key_len) {
    if (key_len != 32) {
        fprintf(stderr, "[ERROR] AES-256 requires a 32-byte key\n");
        return -1;
    }

    FILE *in  = fopen(input_path,  "rb");
    FILE *out = fopen(output_path, "wb");
    if (!in || !out) {
        perror("fopen");
        if (in)  fclose(in);
        if (out) fclose(out);
        return -1;
    }

    /* Generate a cryptographically random IV */
    uint8_t iv[AES_IV_SIZE];
    if (RAND_bytes(iv, AES_IV_SIZE) != 1) {
        fclose(in); fclose(out); return -1;
    }
    fwrite(iv, 1, AES_IV_SIZE, out);  /* Prepend IV to output */

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);

    uint8_t inbuf[BUFFER_SIZE];
    uint8_t outbuf[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    int outlen = 0;
    int ret    = 0;
    size_t n;

    while ((n = fread(inbuf, 1, BUFFER_SIZE, in)) > 0) {
        if (EVP_EncryptUpdate(ctx, outbuf, &outlen, inbuf, (int)n) != 1) {
            ret = -1; break;
        }
        fwrite(outbuf, 1, (size_t)outlen, out);
    }

    if (ret == 0) {
        if (EVP_EncryptFinal_ex(ctx, outbuf, &outlen) != 1)
            ret = -1;
        else
            fwrite(outbuf, 1, (size_t)outlen, out);
    }

    EVP_CIPHER_CTX_free(ctx);
    fclose(in);
    fclose(out);
    return ret;
}

int crypto_decrypt_file(const char *input_path, const char *output_path,
                        const uint8_t *key, size_t key_len) {
    if (key_len != 32) {
        fprintf(stderr, "[ERROR] AES-256 requires a 32-byte key\n");
        return -1;
    }

    FILE *in  = fopen(input_path,  "rb");
    FILE *out = fopen(output_path, "wb");
    if (!in || !out) {
        perror("fopen");
        if (in)  fclose(in);
        if (out) fclose(out);
        return -1;
    }

    /* Read the IV prepended during encryption */
    uint8_t iv[AES_IV_SIZE];
    if (fread(iv, 1, AES_IV_SIZE, in) != AES_IV_SIZE) {
        fprintf(stderr, "[ERROR] Invalid or truncated encrypted file\n");
        fclose(in); fclose(out); return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);

    uint8_t inbuf[BUFFER_SIZE];
    uint8_t outbuf[BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH];
    int outlen = 0;
    int ret    = 0;
    size_t n;

    while ((n = fread(inbuf, 1, BUFFER_SIZE, in)) > 0) {
        if (EVP_DecryptUpdate(ctx, outbuf, &outlen, inbuf, (int)n) != 1) {
            ret = -1; break;
        }
        fwrite(outbuf, 1, (size_t)outlen, out);
    }

    if (ret == 0) {
        if (EVP_DecryptFinal_ex(ctx, outbuf, &outlen) != 1) {
            fprintf(stderr, "[ERROR] Decryption failed — wrong key or corrupted data\n");
            ret = -1;
        } else {
            fwrite(outbuf, 1, (size_t)outlen, out);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    fclose(in);
    fclose(out);
    return ret;
}
