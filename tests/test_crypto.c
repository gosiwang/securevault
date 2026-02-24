/*
 * test_crypto.c — SecureVault unit tests
 *
 * Build: make test
 * Run:   ./build/test_crypto
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "../src/keygen.h"
#include "../src/crypto.h"
#include "../src/storage.h"

/* ─── Test helpers ─────────────────────────────────────────────── */

static int g_pass = 0, g_fail = 0;

#define TEST(name) printf("  %-45s ", name)
#define PASS()     do { printf("✓ PASS\n"); g_pass++; } while(0)
#define FAIL(msg)  do { printf("✗ FAIL: %s\n", msg); g_fail++; return -1; } while(0)

/* ─── Test cases ───────────────────────────────────────────────── */

static int test_aes_keygen(void) {
    TEST("AES-256 key generation");
    GeneratedKey key = {0};
    if (keygen_aes(&key) != 0)      FAIL("keygen_aes() returned error");
    if (key.key_len != 32)          FAIL("key_len != 32");
    if (key.key_data == NULL)       FAIL("key_data is NULL");
    if (key.id[8] != '-')           FAIL("UUID format invalid");
    keygen_free(&key);
    PASS();
    return 0;
}

static int test_unique_ids(void) {
    TEST("UUID v4 uniqueness (1000 IDs)");
    char ids[1000][KEY_ID_SIZE];
    for (int i = 0; i < 1000; i++)
        keygen_generate_id(ids[i]);
    for (int i = 0; i < 999; i++)
        if (strcmp(ids[i], ids[i+1]) == 0)
            FAIL("duplicate UUID detected");
    PASS();
    return 0;
}

static int test_encrypt_decrypt_roundtrip(void) {
    TEST("AES-256-CBC encrypt → decrypt round-trip");
    GeneratedKey key = {0};
    keygen_aes(&key);

    const char *plain = "Hello, SecureVault! Testing AES-256-CBC encryption.";
    FILE *f = fopen("/tmp/sv_plain.txt", "wb");
    if (!f) FAIL("cannot create temp file");
    fputs(plain, f);
    fclose(f);

    if (crypto_encrypt_file("/tmp/sv_plain.txt", "/tmp/sv_test.enc",
                            key.key_data, key.key_len) != 0)
        FAIL("encryption failed");

    if (crypto_decrypt_file("/tmp/sv_test.enc", "/tmp/sv_out.txt",
                            key.key_data, key.key_len) != 0)
        FAIL("decryption failed");

    char buf[256] = {0};
    f = fopen("/tmp/sv_out.txt", "rb");
    if (!f) FAIL("cannot open decrypted file");
    fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);

    if (strcmp(buf, plain) != 0) FAIL("decrypted content mismatch");

    keygen_free(&key);
    remove("/tmp/sv_plain.txt");
    remove("/tmp/sv_test.enc");
    remove("/tmp/sv_out.txt");
    PASS();
    return 0;
}

static int test_wrong_key_fails(void) {
    TEST("Wrong key decryption → returns error");
    GeneratedKey k1 = {0}, k2 = {0};
    keygen_aes(&k1);
    keygen_aes(&k2);

    FILE *f = fopen("/tmp/sv_wk_plain.txt", "wb");
    fputs("secret", f); fclose(f);

    crypto_encrypt_file("/tmp/sv_wk_plain.txt", "/tmp/sv_wk.enc",
                        k1.key_data, k1.key_len);

    int ret = crypto_decrypt_file("/tmp/sv_wk.enc", "/tmp/sv_wk_out.txt",
                                  k2.key_data, k2.key_len);

    keygen_free(&k1); keygen_free(&k2);
    remove("/tmp/sv_wk_plain.txt");
    remove("/tmp/sv_wk.enc");
    remove("/tmp/sv_wk_out.txt");

    if (ret == 0) FAIL("should have failed with wrong key");
    PASS();
    return 0;
}

static int test_storage_save_load(void) {
    TEST("Key storage: save and load");
    storage_init();

    GeneratedKey key = {0};
    keygen_aes(&key);

    char    saved_id[KEY_ID_SIZE];
    uint8_t saved_data[32];
    size_t  saved_len = key.key_len;
    strncpy(saved_id, key.id, KEY_ID_SIZE);
    memcpy(saved_data, key.key_data, 32);

    if (storage_save(&key) != 0) FAIL("storage_save() failed");
    keygen_free(&key);

    uint8_t *loaded = NULL;
    size_t   loaded_len = 0;
    if (storage_load_key(saved_id, &loaded, &loaded_len) != 0)
        FAIL("storage_load_key() failed");

    if (loaded_len != saved_len || memcmp(loaded, saved_data, saved_len) != 0)
        { free(loaded); FAIL("loaded data differs from saved"); }

    free(loaded);
    PASS();
    return 0;
}

static int test_storage_list(void) {
    TEST("Key storage: list returns results");
    KeyMeta list[64];
    int count = 0;
    if (storage_list(list, 64, &count) != 0) FAIL("storage_list() failed");
    if (count < 1) FAIL("expected at least 1 key (from previous test)");
    PASS();
    return 0;
}

/* ─── Runner ───────────────────────────────────────────────────── */

int main(void) {
    printf("\n╔═══════════════════════════════════════╗\n");
    printf("║   SecureVault — Unit Test Suite       ║\n");
    printf("╚═══════════════════════════════════════╝\n\n");

    test_aes_keygen();
    test_unique_ids();
    test_encrypt_decrypt_roundtrip();
    test_wrong_key_fails();
    test_storage_save_load();
    test_storage_list();

    printf("\n─────────────────────────────────────────\n");
    printf("Results: %d passed, %d failed\n\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
