#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <time.h>

#include "keygen.h"
#include "storage.h"
#include "crypto.h"
#include "logger.h"

/* ─────────────────────────── helpers ─────────────────────────── */

static void print_usage(void) {
    printf(
        "SecureVault v1.0 — AES-256 Key Management CLI\n"
        "\n"
        "Usage: securevault <command> [options]\n"
        "\n"
        "Commands:\n"
        "  keygen  --type <aes|rsa>          Generate a new key\n"
        "  list                               List all stored keys\n"
        "  info    --key <id>                 Show key metadata\n"
        "  encrypt --key <id> --file <path>   Encrypt a file (AES)\n"
        "  decrypt --key <id> --file <path>   Decrypt a file (AES)\n"
        "  help                               Show this message\n"
        "\n"
        "Examples:\n"
        "  securevault keygen  --type aes\n"
        "  securevault list\n"
        "  securevault encrypt --key <id> --file secret.txt\n"
        "  securevault decrypt --key <id> --file secret.txt.enc\n"
    );
}

/* ─────────────────────────── commands ────────────────────────── */

static int cmd_keygen(const char *type) {
    GeneratedKey key;
    int ret;

    if (strcmp(type, "aes") == 0) {
        ret = keygen_aes(&key);
    } else if (strcmp(type, "rsa") == 0) {
        printf("[*] Generating RSA-2048 key pair (this may take a moment)...\n");
        ret = keygen_rsa(&key);
    } else {
        fprintf(stderr, "[ERROR] Unknown key type '%s'  (use 'aes' or 'rsa')\n", type);
        return 1;
    }

    if (ret != 0) {
        fprintf(stderr, "[ERROR] Key generation failed\n");
        return 1;
    }

    if (storage_save(&key) != 0) {
        fprintf(stderr, "[ERROR] Failed to save key\n");
        keygen_free(&key); return 1;
    }

    printf("[+] Key generated successfully\n");
    printf("    ID      : %s\n", key.id);
    printf("    Type    : %s\n", type);
    printf("    Size    : %zu bytes (%zu bits)\n", key.key_len, key.key_len * 8);
    LOG_INFO("Generated %s key: %s", type, key.id);

    keygen_free(&key);
    return 0;
}

static int cmd_list(void) {
    KeyMeta list[128];
    int count = 0;

    if (storage_list(list, 128, &count) != 0) {
        fprintf(stderr, "[ERROR] Failed to list keys\n"); return 1;
    }

    if (count == 0) {
        printf("No keys found. Run: securevault keygen --type aes\n");
        return 0;
    }

    printf("%-38s  %-5s  %-10s  %s\n", "KEY ID", "TYPE", "SIZE(B)", "CREATED");
    printf("%-38s  %-5s  %-10s  %s\n",
           "--------------------------------------", "-----",
           "----------", "-------------------");

    for (int i = 0; i < count; i++) {
        char timebuf[32];
        struct tm *tm_info = localtime(&list[i].created);
        strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M", tm_info);
        printf("%-38s  %-5s  %-10zu  %s\n",
               list[i].id, list[i].type, list[i].key_len, timebuf);
    }
    return 0;
}

static int cmd_info(const char *key_id) {
    KeyMeta meta = {0};
    if (storage_load_meta(key_id, &meta) != 0) {
        fprintf(stderr, "[ERROR] Key '%s' not found\n", key_id); return 1;
    }

    char timebuf[32];
    struct tm *tm_info = localtime(&meta.created);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm_info);

    printf("┌── Key information ──────────────────────────┐\n");
    printf("│  ID      : %-36s │\n", meta.id);
    printf("│  Type    : %-36s │\n", meta.type);
    printf("│  Size    : %-2zu bytes (%zu bits)              │\n",
           meta.key_len, meta.key_len * 8);
    printf("│  Created : %-36s │\n", timebuf);
    printf("└─────────────────────────────────────────────┘\n");
    return 0;
}

static int cmd_encrypt(const char *key_id, const char *file_path) {
    uint8_t *key_data = NULL;
    size_t   key_len  = 0;

    if (storage_load_key(key_id, &key_data, &key_len) != 0) {
        fprintf(stderr, "[ERROR] Key '%s' not found\n", key_id); return 1;
    }

    if (key_len != 32) {
        fprintf(stderr, "[ERROR] Only AES-256 keys can encrypt files\n");
        free(key_data); return 1;
    }

    char out_path[512];
    snprintf(out_path, sizeof(out_path), "%s.enc", file_path);

    printf("[*] Encrypting  '%s'\n    → '%s'\n", file_path, out_path);
    int ret = crypto_encrypt_file(file_path, out_path, key_data, key_len);
    free(key_data);

    if (ret != 0) { fprintf(stderr, "[ERROR] Encryption failed\n"); return 1; }
    printf("[+] Done: %s\n", out_path);
    LOG_INFO("Encrypted: %s → %s  (key: %s)", file_path, out_path, key_id);
    return 0;
}

static int cmd_decrypt(const char *key_id, const char *file_path) {
    uint8_t *key_data = NULL;
    size_t   key_len  = 0;

    if (storage_load_key(key_id, &key_data, &key_len) != 0) {
        fprintf(stderr, "[ERROR] Key '%s' not found\n", key_id); return 1;
    }

    /* Output: strip ".enc" → ".dec", otherwise append ".dec" */
    char out_path[512];
    size_t flen = strlen(file_path);
    if (flen > 4 && strcmp(file_path + flen - 4, ".enc") == 0) {
        snprintf(out_path, sizeof(out_path), "%.*s.dec", (int)(flen - 4), file_path);
    } else {
        snprintf(out_path, sizeof(out_path), "%s.dec", file_path);
    }

    printf("[*] Decrypting  '%s'\n    → '%s'\n", file_path, out_path);
    int ret = crypto_decrypt_file(file_path, out_path, key_data, key_len);
    free(key_data);

    if (ret != 0) { fprintf(stderr, "[ERROR] Decryption failed\n"); return 1; }
    printf("[+] Done: %s\n", out_path);
    LOG_INFO("Decrypted: %s → %s  (key: %s)", file_path, out_path, key_id);
    return 0;
}

/* ─────────────────────────────── main ────────────────────────── */

int main(int argc, char *argv[]) {
    if (argc < 2) { print_usage(); return 1; }

    if (storage_init() != 0) {
        fprintf(stderr, "[ERROR] Storage initialisation failed\n"); return 1;
    }

    /* Logger: ~/.securevault/securevault.log */
    char log_path[512];
    snprintf(log_path, sizeof(log_path), "%s/.securevault/securevault.log",
             getenv("HOME") ? getenv("HOME") : "/tmp");
    logger_init(log_path);

    /* ── Option parsing for sub-commands ── */
    static struct option long_opts[] = {
        {"type", required_argument, 0, 't'},
        {"key",  required_argument, 0, 'k'},
        {"file", required_argument, 0, 'f'},
        {0, 0, 0, 0}
    };

    const char *cmd      = argv[1];
    char       *type_arg = NULL;
    char       *key_arg  = NULL;
    char       *file_arg = NULL;
    int         opt;

    optind = 2; /* skip argv[0] and argv[1] (the sub-command) */
    while ((opt = getopt_long(argc, argv, "t:k:f:", long_opts, NULL)) != -1) {
        switch (opt) {
            case 't': type_arg = optarg; break;
            case 'k': key_arg  = optarg; break;
            case 'f': file_arg = optarg; break;
            default: break;
        }
    }

    int ret = 0;

    if (strcmp(cmd, "keygen") == 0) {
        if (!type_arg) { fprintf(stderr, "[ERROR] --type required\n"); ret = 1; }
        else            ret = cmd_keygen(type_arg);

    } else if (strcmp(cmd, "list") == 0) {
        ret = cmd_list();

    } else if (strcmp(cmd, "info") == 0) {
        if (!key_arg) { fprintf(stderr, "[ERROR] --key required\n"); ret = 1; }
        else           ret = cmd_info(key_arg);

    } else if (strcmp(cmd, "encrypt") == 0) {
        if (!key_arg || !file_arg) {
            fprintf(stderr, "[ERROR] --key and --file required\n"); ret = 1;
        } else {
            ret = cmd_encrypt(key_arg, file_arg);
        }

    } else if (strcmp(cmd, "decrypt") == 0) {
        if (!key_arg || !file_arg) {
            fprintf(stderr, "[ERROR] --key and --file required\n"); ret = 1;
        } else {
            ret = cmd_decrypt(key_arg, file_arg);
        }

    } else if (strcmp(cmd, "help") == 0 ||
               strcmp(cmd, "--help") == 0 ||
               strcmp(cmd, "-h") == 0) {
        print_usage();

    } else {
        fprintf(stderr, "[ERROR] Unknown command '%s'\n\n", cmd);
        print_usage();
        ret = 1;
    }

    logger_destroy();
    return ret;
}
