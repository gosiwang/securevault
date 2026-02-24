#include "storage.h"
#include <stdint.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pwd.h>

static char g_vault_dir[1024];

static const char *get_home(void) {
    const char *home = getenv("HOME");
    if (!home) {
        struct passwd *pw = getpwuid(getuid());
        home = pw ? pw->pw_dir : "/tmp";
    }
    return home;
}

int storage_init(void) {
    const char *home = get_home();
    char base[1024];
    snprintf(base, sizeof(base), "%s/.securevault", home);
    snprintf(g_vault_dir, sizeof(g_vault_dir) - 1, "%s/keys", base);
    g_vault_dir[sizeof(g_vault_dir) - 1] = '\0';

    /* mkdir -p ~/.securevault/keys with strict permissions */
    if (mkdir(base, 0700) != 0 && errno != EEXIST) {
        perror("mkdir ~/.securevault"); return -1;
    }
    if (mkdir(g_vault_dir, 0700) != 0 && errno != EEXIST) {
        perror("mkdir keys"); return -1;
    }
    return 0;
}

void storage_get_key_path(const char *id, const char *suffix,
                          char *path_out, size_t path_size) {
    snprintf(path_out, path_size > 0 ? path_size - 1 : 0,
             "%s/%s.%s", g_vault_dir, id, suffix);
    if (path_size > 0) path_out[path_size - 1] = '\0';
}

int storage_save(const GeneratedKey *key) {
    char path[1024];

    /* --- Write binary key data (.key) with mode 0600 --- */
    storage_get_key_path(key->id, "key", path, sizeof(path));
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror("open .key"); return -1; }
    if (write(fd, key->key_data, key->key_len) < 0) {
        perror("write .key"); close(fd); return -1;
    }
    close(fd);

    /* --- Write public key for RSA (.pub) --- */
    if (key->type == KEY_TYPE_RSA && key->pub_data) {
        storage_get_key_path(key->id, "pub", path, sizeof(path));
        fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            if (write(fd, key->pub_data, key->pub_len) < 0)
                perror("write .pub");
            close(fd);
        }
    }

    /* --- Write metadata (.meta) --- */
    storage_get_key_path(key->id, "meta", path, sizeof(path));
    FILE *f = fopen(path, "w");
    if (!f) { perror("open .meta"); return -1; }
    fprintf(f, "id=%s\n",      key->id);
    fprintf(f, "type=%s\n",    key->type == KEY_TYPE_AES ? "aes" : "rsa");
    fprintf(f, "created=%ld\n",(long)time(NULL));
    fprintf(f, "key_len=%zu\n", key->key_len);
    fclose(f);
    chmod(path, 0600);

    return 0;
}

int storage_load_meta(const char *id, KeyMeta *meta) {
    char path[1024];
    storage_get_key_path(id, "meta", path, sizeof(path));

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[256], k[64], v[192];
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%63[^=]=%191s", k, v) != 2) continue;
        if (strcmp(k, "id") == 0) {
            snprintf(meta->id, sizeof(meta->id), "%.36s", v);
        } else if (strcmp(k, "type") == 0) {
            snprintf(meta->type, sizeof(meta->type), "%.7s", v);
        } else if (strcmp(k, "created") == 0) {
            meta->created = (time_t)atol(v);
        } else if (strcmp(k, "key_len") == 0) {
            meta->key_len = (size_t)atol(v);
        }
    }
    fclose(f);
    return 0;
}

int storage_load_key(const char *id, uint8_t **key_data, size_t *key_len) {
    KeyMeta meta = {0};
    if (storage_load_meta(id, &meta) != 0) return -1;

    char path[1024]; /* same size as g_vault_dir to avoid truncation */
    storage_get_key_path(id, "key", path, sizeof(path));

    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open .key"); return -1; }

    *key_data = malloc(meta.key_len);
    if (!*key_data) { close(fd); return -1; }

    ssize_t n = read(fd, *key_data, meta.key_len);
    close(fd);
    if (n != (ssize_t)meta.key_len) {
        free(*key_data); *key_data = NULL; return -1;
    }
    *key_len = meta.key_len;
    return 0;
}

int storage_list(KeyMeta *list, int max_count, int *count_out) {
    *count_out = 0;
    DIR *dir = opendir(g_vault_dir);
    if (!dir) { return -1; }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && *count_out < max_count) {
        char *dot = strrchr(ent->d_name, '.');
        if (!dot || strcmp(dot, ".meta") != 0) continue;

        size_t id_len = (size_t)(dot - ent->d_name);
        if (id_len == 0 || id_len >= KEY_ID_SIZE) continue;

        memset(&list[*count_out], 0, sizeof(KeyMeta));
        snprintf(list[*count_out].id, sizeof(list[*count_out].id),
                 "%.*s", (int)id_len, ent->d_name);
        storage_load_meta(list[*count_out].id, &list[*count_out]);
        (*count_out)++;
    }
    closedir(dir);
    return 0;
}
