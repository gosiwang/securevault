#ifndef STORAGE_H
#define STORAGE_H

#include "keygen.h"
#include <time.h>

typedef struct {
    char   id[KEY_ID_SIZE];
    char   type[8];      /* "aes" or "rsa" */
    time_t created;
    size_t key_len;
} KeyMeta;

int  storage_init(void);
int  storage_save(const GeneratedKey *key);
int  storage_load_meta(const char *id, KeyMeta *meta);
int  storage_load_key(const char *id, uint8_t **key_data, size_t *key_len);
int  storage_list(KeyMeta *list, int max_count, int *count_out);
void storage_get_key_path(const char *id, const char *suffix,
                          char *path_out, size_t path_size);

#endif /* STORAGE_H */
