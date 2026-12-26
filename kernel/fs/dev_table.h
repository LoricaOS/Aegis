#ifndef AEGIS_DEV_TABLE_H
#define AEGIS_DEV_TABLE_H

#include "vfs.h"

/* Open /dev or a named character device. The VFS handles PTY allocation
 * and numbered slaves before calling this function. */
int dev_table_open(const char *path, vfs_file_t *out);

/* Return metadata for a named character device, or -ENOENT. */
int dev_table_stat(const char *path, k_stat_t *out);

#endif /* AEGIS_DEV_TABLE_H */
