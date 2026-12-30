#pragma once
#include "ext2_internal.h"

/* The per-mount lock covers the entire synchronous transaction. A positive
 * finish result (bytes written) has durable homes but may leave its redo
 * published. Sync retires it; clean detach/shutdown must sync before close.
 * Close itself also serves failed attachment and disconnected media. */
typedef struct ext_journal ext_journal_t;
int journal_open(ext2_volume_t *v, ext_journal_t **out);
void journal_close(ext_journal_t *j);
int journal_begin(ext_journal_t *j);
int journal_finish(ext_journal_t *j, int result);
int journal_sync(ext_journal_t *j);
int journal_orphan(ext_journal_t *j, uint32_t ino, ext2_inode_t *in);
int journal_reclaim(ext_journal_t *j, uint32_t ino);
