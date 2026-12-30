/* ext2_dir.c — ext2 directory entry helpers: lookup_parent, add_entry, remove_entry */
#include "ext2_internal.h"

/* ext2_lookup_parent — split "/path/to/file" into parent inode and basename.
 * On success, *parent_ino_out and *basename_out are set; returns 0.
 * Returns -1 if the parent cannot be opened or read, -ENOTDIR if it is not
 * a directory. */
int ext2_lookup_parent(const char *path, uint32_t *parent_ino_out,
                       const char **basename_out)
{
    const char *last_slash = path;
    const char *p = path;
    while (*p) {
        if (*p == '/')
            last_slash = p;
        p++;
    }
    if (last_slash == path) {
        /* file sits directly in root */
        *parent_ino_out = EXT2_ROOT_INODE;
        *basename_out = path + 1; /* skip leading '/' */
    } else {
        char parent_path[256];
        uint32_t plen = (uint32_t)(last_slash - path);
        if (plen == 0)
            plen = 1; /* "/" */
        if (plen >= sizeof(parent_path))
            return -1;
        uint32_t ci;
        for (ci = 0; ci < plen; ci++)
            parent_path[ci] = path[ci];
        parent_path[plen] = '\0';
        if (ext2_open(parent_path, parent_ino_out) != 0) {
            printk("[EXT2] lookup_parent: ext2_open(%s) failed\n", parent_path);
            return -1;
        }
        *basename_out = last_slash + 1;
    }

    ext2_inode_t parent;
    if (ext2_read_inode(*parent_ino_out, &parent) != 0)
        return -1;
    if ((parent.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR)
        return -ENOTDIR;
    return 0;
}

/* ext2_dir_add_entry — append a directory entry to dir_ino.
 * Reuses a deleted slot or splits an oversized entry before allocating
 * a new block.  Returns 0 on success, -1 on failure. */
int ext2_dir_add_entry(uint32_t dir_ino, uint32_t child_ino,
                       const char *name, uint8_t file_type)
{
    return ext2_volume_add(&ext2_root, dir_ino, child_ino, name, file_type);
}

int ext2_volume_add(ext2_volume_t *v, uint32_t dir_ino, uint32_t child_ino,
                    const char *name, uint8_t file_type)
{
    ext2_inode_t dir;
    if (!v->writable) return -EROFS;
    if (ext2_volume_inode(v, dir_ino, &dir)) return -EIO;
    uint32_t bs = v->block_size;
    uint32_t usable=bs-(v->checksummed ? 12 : 0);
    if (!(v->sb.s_feature_incompat & EXT2_INCOMPAT_FILETYPE)) file_type = 0;

    uint32_t name_len32 = 0;
    while (name[name_len32])
        name_len32++;
    if (name_len32 == 0 || name_len32 > 255) return -ENAMETOOLONG;
    uint8_t name_len = (uint8_t)name_len32;
    uint16_t needed = (uint16_t)(8u + name_len);
    /* round up to 4-byte boundary */
    needed = (uint16_t)((needed + 3u) & ~3u);

    /* A directory whose i_size exceeds what this driver can address is
     * corrupt: the walk below is uint32 and would wrap rather than terminate
     * (see ext2_dir_size). This path MUTATES i_size, so refuse outright
     * instead of clamping and writing the doctored value back. */
    if (dir.i_size > UINT32_MAX - bs || dir.i_size % bs)
        return -EIO;

    if (v->extents && (dir.i_flags & EXT_INODE_INDEX)) {
        int rc=ext4_index_add(v,dir_ino,&dir,child_ino,name,name_len,file_type);
        /* Unsupported shallow hash formats may have been linearized. */
        if (rc || (dir.i_flags & EXT_INODE_INDEX)) return rc;
    }

    /* scan existing directory blocks looking for a slot */
    uint32_t pos = 0;
    uint32_t file_block_idx = 0;
    while (pos <= dir.i_size) {
        uint32_t blk;
        if (pos == dir.i_size) {
            if (dir.i_size > UINT32_MAX - 2 * bs) return -ENOSPC;
            int rc = ext2_bmap_alloc(v, dir_ino, &dir, file_block_idx, &blk);
            if (rc) return rc;
            dir.i_size += bs;
            /* zero the new block and write a single spanning entry */
            uint8_t *newdata = ext2_volume_block(v, blk);
            if (!newdata)
                return -1;
            ext2_dirent_t *de = (ext2_dirent_t *)newdata;
            de->inode = child_ino;
            de->rec_len = (uint16_t)usable;
            de->name_len = name_len;
            de->file_type = file_type;
            uint32_t ni;
            for (ni = 0; ni < name_len; ni++)
                de->name[ni] = name[ni];
            if (v->checksummed) {
                ext_put32(newdata+usable+4,0xde00000c);
                if (ext4_directory(v,dir_ino,&dir,newdata,1)) return -EIO;
            }
            ext2_volume_dirty(v, blk);
            return ext2_volume_store(v, dir_ino, &dir);
        }
        blk = ext2_volume_map(v, dir_ino, &dir, file_block_idx, 0);
        if (!blk) return -EIO;
        uint8_t *data = ext2_volume_block(v, blk);
        if (!data)
            return -1;
        if (v->checksummed && ext4_directory(v,dir_ino,&dir,data,0)) return -EIO;
        uint32_t block_pos = 0;
        /* + 8 <=, not <: a dirent header is 8 bytes, so a block_pos in the
         * last 7 bytes of the slot let the read of de->rec_len/name_len run
         * past the 4096-byte cache slot. The other three walkers in this file
         * already guard it this way. Corrupt/crafted image only. */
        while (block_pos + 8 <= usable) {
            ext2_dirent_t *de = (ext2_dirent_t *)(data + block_pos);
            if (de->rec_len < 8 || (de->rec_len & 3) || block_pos + de->rec_len > usable)
                return -EIO;
            /* name_len must fit inside the record (rec_len already validated
             * >= 8 above, so rec_len - 8 can't underflow).  A crafted in-use
             * entry with an oversized name_len is malformed — skip it. */
            if ((uint32_t)de->name_len + 8u > (uint32_t)de->rec_len) {
                block_pos += de->rec_len;
                continue;
            }
            uint16_t actual = (uint16_t)((8u + de->name_len + 3u) & ~3u);
            /* actual is the space the existing entry truly needs.  Only when
             * actual <= rec_len is there a tail to split; computing free_space
             * otherwise would underflow the uint16 and falsely satisfy the
             * free_space >= needed test, writing the new dirent past the block
             * into the adjacent cache slot. */
            if (actual > de->rec_len) {
                block_pos += de->rec_len;
                continue;
            }
            uint16_t free_space = (uint16_t)(de->rec_len - actual);
            if (de->inode == 0) {
                /* unused entry — reuse whole slot */
                if (de->rec_len >= needed) {
                    de->inode = child_ino;
                    de->name_len = name_len;
                    de->file_type = file_type;
                    uint32_t ni;
                    for (ni = 0; ni < name_len; ni++)
                        de->name[ni] = name[ni];
                    if (v->checksummed && ext4_directory(v,dir_ino,&dir,data,1)) return -EIO;
                    ext2_volume_dirty(v, blk);
                    return 0;
                }
            } else if (free_space >= needed) {
                /* split existing entry */
                uint8_t *next = data + block_pos + actual;
                ext2_dirent_t *nde = (ext2_dirent_t *)next;
                nde->inode = child_ino;
                nde->rec_len = free_space;
                nde->name_len = name_len;
                nde->file_type = file_type;
                uint32_t ni;
                for (ni = 0; ni < name_len; ni++)
                    nde->name[ni] = name[ni];
                de->rec_len = actual;
                if (v->checksummed && ext4_directory(v,dir_ino,&dir,data,1)) return -EIO;
                ext2_volume_dirty(v, blk);
                return 0;
            }
            block_pos += de->rec_len;
        }
        pos += bs;
        file_block_idx++;
    }
    return -1;
}

/* ext2_dir_remove_entry — zero-out the inode field of the named entry in
 * dir_ino (or merge its rec_len into the previous entry).
 * Returns 0 on success, -1 if the name was not found. */
int ext2_dir_remove_entry(uint32_t dir_ino, const char *name)
{
    return ext2_volume_remove(&ext2_root, dir_ino, name);
}

int ext2_volume_remove(ext2_volume_t *v, uint32_t dir_ino, const char *name)
{
    return ext2_volume_replace(v, dir_ino, name, 0);
}

int ext2_volume_replace(ext2_volume_t *v, uint32_t dir_ino, const char *name, uint32_t child)
{
    ext2_inode_t dir;
    if (!v->writable) return -EROFS;
    if (ext2_volume_inode(v, dir_ino, &dir)) return -EIO;
    uint32_t bs = v->block_size;

    /* uint32 counter with a hard cap: this was a uint8_t, so a basename of
     * 255+ bytes wrapped it and the loop never terminated — WITH ext2_lock
     * held, wedging every other CPU that touches the filesystem. Unreachable
     * from syscalls today (paths cap at 256) but ext2_walk builds 512-byte
     * paths out of symlink expansion, so the input is not bounded by the
     * syscall layer. A name that cannot fit an ext2 dirent cannot match one
     * either, so refusing it is correct as well as safe. */
    uint32_t name_len32 = 0;
    while (name_len32 < 256u && name[name_len32])
        name_len32++;
    if (name_len32 >= 256u)
        return -1;              /* longer than any ext2 dirent can hold */
    uint8_t name_len = (uint8_t)name_len32;

    /* Corrupt directory inode — see ext2_dir_add_entry above. */
    if (dir.i_size > UINT32_MAX - bs || dir.i_size % bs)
        return -1;

    uint32_t pos = 0;
    uint32_t file_block_idx = 0;
    while (pos < dir.i_size) {
        uint32_t blk = ext2_volume_map(v, dir_ino, &dir, file_block_idx, 0);
        if (!blk) return -EIO;
        uint8_t *data = ext2_volume_block(v, blk);
        if (!data)
            return -1;
        if (v->checksummed && ext4_directory(v,dir_ino,&dir,data,0)) return -EIO;
        uint32_t block_pos = 0;
        ext2_dirent_t *prev = (void *)0;
        /* + 8 <=, not <: a dirent header is 8 bytes, so a block_pos in the
         * last 7 bytes of the slot let the read of de->rec_len/name_len run
         * past the 4096-byte cache slot. The other three walkers in this file
         * already guard it this way. Corrupt/crafted image only. */
        while (block_pos + 8 <= bs) {
            ext2_dirent_t *de = (ext2_dirent_t *)(data + block_pos);
            if (de->rec_len < 8 || (de->rec_len & 3) || block_pos + de->rec_len > bs)
                return -EIO;
            /* name_len must fit inside the record (rec_len already validated
             * >= 8 above, so rec_len - 8 can't underflow).  Skip malformed
             * entries to avoid an OOB read past the 4096 cache buffer during
             * the name compare. */
            if ((uint32_t)de->name_len + 8u > (uint32_t)de->rec_len) {
                prev = de;
                block_pos += de->rec_len;
                continue;
            }
            if (de->inode != 0 && de->name_len == name_len) {
                uint32_t ni;
                int match = 1;
                for (ni = 0; ni < name_len; ni++) {
                    if (de->name[ni] != name[ni]) {
                        match = 0;
                        break;
                    }
                }
                if (match) {
                    if (child) {
                        de->inode = child;
                    } else if (prev) {
                        prev->rec_len = (uint16_t)(prev->rec_len + de->rec_len);
                    } else {
                        de->inode = 0;
                    }
                    if (v->checksummed && ext4_directory(v,dir_ino,&dir,data,1)) return -EIO;
                    ext2_volume_dirty(v, blk);
                    return 0;
                }
            }
            prev = de;
            block_pos += de->rec_len;
        }
        pos += bs;
        file_block_idx++;
    }
    return -1; /* not found */
}
