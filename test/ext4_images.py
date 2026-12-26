"""Ext4 data mounts on regular files, using the ext2_filesize_test host driver."""
import re
import struct

from journal_images import check_truncate, digest, edit, flip, fsck, run


def group(image, number):
    """1 KiB fixtures: primary descriptors start at block two."""
    with image.open('rb') as f:
        f.seek(1024+254)
        stride = int.from_bytes(f.read(2), 'little') or 32
        f.seek(2048+number*stride)
        return struct.unpack('<IIIHHHH', f.read(20))


def lazy_groups(root, exe, flex):
    image = root/('ext4-flex' if flex else 'ext4-local')
    options = '64bit,flex_bg' if flex else '^64bit,^flex_bg'
    run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '1024', '-g', '1024',
        '-N', '256', '-O', options, image, '16M')
    payload = root/'ext4-payload'
    payload.write_bytes(b'old')
    # Consume the two initialized groups with real allocations. The next
    # data block and the last of twenty new inodes must come from group 2.
    free = sum(group(image, g)[3] for g in (0, 1))
    edit(image, f'write {payload} /report\nwrite {payload} /fill\n'
                f'fallocate /fill 1 {free-2}\n')
    assert not group(image, 0)[3] and not group(image, 1)[3]
    bb, ib, table, blocks, inodes, dirs, flags = group(image, 2)
    assert flags & 3 == 3 and inodes == 16 and not dirs
    assert (table < 2049) == flex
    fsck(image)

    # Even a valid descriptor CRC cannot make inconsistent lazy counts
    # safe to allocate from. Probe must not modify the device on refusal.
    for field, expected in [('free_blocks_count', blocks), ('itable_unused', inodes)]:
        edit(image, f'set_bg 2 {field} {expected-1}\nset_bg 2 checksum calc\n')
        before = digest(image)
        run(exe, image, 'modern-badrw')
        assert before == digest(image)
        edit(image, f'set_bg 2 {field} {expected}\nset_bg 2 checksum calc\n')

    # UNINIT bytes have no defined content. Using or OR-ing stale bytes
    # instead of synthesizing the reservation map must fail this test.
    with image.open('r+b') as f:
        for block in (bb, ib):
            f.seek(block*1024)
            f.write(b'\xff'*1024)
    before = digest(image)
    run(exe, image, 'modern-overflow')
    assert before == digest(image)
    run(exe, image, 'modern-groups')
    after = group(image, 2)
    assert after[3] == blocks-20 and after[4] < inodes and after[6] == flags & ~3
    assert group(image, 4)[6] & 3 == 3
    assert int(run('debugfs', '-R', 'bmap /file0 0', image)) == 2049+(1024-blocks)
    assert run('debugfs', '-R', 'cat /file19', image) == b'/mnt/m/file19'
    assert run(exe, image, 'modern-recover').strip() == b'old'
    fsck(image)
    print(f'ext4 {options}: lazy bitmap rollback, initialization and remount PASS')


def inode_first(root, exe):
    image = root/'ext4-inodes'
    payload = root/'ext4-payload'
    payload.write_bytes(b'old')
    run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '1024', '-g', '1024',
        '-N', '256', '-O', '64bit,flex_bg', image, '16M')
    # Leave space in group zero. The first inode allocation in group one
    # must materialize its block bitmap even before it needs a data block.
    edit(image, f'write {payload} /report\nwrite {payload} /fill\n'
                'set_bg 1 flags 3\nset_bg 1 checksum calc\n')
    bb, ib, table, free, _, _, flags = group(image, 1)
    assert flags == 3 and 0 < free < 1024
    fsck(image)
    with image.open('r+b') as f:
        for block in (bb, ib, table):
            f.seek(block*1024)
            f.write(b'\xaa'*1024)
    run(exe, image, 'modern-groups')
    assert group(image, 1)[3:] == (free, 0, 0, 0)
    with image.open('rb') as f:
        f.seek(bb*1024)
        bitmap = int.from_bytes(f.read(128), 'little')
        assert bitmap == (1 << (1024-free))-1  # backup super, GDT and reserved GDT
    assert run(exe, image, 'modern-recover').strip() == b'old'
    fsck(image)
    print('ext4 inode-first initialization with backup and reserved GDT PASS')


def extent_tree(root, exe):
    image = root/'ext4-tree'
    payload = root/'ext4-payload'
    payload.write_bytes(b'old')
    run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '1024', image, '32M')
    edit(image, f'write {payload} /report\nfallocate /report 18 34\nmkdir /index\n' +
         ''.join(f'write {payload} /index/n{i}\n' for i in range(400)))
    run('e2fsck', '-fyD', image)
    # 360 sparse writes exceed all four 84-entry leaves of a depth-one
    # tree. The host also inserts into the e2fsck-built indexed directory.
    run(exe, image, 'modern-split')
    fsck(image)
    stat = run('debugfs', '-R', 'stat /report', image)
    assert stat.count(b'(ETB1)') > 4, stat
    assert b'0x81000' in run('debugfs', '-R', 'stat /index', image)
    assert b'Type: regular' in run('debugfs', '-R', 'stat /index/added', image)
    for level in (0, 1):
        block = int(re.search(rb'\(ETB%d\):(\d+)' % level, stat)[1])
        flip(image, block*1024+100)
        run(exe, image, 'modern-badread')
        flip(image, block*1024+100)
    check_truncate(exe, image)
    print('ext4 depth-two growth, checked index/leaf reads and cold truncate PASS')


def existing_tree(root, exe):
    image = root/'ext4-existing'
    payload = root/'ext4-fragments'
    (root/'ext4-payload').write_bytes(b'old')
    run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '1024', image, '32M')
    # Ask libext2fs for an independent, nearly full external index. Fill
    # the leading hole to lower the first key and split inside the tree.
    with payload.open('wb') as f:
        f.seek(360*8192)
        f.write((b'A'*1024+b'\0'*1024)*6900)
    edit(image, f'write {payload} /report\nmkdir /index\nwrite {root}/ext4-payload /index/n310\n')
    fsck(image)
    assert b'(ETB1)' in run('debugfs', '-R', 'stat /report', image)
    run(exe, image, 'modern-split')
    fsck(image)
    assert run('debugfs', '-R', 'stat /report', image).count(b'(ETB0)') >= 2
    with image.open('rb') as f:
        for i in (0, 6899):
            block = int(run('debugfs', '-R', f'bmap /report {2880+2*i}', image))
            f.seek(block*1024)
            assert f.read(1024) == b'A'*1024
    check_truncate(exe, image)
    print('ext4 libext2fs depth-two tree: lower first key, split index and reclaim PASS')


def indexed_directory(root, exe):
    image = root/'ext4-index'
    payload = root/'ext4-payload'
    payload.write_bytes(b'old')
    replacement = root/'ext4-replacement'
    replacement.write_bytes(b'new')
    run('mke2fs', '-q', '-F', '-t', 'ext4', '-b', '1024', image, '32M')
    # Four 252-byte records leave only four bytes of slack. Twenty new
    # names force leaf splits, promotion, and an internal index split.
    names = [f'{i:04d}'+'a'*239 for i in range(484)]
    edit(image, f'write {payload} /report\nwrite {replacement} /temp\n' +
         ''.join(f'write {payload} /{name}\n' for name in names))
    run('e2fsck', '-fyD', image)
    assert b'Indirect levels: 0' in run('debugfs', '-R', 'htree_dump /', image)
    run(exe, image, 'modern-groups')
    fsck(image)
    assert run('debugfs', '-R', 'cat /report', image) == b'old'
    assert run('debugfs', '-R', 'cat /temp', image) == b'new'
    run(exe, image, 'modern-replace')
    assert run(exe, image, 'modern-recover-rename').strip() == b'new'
    assert run('debugfs', '-R', 'cat /report', image) == b'new'
    dump = run('debugfs', '-R', 'htree_dump /', image)
    assert b'Indirect levels: 1' in dump and b'Number of entries (count): 2\n' in dump
    assert run('debugfs', '-R', 'cat /'+names[300], image) == b'old'
    assert run('debugfs', '-R', 'cat /file19', image) == b'/mnt/m/file19'
    fsck(image)
    print('ext4 HTree leaf split, promotion, internal split and rename PASS')


def check_ext4(root, exe):
    for flex in (True, False):
        lazy_groups(root, exe, flex)
    inode_first(root, exe)
    extent_tree(root, exe)
    existing_tree(root, exe)
    indexed_directory(root, exe)
