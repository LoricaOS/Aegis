"""Real e2fsprogs interoperability checks. Called by ext2_filesize_test.py."""
import hashlib
import os
import re
import shutil
import struct
import subprocess


def run(*args, **kw):
    p = subprocess.run(args, capture_output=True, timeout=60, **kw)
    if p.returncode:
        raise AssertionError(f'{args} failed ({p.returncode}): {p.stdout!r} {p.stderr!r}')
    # debugfs exits zero even when an individual command fails. Only its
    # startup version banner belongs on stderr for these fixtures.
    if args[0] == 'debugfs' and not re.fullmatch(rb'debugfs [0-9][^\n]*\n?', p.stderr):
        raise AssertionError(f'{args} reported {p.stderr!r}')
    return p.stdout


def edit(image, commands):
    return run('debugfs', '-w', image, input=commands.encode())


def fsck(image):
    # A forced check may exit successfully for a volume left unclean.
    with image.open('rb') as f:
        f.seek(1024)
        sb = f.read(1024)
    assert struct.unpack_from('<HH', sb, 56) == (0xef53, 1), image
    assert not sb[96] & 4, f'{image} still needs journal recovery'
    assert not struct.unpack_from('<I', sb, 232)[0], f'{image} still has orphans'
    run('e2fsck', '-fn', image)


def check_truncate(exe, image):
    run(exe, image, 'modern-split-check')
    fsck(image)
    stat = run('debugfs', '-R', 'stat /report', image)
    # debugfs also prints a fragment size, usually zero even for a large file.
    assert re.search(rb'(?m)^User:.*\bSize:\s+0\b', stat), stat
    assert re.search(rb'\bBlockcount:\s+0\b', stat), stat


def digest(image):
    with image.open('rb') as f:
        return hashlib.file_digest(f,'sha256').digest()


def flip(image, offset):
    with image.open('r+b') as f:
        f.seek(offset)
        byte = f.read(1)[0]
        f.seek(offset)
        f.write(bytes([byte ^ 1]))


def tag(image, bs):
    return int(run('debugfs','-R','bmap <8> 0',image))*bs


def cuts(root, exe, image, fs):
    """The rename must be old or new at every crash. Save the committed,
    uncheckpointed state for an independent Linux replay and re-crash it."""
    broken, committed = root/'crash', root/f'{fs}-committed'
    journal = tag(image,4096)
    old = new = 0
    for n in range(1,150):
        shutil.copyfile(image,broken)
        p = subprocess.run([exe,broken,'modern-replace'],env=dict(os.environ,POWER_CUT=str(n)),
                           timeout=30)
        if not p.returncode:
            assert run(exe,broken,'modern-recover-rename').strip()==b'new'
            fsck(broken)
            break
        assert p.returncode==77, (fs,n,p.returncode)
        with broken.open('rb') as f:
            f.seek(journal+28)
            start = int.from_bytes(f.read(4),'big')
            f.seek(1120)
            dirty = f.read(1)[0] & 4
        if dirty:
            run(exe,broken,'modern-dirty')
        if start and not new:
            shutil.copyfile(broken,committed)
        result = run(exe,broken,'modern-recover-rename').strip()
        assert result in (b'old',b'new')
        old += result==b'old'
        new += result==b'new'
        if new:
            assert result==b'new'
        assert run(exe,broken,'modern-ro').strip()==result
        assert run('debugfs','-R','cat /report',broken)==result
        fsck(broken)
    assert old and new and n<150
    # The first and last barriers are mount and detach, outside rename.
    for fault in range(2,n-1):
        shutil.copyfile(image,broken)
        run(exe,broken,'modern-failure',env=dict(os.environ,FAULT_AT=str(fault)))
        assert run(exe,broken,'modern-recover-rename').strip() in (b'old',b'new')
        fsck(broken)
    for k in range(1,80):
        shutil.copyfile(committed,broken)
        p = subprocess.run([exe,broken,'modern-recover-rename'],env=dict(os.environ,POWER_CUT=str(k)),
                           stdout=subprocess.PIPE,timeout=30)
        if not p.returncode:
            assert p.stdout.strip()==b'new'
            fsck(broken)
            break
        assert p.returncode==77
        assert run(exe,broken,'modern-recover-rename').strip()==b'new'
        fsck(broken)
    assert 3<k<80
    for pos in (journal+4096+15,journal+8192+111):
        shutil.copyfile(committed,broken)
        flip(broken,pos)
        before=digest(broken)
        run(exe,broken,'modern-badrw')
        assert before==digest(broken)
    output=run('e2fsck','-y','-E','journal_only',committed)
    assert b'recovering journal' in output,output
    assert run('debugfs','-R','cat /report',committed)==b'new'
    fsck(committed)
    print(f'{fs}: {old} old + {new} new power cuts; {k-1} recovery cuts; {n-3} I/O failures; '
          'corrupt log refused; independent e2fsck replay PASS',flush=True)


def data_cuts(root, exe, image, fs):
    """Eviction must stage data, never overwrite an existing home block.
    The first visible new version must also be replayable by e2fsck."""
    broken, saved = root/'crash', root/'data-log'
    payload = (b'\xc0\x3b\x39\x98'+b'x'*4092)*17
    old = new = 0
    for n in range(1,150):
        shutil.copyfile(image,broken)
        p = subprocess.run([exe,broken,'modern-data'],env=dict(os.environ,POWER_CUT=str(n)),
                           timeout=30)
        if not p.returncode:
            assert run('debugfs','-R','cat /report',broken)==payload
            fsck(broken)
            break
        assert p.returncode==77
        if not new:
            shutil.copyfile(broken,saved)
        result=run(exe,broken,'modern-recover-data').strip()
        assert result in (b'old',b'new')
        old += result==b'old'
        new += result==b'new'
        assert result==(b'new' if new else b'old')
        assert run('debugfs','-R','cat /report',broken)==(payload if new else b'old')
        fsck(broken)
    assert old and new and n<150
    assert b'recovering journal' in run('e2fsck','-y','-E','journal_only',saved)
    assert run('debugfs','-R','cat /report',saved)==payload
    fsck(saved)
    print(f'{fs}: {old} old + {new} new data cuts; eviction and escaped replay PASS',flush=True)


def series_cuts(root, exe, image, fs):
    """Three writes without intervening fsync: both log windows and reuse.
    Inject errors into every write/flush including final fsync retirement."""
    trial, saved = root/'series', root/f'{fs}-alternate'
    versions = (b'old',b'one',b'two',b'new')
    journal = tag(image,4096)
    seen = []
    for n in range(1,100):
        shutil.copyfile(image,trial)
        p=subprocess.run([exe,trial,'modern-series'],env=dict(os.environ,POWER_CUT=str(n)),
                         timeout=30)
        if not p.returncode:
            break
        assert p.returncode==77
        with trial.open('rb') as f:
            f.seek(journal+28)
            start=int.from_bytes(f.read(4),'big')
        if start:
            run(exe,trial,'modern-dirty')
            if start!=1 and b'two' not in seen:
                shutil.copyfile(trial,saved)
        result=run(exe,trial,'modern-read-series').strip()
        if not seen or result!=seen[-1]:
            seen.append(result)
        assert run('debugfs','-R','cat /report',trial)==result
        fsck(trial)
    assert n<100 and tuple(seen)==versions
    assert run(exe,trial,'modern-ro').strip()==b'new'
    fsck(trial)
    assert b'recovering journal' in run('e2fsck','-y','-E','journal_only',saved)
    assert run('debugfs','-R','cat /report',saved)==b'two'
    fsck(saved)
    # Exclude attach and detach barriers; fsync is part of the operation.
    for fault in range(2,n-1):
        shutil.copyfile(image,trial)
        ack=int(run(exe,trial,'modern-series',env=dict(os.environ,FAULT_AT=str(fault))))
        result=run(exe,trial,'modern-read-series').strip()
        assert result in versions[ack:ack+2], (fs,fault,ack,result)
        fsck(trial)
    print(f'{fs}: three writes + fsync, {n-1} cuts, {n-3} errors, alternate log '
          'e2fsck replay, no lost acknowledgements PASS',flush=True)


def incoming(root, exe, image, fs):
    """Replay a checksummed transaction constructed by e2fsprogs, not Aegis."""
    foreign=root/'foreign'
    payload=root/'block'
    payload.write_bytes(b'new'+bytes(4093))
    shutil.copyfile(image,foreign)
    block=int(run('debugfs','-R','bmap /report 0',foreign))
    edit(foreign,f'journal_open -c -v 3\njournal_write -b {block} {payload}\njournal_close\n')
    run(exe,foreign,'modern-dirty')
    offline=root/'offline'
    shutil.copyfile(foreign,offline)
    assert run(exe,offline,'modern-offline').strip()==fs.encode()
    assert run('debugfs','-R','cat /report',offline)==b'new'
    fsck(offline)
    print(f'{fs}: offline probe and confirmed replay without mounting PASS',flush=True)
    assert run(exe,foreign,'modern-recover').strip()==b'new'
    assert run('debugfs','-R','cat /report',foreign)==b'new'
    fsck(foreign)
    print(f'{fs}: replay of independent debugfs journal_write PASS',flush=True)


def history(root, exe, image, fs):
    """Independently built multi-transaction log, including a committed
    revoke, a later rewrite and an uncommitted tail."""
    disk=root/'history'
    for i,contents in enumerate((b'bad',b'new',b'end')):
        (root/f'b{i}').write_bytes(contents.ljust(4096,b'\0'))
    a,b=(int(run('debugfs','-R',f'bmap /{name} 0',image)) for name in ('report','temp'))
    for rewrite in (False,True):
        shutil.copyfile(image,disk)
        commands=(f'journal_open -c -v 3\njournal_write -b {a} {root}/b0\n'
                  f'journal_write -b {b} {root}/b2\njournal_write -r {a}\n')
        if rewrite:
            commands+=f'journal_write -b {a} {root}/b1\n'
        edit(disk,commands+f'journal_write -c -b {b} {root}/b0\njournal_close\n')
        if rewrite:
            # A CRC failure in a later transaction must prevent even the
            # first home write. Exercise a wrap at the last journal slot.
            pos=int(run('debugfs','-R','bmap <8> 5',disk))*4096+7
            flip(disk,pos)
            run(exe,disk,'modern-badrw')
            flip(disk,pos)
            relocate_log(disk)
        assert run(exe,disk,'modern-recover').strip()==(b'new' if rewrite else b'old')
        assert run('debugfs','-R','cat /temp',disk)==b'end'
        fsck(disk)
    shutil.copyfile(image,disk)
    run(exe,disk,'modern-orphans')
    run(exe,disk,'modern-dirty')
    run(exe,disk,'modern-cleanup')
    fsck(disk)
    print(f'{fs}: multi-commit ring, revoke, wrap, incomplete tail and orphans PASS',flush=True)


def relocate_log(image):
    def block(n):
        return int(run('debugfs','-R',f'bmap <8> {n}',image))*4096
    with image.open('r+b') as f:
        start=block(0)
        f.seek(start)
        sb=bytearray(f.read(1024))
        end=int.from_bytes(sb[16:20],'big')
        slots=[block(i) for i in range(1,17)]
        data=[]
        for loc in slots:
            f.seek(loc)
            data.append(f.read(4096))
        for i,payload in enumerate(data):
            f.seek(block(end-2+i) if i<2 else slots[i-2])
            f.write(payload)
        struct.pack_into('>I',sb,28,end-2)
        if sb[80]==4:
            sb[252:256]=bytes(4)
            crc=0xffffffff
            for octet in sb:
                crc^=octet
                for _ in range(8):
                    crc=(crc>>1)^((crc&1)*0x82f63b78)
            struct.pack_into('>I',sb,252,crc)
        f.seek(start)
        f.write(sb)


def benchmark(root, exe):
    image=root/'bench'
    run('mke2fs','-q','-F','-t','ext3','-L','lorica-journal','-b','4096',image,'32M')
    (root/'overwrite').write_bytes(b'X'*4096)
    edit(image,f'write {root}/overwrite /report\n')
    for _ in range(3):
        print(run(exe,image,'root-bench').decode().strip())
        assert run('debugfs','-R','cat /report',image)==bytes([31])*65536
    fsck(image)


def root_faults(root, exe):
    """Replay a real operation trace. Between two successful flushes the
    controller can persist writes in reverse order or only one 512 B sector."""
    image,trial,trace=root/'system',root/'partial',root/'events'
    run('mke2fs','-q','-F','-t','ext3','-L','lorica-journal','-b','4096',image,'32M')
    edit(image,f'write {root}/old /report\nwrite {root}/new /temp\n')
    # A system partition is necessary but insufficient. A changed label,
    # missing has_journal bit, damaged backup mapping or freed journal
    # reservation must never fall back to an ordinary ext2 root.
    with image.open('rb') as f:
        f.seek(4096)
        bitmap=struct.unpack('<I',f.read(4))[0]*4096
    first=tag(image,4096)//4096
    for offset,mask in ((1024+120,1),(1024+92,4),(1024+268,1),
                        (bitmap+first//8,1<<(first%8))):
        shutil.copyfile(image,trial)
        with trial.open('r+b') as f:
            f.seek(offset)
            byte=f.read(1)[0]
            f.seek(offset)
            f.write(bytes([byte^mask]))
        before=digest(trial)
        run(exe,trial,'root-reject')
        assert digest(trial)==before
    print('ext3 root: invalid identity, feature and journal reservations refused PASS')
    run(exe,image,'root-exercise')
    fsck(image)
    for mode, versions in (('replace',(b'old',b'new')),('series',(b'old',b'one',b'two',b'new'))):
        base=root/'trace-base'
        shutil.copyfile(image,base)
        shutil.copyfile(image,trial)
        trace.unlink(missing_ok=True)
        run(exe,trial,'root-'+mode,env=dict(os.environ,IO_TRACE=str(trace)))
        fsck(trial)
        assert run('debugfs','-R','cat /report',trial)==versions[-1]
        replay_trace(exe,base,trial,trace,mode,versions)


def replay_trace(exe, image, trial, trace, mode, versions):
    # A prefix of an epoch may expose the next version but must never lose
    # a version seen at a previous completed barrier.
    version=0
    pending=[]
    tested=0
    with trace.open('rb') as log:
        while line:=log.readline():
            if line!=b'flush\n':
                sector,count=map(int,line.split())
                data=log.read(count*512)
                assert count>0 and len(data)==count*512, 'incomplete write trace'
                pending.append((sector*512,data))
                continue
            # Compare a reverse-prefix controller and torn writes inside
            # each barrier epoch. No write crosses a completed barrier.
            sector_writes=[]
            for off,data in reversed(pending):
                for i in range(0,len(data),512):
                    sector_writes.append((off+i,data[i:i+512]))
            for n in range(1,len(sector_writes)+1):
                shutil.copyfile(image,trial)
                with trial.open('r+b') as f:
                    for off,data in sector_writes[:n]:
                        f.seek(off)
                        f.write(data)
                actual=run(exe,trial,'root-read').strip()
                assert actual in versions[version:version+2], (mode,version,actual)
                fsck(trial)
                tested+=1
            if sector_writes:
                version=versions.index(actual)
            with image.open('r+b') as f:
                for off,data in pending:
                    f.seek(off)
                    f.write(data)
            pending.clear()
    assert not pending and tested>32 and version==len(versions)-1
    assert run(exe,image,'root-read').strip()==b'new'
    print(f'ext3 root {mode}: {tested} reordered / sector-prefix cuts PASS',flush=True)


def check_journal(root, exe):
    image=root/'modern'
    for payload in ('old','new'):
        (root/payload).write_bytes(payload.encode())
    root_faults(root,exe)
    for fs in ('ext3','ext4'):
        for bs in (4096,1024,2048):
            image.unlink(missing_ok=True)
            run('mke2fs','-q','-F','-t',fs,'-b',str(bs),image,'64M' if bs==4096 else '8M')
            edit(image,f'write {root}/old /report\nwrite {root}/new /temp\n')
            fsck(image)
            before=digest(image)
            assert run(exe,image,'modern-ro').strip()==b'old'
            assert digest(image)==before
            if bs==4096:
                run(exe,image,'modern-overflow')
                assert digest(image)==before
                incoming(root,exe,image,fs)
                history(root,exe,image,fs)
                cuts(root,exe,image,fs)
                data_cuts(root,exe,image,fs)
                series_cuts(root,exe,image,fs)
            result=run(exe,image,'modern-exercise').decode().strip()
            assert result.startswith(fs+':'), (fs,bs,result)
            print(bs,result,flush=True)
            fsck(image)
            assert run('debugfs','-R','cat /file',image)==b'persist'
            run(exe,image,'modern-replace')
            assert run(exe,image,'modern-ro').strip()==b'new'
            assert run(exe,image,'modern-recover-rename').strip()==b'new'
            fsck(image)
            if fs=='ext4':
                for offset in (1024+200,max(2048,bs)+12):
                    flip(image,offset)
                    run(exe,image,'modern-badro')
                    flip(image,offset)
    image.unlink()
    run('mke2fs','-q','-F','-t','ext4','-b','4096',image,'64M')
    payload=root/'fragmented'
    payload.write_bytes(b''.join(bytes([0 if i%2 else 65+i])*4096 for i in range(16)))
    edit(image,f'write {payload} /report\n')
    stat=run('debugfs','-R','stat /report',image)
    assert b'ETB0' in stat,stat
    run(exe,image,'modern-deep')
    fsck(image)
    leaf=int(re.search(rb'\(ETB0\):(\d+)',stat)[1])
    flip(image,4096*leaf+100)
    run(exe,image,'modern-badread')
    flip(image,4096*leaf+100)
    print('checksummed ext4 external extent tree and holes PASS')
    edit(image,'fallocate /report 18 34\nmkdir /index\n'+
         ''.join(f'write {root}/old /index/n{i}\n' for i in range(400)))
    run('e2fsck','-fyD',image)
    assert b'0x81000' in run('debugfs','-R','stat /index',image)
    run(exe,image,'modern-split')
    fsck(image)
    stat=run('debugfs','-R','stat /report',image)
    assert stat.count(b'ETB0')>=2,stat
    assert b'Type: regular' in run('debugfs','-R','stat /index/added',image)
    check_truncate(exe, image)
    print('ext4: split, unwritten conversion, HTree edit, cold read and truncate PASS')
    image.unlink()
    run('mke2fs','-q','-F','-t','ext3','-b','1024','-N','128','-g','1024',image,'8M')
    run(exe,image,'modern-groups')
    fsck(image)
    for i in range(20):
        assert run('debugfs','-R',f'cat /file{i}',image)==f'/mnt/m/file{i}'.encode()
    print('secondary ext3 inode allocation across block groups PASS')
    image.unlink()
    run('mke2fs','-q','-F','-t','ext4','-b','4096',image,'1G')
    run(exe,image,'modern-exercise')
    fsck(image)
    assert run('debugfs','-R','cat /file',image)==b'persist'
    print('ext4: 1 GiB flex groups, preserving lazy bitmaps PASS')


def check_exfat(root, exe):
    names=root/'names'
    with names.open('wb') as f:
        f.truncate(64<<20)
    run('mkfs.exfat',names)
    for mode in ('unicode','unicode-read'):
        run(exe,names,'modern-'+mode)
        run('fsck.exfat','-n',names)
    print('exFAT: Unicode, case folding, fragmented growth and directory expansion PASS')
    image=root/'portable'
    with image.open('wb') as f:
        f.truncate(5<<30)
    run('mkfs.exfat',image)
    for action in ('exercise','excreate'):
        print(run(exe,image,'modern-'+action).decode().strip(),flush=True)
        run('fsck.exfat','-n',image)
    assert run(exe,image,'modern-ro').strip()==b'new'
    # Host-preallocate a real >4 GiB NoFatChain stream. The backing file is
    # sparse on the host only; every cluster is allocated in the exFAT bitmap.
    # No loop mount or multi-GiB physical transfer is required.
    with image.open('r+b') as f:
        boot=f.read(512)
        heap,clusters,first=struct.unpack_from('<III',boot,88)
        size=512<<boot[109]

        def offset(c):
            return heap*512+(c-2)*size

        f.seek(offset(first))
        directory=f.read(size)
        entries=range(0,size,32)
        bm=next(i for i in entries if directory[i]==0x81)
        where=offset(struct.unpack_from('<I',directory,bm+20)[0])
        f.seek(where)
        bits=bytearray(f.read((clusters+7)//8))
        pos=next(i for i in entries if directory[i]==0x85 and
                 directory[i+66:i+78]=='report'.encode('utf-16le'))
        record=bytearray(directory[pos:pos+96])
        assert record[1]==2 and record[33]==3
        start=struct.unpack_from('<I',record,52)[0]
        length=(1<<32)+29
        for i in range(start-1,start-2+(length+size-1)//size):
            assert not bits[i//8] & (1<<(i%8))
            bits[i//8]|=1<<(i%8)
        f.seek(where)
        f.write(bits)
        f.seek(112)
        f.write(b'\xff')  # percent-in-use unknown
        for at in (40,56):
            struct.pack_into('<Q',record,at,length)
        crc=0
        for i,b in enumerate(record):
            if i not in (2,3):
                crc=(((crc>>1)|(crc<<15))+b)&65535
        struct.pack_into('<H',record,2,crc)
        f.seek(offset(first)+pos)
        f.write(record)
    run('fsck.exfat','-n',image)
    run(exe,image,'modern-exappend')
    run(exe,image,'modern-exread')
    run('fsck.exfat','-n',image)
    with image.open('rb') as f:
        f.seek(offset(start)+length)
        assert f.read(3)==b'end'
    flip(image,offset(first)+pos+2)
    run(exe,image,'modern-badread')
    flip(image,offset(first)+pos+2)
    for at in (120,12*512+120,106):
        flip(image,at)
        run(exe,image,'modern-unsupported' if at==106 else 'modern-badrw')
        flip(image,at)
    print('exFAT: replacement, >4 GiB append, cold read, checksums and fsck PASS')
