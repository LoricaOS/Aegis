#!/usr/bin/env python3
"""Real loader-owned rootfs, PMM budget, ramdisk/ext2/VFS and RAM-only write."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from apple_probe_test import run_case, check_panel, symbols_for
from apple_timer_fixture import prepare_entry

PROFILE=Path(os.environ.get("APPLE_ROOTFS_TEST_BUILD","build/applerootfs")).resolve()
BUILD=PROFILE/"loader"
ELF=PROFILE/"kernel/aegis-arm64.elf"
BOOTSTRAP=PROFILE.name=="applebootstrap"
INTERACTIVE=PROFILE.name=="appleinteractive"
SHELL=PROFILE.name in ("appleshell", "appleinteractive")
ICACHE=PROFILE.name in ("appleicache", "appleshell", "appleinteractive")
RUNTIME=PROFILE.name in ("appleruntime", "appleicache", "appleshell", "appleinteractive")
SUITE=PROFILE.name in ("applesuite", "applesweep", "appleruntime", "appleicache", "appleshell", "appleinteractive")
VIGIL=PROFILE.name in ("applevigil", "applebootstrap", "applesuite", "applesweep", "appleruntime", "appleicache", "appleshell", "appleinteractive")
SWEEP=PROFILE.name == "applesweep"
if RUNTIME:
    from apple_preempt_fixture import prepare_entry
BASE=0xffffffff80200000
DMAP=0xffff900000000000
MASK=0x0000fffffffff000
HASH="25d8f742a9f8ff96f7e2ecf8f5f8088d8b102dcfd86b5d155685a4b7cfe0374f"
SYMS={}
for line in subprocess.check_output(["aarch64-linux-gnu-nm",str(ELF)],text=True).splitlines():
    f=line.split()
    if len(f)==3: SYMS[f[2]]=int(f[0],16)
    # limine.c has a separate static request also named s_cmdline (data).
    if len(f)==3 and f[2]=="s_cmdline" and f[1] in ("b","B"):
        SYMS["arm64_cmdline"]=int(f[0],16)

def case(high=False,native=False,build=BUILD,failure=0,suite_failed=0):
    image=0x10000200000 if high else 0x40200000
    dtb=image+0x18000000
    fb=image+0x20000000 if high else 0x52000000
    width,height,stride=(3024,1964,12096) if native else (320,160,1280)
    progress=[None,0.0]
    def ready(command,tmp,loader):
        physical=image+loader["apple_kernel_blob"]
        final="apple_suite_report" if SUITE else "apple_vigil_report" if VIGIL else "apple_rootfs_report"
        names=((final,) if VIGIL else ())+("apple_rootfs_report","apple_user_report","apple_memory_report","apple_timer_report")
        if SUITE: names+=("apple_vigil_report",)
        for name in names:
            command("pmemsave",val=physical+SYMS[name]-BASE,size=8,filename=str(tmp/"stage"))
            stage,=struct.unpack("<Q",(tmp/"stage").read_bytes())
            if stage==255 or (name==final and stage==3): return True
        if SUITE:
            command("pmemsave",val=physical+SYMS["apple_suite_report"]-BASE,
                    size=144,filename=str(tmp/"suite-progress"))
            state=struct.unpack("<18Q",(tmp/"suite-progress").read_bytes())
            key=(state[0],state[6],state[13])
            if key!=progress[0]:
                progress[:]=[key,time.monotonic()]
            elif state[6] and time.monotonic()-progress[1]>30:
                command("stop")
                print("STALLED SUITE CPU:",command("human-monitor-command",**{"command-line":"info registers"}))
                return True  # post_check prints the last report and complete public trace
            command("pmemsave",val=physical+SYMS["apple_qr_text"]-BASE,
                    size=1280,filename=str(tmp/"phase"))
            try:
                phase=json.loads((tmp/"phase").read_bytes().split(b"\0")[0])["phase"]
                if phase=="kernel-fault": return True
            except (ValueError,KeyError):
                pass
        return False
    def check(command,tmp,loader,boot_report,text):
        physical=image+loader["apple_kernel_blob"]
        def read(pa,n):
            command("pmemsave",val=pa,size=n,filename=str(tmp/"read"))
            return (tmp/"read").read_bytes()
        def kernel(name,n): return read(physical+SYMS[name]-BASE,n)
        values=struct.unpack("<13Q",kernel("apple_rootfs_report",104))
        stage,reason,module,size,before,after,copied,mounted,vigil,version,written,ro,copyva=values
        qr_text=kernel("apple_qr_text",1280).split(b"\0")[0]
        qr=json.loads(qr_text)
        assert qr["build"]==("sweep-qr1" if SWEEP else "interactive-qr1" if INTERACTIVE else "shell-qr1" if SHELL else "icache-qr1" if ICACHE else "runtime-qr1" if RUNTIME else "process-qr1" if SUITE else "bootstrap-qr1" if BOOTSTRAP else "vigil-qr1" if VIGIL else "rootfs-qr1"),(values,qr)
        if failure:
            assert (stage,reason)==(255,failure),(values,qr)
            assert qr["phase"]=="rootfs-failed"
            print(f"ROOTFS REFUSAL PASS: reason={reason}")
            return
        if BOOTSTRAP and qr["phase"]=="bootstrap-failed":
            v=struct.unpack("<82Q",kernel("apple_vigil_report",656))
            table=int(qr["root"],16)
            for shift in (39,30,21):
                table=struct.unpack("<Q",read(table+((v[13]>>shift)&511)*8,8))[0]&MASK
            frame=struct.unpack("<Q",read(table+((v[13]>>12)&511)*8,8))[0]&MASK
            registers=struct.unpack("<36Q",read(frame+(v[13]&4095),288))
            raise AssertionError((qr, v[18:18+v[4]+1],
                                  struct.unpack("<6Q",kernel("apple_bootstrap_report",48)),
                                  registers))
        if SUITE and qr["phase"]!="suite-complete":
            state=struct.unpack("<18Q",kernel("apple_suite_report",144))
            trace=struct.unpack("<1024Q",kernel("apple_suite_trace",8192))
            console=kernel("apple_probe_console_text",8192).split(b"\0")[0].decode()
            table=int(qr["root"],16)
            for shift in (39,30,21):
                table=struct.unpack("<Q",read(table+((state[17]>>shift)&511)*8,8))[0]&MASK
            frame=struct.unpack("<Q",read(table+((state[17]>>12)&511)*8,8))[0]&MASK
            registers=struct.unpack("<36Q",read(frame+(state[17]&4095),288))
            raise AssertionError((qr,state,registers,
                                  [trace[(i%256)*4:(i%256)*4+4]
                                   for i in range(max(0,state[6]-256),state[6])],console))
        assert (stage,reason,copied,mounted,vigil,version,written,ro)==(3,0,1,1,1,1,1,1),(values,qr)
        if SWEEP:
            # Every gate that ran reports its own outcome. The keys are not all
            # "reason": s_mem is the free-page count and s_ini is the seeded
            # flag, so only the gates that carry a reason are required to be 0.
            for key in ("s_mem", "s_tmr", "s_sch", "s_usr", "s_ini", "s_rfs", "s_vig", "s_kit"):
                assert key in qr, (key, sorted(qr))
            for key in ("s_tmr", "s_sch", "s_usr", "s_rfs", "s_vig", "s_kit"):
                assert int(qr[key], 16) == 0, (key, qr[key])
            assert int(qr["s_mem"], 16) > 0, qr["s_mem"]      # owned pages still free
            assert int(qr["s_ini"], 16) == 1, qr["s_ini"]     # entropy seeded
            assert qr["phase"] == "suite-complete", qr["phase"]
        assert size==64*1024*1024 and 8192<after<before
        assert before-after>=size//4096
        assert qr["phase"]==("suite-complete" if SUITE else "bootstrap-complete" if BOOTSTRAP else "vigil-complete" if VIGIL else "rootfs-complete"),(values,qr)
        if SUITE:
            state=struct.unpack("<18Q",kernel("apple_suite_report",144))
            expected_mask=0x7fff if INTERACTIVE else 0x3fff if SHELL else 0xfff if RUNTIME else 0x3ff
            expected_children=22 if INTERACTIVE else 17 if SHELL else 8 if RUNTIME else 6
            assert state[0:4]==(3,0,expected_mask^suite_failed,suite_failed),(state,qr)
            assert state[9:12]==(expected_children,expected_children,1),(state,qr)
            assert state[13]>0 and state[14:16]==(1,13 if INTERACTIVE else 12 if SHELL else 10 if RUNTIME else 8),(state,qr)
            assert state[6]<(8192 if SHELL else 2048) and int(qr["passed"],16)==state[2]
            assert int(qr["failed"],16)==suite_failed
            assert int(qr["not_run"],16)==0
            assert state[4]==((0x111111111111111 if INTERACTIVE else 0x11111111111111 if SHELL else 0x111111111111 if RUNTIME else 0x1111111111) | (0x200 if suite_failed else 0))
            assert state[5]==(0x203 if suite_failed else 0)
            assert int(qr["reason"],16)==0
            v=struct.unpack("<82Q",kernel("apple_vigil_report",656))
            after=state[12]
            text=kernel("apple_probe_console_text",8192).split(b"\0")[0]
            assert b"[S]done\n" in text and b"first boot: Configure LoricaOS" in text
            print(f"SUITE PASS: high={high}; passed={state[2]:#x} failed={state[3]:#x}; "
                  f"{state[6]} calls, {state[9]} children reaped, {state[13]} ordinary faults")
            if RUNTIME:
                max_pids=32 if SHELL else 16
                fields=55+2*max_pids
                runtime=struct.unpack(f"<{fields}Q",kernel("apple_runtime_report",fields*8))
                assert not runtime[0] and runtime[1]>0 and runtime[3]>runtime[2],runtime
                assert runtime[4]==runtime[5]+runtime[6] and runtime[5]>=2 and runtime[6]>=1,runtime
                a,b=runtime[18:20]
                assert a!=b and 0<a<max_pids and 0<b<max_pids
                assert all(runtime[20+p] and runtime[20+max_pids+p] for p in (a,b)),runtime
                assert struct.unpack("<Q",kernel("s_ticks",8))[0]==runtime[4]
                timing_text=kernel("apple_timing_text",1280).split(b"\0")[0]
                timing=json.loads(timing_text)
                assert timing["schema"]=="aegis.apple.timing1" and timing["unit"]=="counter-ticks"
                assert timing["build"]==qr["build"]
                expected_cache=0x1005 if ICACHE else 5
                assert int(timing["sctlr"],16)==int(qr["sctlr"],16)
                assert int(qr["sctlr"],16)&0x1005==expected_cache
                memory_state=struct.unpack("<15Q",kernel("apple_memory_report",120))
                assert memory_state[13]&0x1005==expected_cache
                assert int(timing["freq"],16)==runtime[1]
                assert int(timing["ticks"],16)==runtime[4]
                for name in ("hash","copy","mount","cache","spawn","init","observer","qr","fault","wall"):
                    assert int(timing[name],16)>0,(name,timing)
                for name in ("getpid","fork","exec","wait","sleep","io","other","exit_reap"):
                    n,total,minimum,maximum=map(lambda v:int(v,16),timing["ops"][name])
                    assert n>0 and maximum>=minimum>=0 and total>=n*minimum,(name,timing)
                assert int(timing["ops"]["getpid"][0],16)>=257
                sleeps=int(timing["ops"]["sleep"][0],16)
                assert sleeps>=3 if INTERACTIVE else sleeps==3
                assert int(timing["ops"]["exit_reap"][0],16)==expected_children
                assert int(timing["batch"][0],16)==256 and int(timing["batch"][1],16)>0
                print(f"RUNTIME PASS: {runtime[4]} ticks, user/idle={runtime[5]}/{runtime[6]}; both no-SVC workers resumed")
        elif VIGIL:
            v=struct.unpack("<82Q",kernel("apple_vigil_report",656))
            assert (v[0],v[1],v[2],v[3],v[7],v[8],v[9])==(3,0,1,1,1,1,7),(v,qr)
            assert 2<=v[4]<=64 and v[5]==64
            assert v[6] == (1 if BOOTSTRAP else v[15])
            assert int(qr["main"],16)==int(qr["console"],16)==1
            assert int(qr["caps"],16)==7 and int(qr["mounted"],16)==1
            assert int(qr["ttbr0"],16)==v[10]
            after=v[14]
            text=kernel("apple_probe_console_text",8192).split(b"\0")[0]
            assert b"vigil-enter\n" in text and b"[PROF] " in text
            print("VIGIL actual syscall trace:",v[18:18+v[4]])
            if BOOTSTRAP:
                state=struct.unpack("<6Q",kernel("apple_bootstrap_report",48))
                assert state[0]==5 and state[1]>=3 and state[2:5]==(6,1,1),state
                assert 0<state[5]<=255
                assert b"starting\n" in text and b"boot mode: text\n" in text
                trace=v[18:18+v[4]]
                assert trace[:7]==(96,113,64,161,56,63,57),trace
                assert not set(trace)&{93,94,198,220,221,260}
                # Ticket lock is four bytes; hostname_state_t then embeds
                # {name[65], padding[3], len}. Verify the real setter's state.
                host=kernel("s_host",76)
                assert host[4:69].split(b"\0")[0]==b"lorica"
                assert struct.unpack_from("<I",host,72)[0]==6
                command_line=kernel("arm64_cmdline",256).split(b"\0")[0]
                assert state[5]==len(command_line)+1,(state,command_line)
        else:
            assert tuple(int(qr[k],16) for k in ("seed_bytes","seeded","wiped"))==(64,1,1)
        assert int(qr["arena_bytes"],16)==128*1024*1024
        assert module==image+loader["apple_rootfs_blob"]
        arena=int(qr["arena"],16)
        root=int(qr["root"],16)
        assert hashlib.sha256(read(module,size)).hexdigest()==HASH,"original source changed"
        # Read table pages, not arbitrary kernel data; prove no user or generic
        # MMIO mappings and all destination frames stay in the admitted arena.
        leaves={}; tables=set()
        def walk(table,level=0,prefix=0):
            assert arena<=table<arena+128*1024*1024
            assert table not in tables,"aliased or cyclic boot page table"
            tables.add(table)
            entries=struct.unpack("<512Q",read(table,4096))
            shift=(39,30,21,12)[level]
            for i,pte in enumerate(entries):
                if not pte: continue
                assert pte&3==3
                va=prefix|(i<<shift)
                if level==0 and i&256: va|=0xffff000000000000
                if level==3: leaves[va]=pte
                else: walk(pte&MASK,level+1,va)
        walk(root)
        for va,pte in leaves.items():
            assert not pte&(1<<6),"user-accessible boot map"
            pa=pte&MASK
            allowed=(arena<=pa<arena+128*1024*1024 or module<=pa<module+size or
                     physical<=pa<physical+SYMS["_kernel_end"]-BASE or
                     (fb&~4095)<=pa<((fb+64+height*stride+4095)&~4095))
            assert allowed,(hex(va),hex(pa))
        copy_frames=set()
        for off in range(0,size,4096):
            pte=leaves[DMAP+module+off]
            assert pte&MASK==module+off and pte&(1<<7) and pte&(1<<53) and pte&(1<<54)
            assert (pte>>2)&7==2
            pte=leaves[copyva+off]
            assert arena<=pte&MASK<arena+128*1024*1024
            assert not pte&(1<<7) and pte&(1<<53) and pte&(1<<54)
            assert (pte>>2)&7==2
            copy_frames.add(pte&MASK)
        assert len(copy_frames)==size//4096 and not copy_frames&tables
        empty,=struct.unpack_from("<Q",kernel("apple_memory_report",120),72)
        assert empty not in copy_frames
        origin,=struct.unpack("<Q",kernel("s_bitmap_base",8))
        bitmap=kernel("pmm_boot_bitmap",128*1024)
        indices=range((arena-origin)//4096,(arena+128*1024*1024-origin)//4096)
        assert sum(not(bitmap[i//8]&(1<<(i&7))) for i in indices)==after
        dynamic={p&MASK for va,p in leaves.items() if va>=0xffffffff84000000}
        for pa in tables|copy_frames|dynamic|{empty}:
            i=(pa-origin)//4096
            assert bitmap[i//8]&(1<<(i&7)),"live frame marked free"
        if VIGIL:
            user_tables=set()
            user_frames=set()
            user_leaves={}
            def user_walk(table,level=0,prefix=0):
                assert arena<=table<arena+128*1024*1024
                assert table not in tables|copy_frames|user_tables
                user_tables.add(table)
                entries=struct.unpack("<512Q",read(table,4096))
                for i,pte in enumerate(entries):
                    if not pte: continue
                    assert pte&3==3
                    va=prefix|(i<<(39,30,21,12)[level])
                    if level<3: user_walk(pte&MASK,level+1,va)
                    else:
                        pa=pte&MASK
                        assert va<0x0000ffffffffffff and pte&(1<<6)
                        assert arena<=pa<arena+128*1024*1024 and pa not in copy_frames|tables|user_frames
                        assert pte&(1<<53) and (pte&(1<<7) or pte&(1<<54)),"user W+X leaf"
                        if 0x7ffffeff000<=va<0x7fffffff000: assert pte&(1<<54)
                        user_frames.add(pa)
                        user_leaves[va]=pa
            user_walk(v[10])
            assert len(user_frames)>=256
            if BOOTSTRAP:
                pointer,=struct.unpack("<Q",kernel("bootstrap_pointer",8))
                actual=bytearray()
                for offset in range(len(command_line)+1):
                    va=pointer+offset
                    actual+=read(user_leaves[va&~4095]+(va&4095),1)
                # vigil's read_file strips the trailing newline in user memory.
                assert actual==command_line+b"\0",actual
            for pa in user_frames|user_tables:
                i=(pa-origin)//4096
                assert bitmap[i//8]&(1<<(i&7))
        # All 128 MiB here are public fixture data or owned metadata; no native
        # target memory is read. Reconstruct the ramdisk from its real PTEs.
        memory=read(arena,128*1024*1024)
        h=hashlib.sha256()
        copy_image=tmp/"ramdisk.ext2"
        with copy_image.open("wb") as out:
            for off in range(0,size,4096):
                pa=leaves[copyva+off]&MASK
                page=memoryview(memory)[pa-arena:pa-arena+4096]
                h.update(page)
                out.write(page)
        assert h.hexdigest()!=HASH,"RAM filesystem write never reached the copy"
        persisted=subprocess.run(
            ["debugfs","-R","cat /home/live/.aegis-rootfs-check",str(copy_image)],
            capture_output=True,check=True).stdout
        assert persisted==b"Aegis RAM-only rootfs checkpoint\n\0","ext2 sync did not persist RAM write"
        modules=129
        matrix=kernel("apple_qr_matrix",(modules*modules+7)//8+1)
        assert matrix[0]==modules
        extent=(modules+8)*4
        gray=bytearray()
        for y in range(extent):
            for x in range(extent):
                mx,my=x//4-4,y//4-4; bit=my*modules+mx
                dark=0<=mx<modules and 0<=my<modules and matrix[1+bit//8]&(1<<(bit&7))
                gray.append(0 if dark else 255)
        pgm=tmp/"rootfs.pgm"
        pgm.write_bytes(f"P5\n{extent} {extent}\n255\n".encode()+gray)
        assert subprocess.check_output(["zbarimg","--nodbus","--quiet","--raw",str(pgm)]).strip()==qr_text
        pixels=read(fb,height*stride+128)
        check_panel(pixels,bytes([0xa5])*len(pixels),width,height,stride,0x3fffffff,
                    qr=True,qr_modules=129,timing_qr=RUNTIME and native)
        if native:
            x0,y0,w,h=struct.unpack("<4I",kernel("apple_probe_qr_rect",16))
            assert (x0,y0,w,h)==(1448,16,1096,1096)
            gray=bytearray()
            for y in range(y0,y0+h):
                for x in range(x0,x0+w):
                    color,=struct.unpack_from("<I",pixels,64+y*stride+x*4)
                    assert color in (0,0x3fffffff)
                    gray.append(0 if color==0 else 255)
            pgm.write_bytes(f"P5\n{w} {h}\n255\n".encode()+gray)
            assert subprocess.check_output(["zbarimg","--nodbus","--quiet","--raw",str(pgm)]).strip()==qr_text
            name="runtime" if RUNTIME else "vigil" if VIGIL else "rootfs"
            (BUILD/f"{name}-qr.json").write_bytes(qr_text+b"\n")
            (BUILD/f"{name}-qr.pgm").write_bytes(pgm.read_bytes())
        if RUNTIME:
            matrix=kernel("apple_timing_matrix",(129*129+7)//8+1)
            assert matrix[0]==129
            extent=(129+8)*4
            gray=bytearray()
            for y in range(extent):
                for x in range(extent):
                    mx,my=x//4-4,y//4-4; bit=my*129+mx
                    dark=0<=mx<129 and 0<=my<129 and matrix[1+bit//8]&(1<<(bit&7))
                    gray.append(0 if dark else 255)
            timing_pgm=tmp/"timing.pgm"
            timing_pgm.write_bytes(f"P5\n{extent} {extent}\n255\n".encode()+gray)
            decoded=subprocess.check_output(["zbarimg","--nodbus","--quiet","--raw",str(timing_pgm)]).strip()
            assert decoded==timing_text,(decoded,timing_text)
            if native:
                x0,y0,w,h=struct.unpack("<4I",kernel("apple_timing_qr_rect",16))
                assert (x0,y0,w,h)==(16,16,1096,1096)
                assert x0+w<=1448
                gray=bytearray()
                for y in range(y0,y0+h):
                    for x in range(x0,x0+w):
                        color,=struct.unpack_from("<I",pixels,64+y*stride+x*4)
                        assert color in (0,0x3fffffff)
                        gray.append(0 if color==0 else 255)
                timing_pgm.write_bytes(f"P5\n{w} {h}\n255\n".encode()+gray)
                assert subprocess.check_output(["zbarimg","--nodbus","--quiet","--raw",str(timing_pgm)]).strip()==timing_text
                (BUILD/"timing-qr.json").write_bytes(timing_text+b"\n")
                (BUILD/"timing-qr.pgm").write_bytes(timing_pgm.read_bytes())
        print(f"ROOTFS PASS: high={high}; reserved 64 MiB source, 128 MiB pool, mounted/read/wrote RAM; {after} free pages")
    def tree(path):
        prop="rng-seed = ["+bytes(range(64)).hex(" ")+"];"
        path.write_text(path.read_text().replace("chosen {","chosen {"+prop))
    run_case(image,build=build,el2=True,version=3,stage=8,dtb_address=dtb,
             arena_address=fb,sparse_high_ram=high,width=width,height=height,
             stride=stride,size=height*stride,cpu="cortex-a72",ready=ready,bridge=True,
             prepare_entry=prepare_entry,prepare_tree=tree,gic_version=2,qr_modules=129,
             timing_qr=RUNTIME and native,
             ram_megabytes=512,timeout_seconds=240,post_check=check)

if __name__=="__main__":
    case()
    case(high=True,native=True)
    with tempfile.TemporaryDirectory(prefix="aegis-rootfs-corrupt-") as directory:
        build=Path(directory)
        image=bytearray((BUILD/"Image").read_bytes())
        loader=symbols_for(BUILD)
        image[loader["apple_rootfs_blob"]+1024+56]^=1
        (build/"Image").write_bytes(image)
        shutil.copyfile(BUILD/"probe.elf",build/"probe.elf")
        case(build=build,failure=3)
