/* kernel/fs/procfs.c — /proc virtual filesystem
 *
 * Generate-on-open design: opening a /proc file allocates a kva buffer,
 * generates content into it, and stores the buffer in vfs_file_t.priv.
 * read() copies from the buffer at offset; close() frees it.
 *
 * Capability gating: /proc/self/ is always permitted. /proc/[pid]/ for
 * a different pid requires CAP_KIND_PROC_READ in the caller's cap table.
 */
#include "procfs.h"
#include "development.h"
#include "fs_ops.h"
#include "mount.h"
#include "vfs.h"
#include "proc.h"
#include "sched.h"
#include "pmm.h"
#include "vma.h"
#include "kva.h"
#include "cap.h"
#include "printk.h"
#include "ext2.h"  /* ext2_statfs/ext2_devname — /proc/mounts */
#include "stackshot.h"  /* dump_all_tasks — /proc/stackshot */
#include "trace.h"      /* trace_dump — /proc/trace */
#include "fd_table.h"
#include "arch.h"
#include "fb.h"
#include "virtio_gpu.h"
#ifdef CONFIG_NVIDIA
#include "nvidia/nvidia.h"
#endif
#include "../include/aegis_errno.h"
#include "kbd.h"   /* kbd_stats_get — /proc/kbdstat input diagnostics */
#ifdef __x86_64__
#include "xhci.h"  /* xhci_usbnet_diag — /proc/usbnet USB-ethernet diagnostics */
#include "nvme.h"  /* nvme_smart_info — /proc/smart NVMe SMART/health        */
#include "hda.h"   /* hda_dump — /proc/hda codec graph                       */
#endif

/* tools/version.mk combines VERSION and the optional PRERELEASE suffix. */
#ifndef AEGIS_VERSION
#define AEGIS_VERSION "untracked"
#endif
#include <stdint.h>
#include <stddef.h>

/* sched_lock protects the global circular task list — defined in sched.c.
 * The /proc readdir walk below must hold it: sched_add (fork/clone/spawn)
 * and the sys_waitpid zombie unlink mutate the chain concurrently on SMP. */
extern spinlock_t sched_lock;

/* ── string helpers (no libc) ──────────────────────────────────────────── */

static int
pfs_streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

/* All text appends stop before end, reserving the last byte for NUL.
 * A zero-sized buffer has no room for even the terminator. */
static char *
pfs_end(char *buf, uint32_t bufsz)
{
    return bufsz ? buf + (bufsz - 1) : buf;
}

static uint32_t
pfs_finish(char *buf, uint32_t bufsz, char *p)
{
    if (!bufsz)
        return 0;
    *p = '\0';
    return (uint32_t)(p - buf);
}

static char *
pfs_bput(char *p, char *end, char c)
{
    if (p != end)
        *p++ = c;
    return p;
}

/* Keep one copy of the append loop across the many fields in /proc. */
__attribute__((noinline))
static char *
pfs_bstr(char *p, char *end, const char *src)
{
    while (p != end && *src)
        *p++ = *src++;
    return p;
}

static char *
pfs_bnum(char *p, char *end, uint64_t val, unsigned base, unsigned width)
{
    static const char digits[] = "0123456789abcdef";
    char tmp[20]; /* uint64_t needs at most 20 decimal or 16 hex digits */
    unsigned n = 0;
    if (p == end)
        return p;
    do {
        tmp[n++] = digits[val % base];
        val /= base;
    } while (val && n < sizeof(tmp));
    while (n < width && n < sizeof(tmp))
        tmp[n++] = '0';
    while (n && p != end)
        *p++ = tmp[--n];
    return p;
}

static char *
pfs_bdec(char *p, char *end, uint64_t val)
{
    return pfs_bnum(p, end, val, 10, 0);
}

static char *
pfs_bhex(char *p, char *end, uint64_t val, unsigned width)
{
    return pfs_bnum(p, end, val, 16, width);
}

static uint32_t
pfs_line(char *buf, uint32_t bufsz, const char *text)
{
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bstr(buf, end, text);
    return pfs_finish(buf, bufsz, pfs_bput(p, end, '\n'));
}

/* ── priv structures ───────────────────────────────────────────────────── */

typedef struct {
    char    *buf;
    uint32_t len;
    uint32_t refs;    /* fd refcount: fork/dup share priv; free on last close */
} procfs_file_priv_t;

typedef struct {
    uint32_t pid;     /* 0 = root /proc/ dir */
    uint8_t  is_fd;   /* 1 = /proc/[pid]/fd/ */
    uint8_t  _pad[3];
    uint32_t refs;    /* fd refcount: fork/dup share priv; free on last close */
} procfs_dir_priv_t;

/* ── content generators ────────────────────────────────────────────────── */

static uint32_t
gen_maps(char *buf, uint32_t bufsz, aegis_process_t *proc)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
    vma_entry_t maps[128];
    uint32_t count = vma_snapshot(proc, maps, 128);
    for (uint32_t i = 0; i < count && p != end; i++) {
        vma_entry_t *v = &maps[i];
        const char *name = NULL;
        char sharing = 'p';
        switch (v->type) {
        case VMA_ELF_TEXT:
        case VMA_ELF_DATA:     name = proc->exe_path; break;
        case VMA_HEAP:         name = "[heap]"; break;
        case VMA_STACK:        name = "[stack]"; break;
        case VMA_GUARD:        name = "[guard]"; break;
        case VMA_THREAD_STACK: name = "[thread_stack]"; break;
        case VMA_SHARED:
        case VMA_SHARED_RO:
        case VMA_SHARED_ANON:  sharing = 's'; break;
        default: break;
        }

        /* Commit only complete records, including the newline. */
        char *q = pfs_bhex(p, end, v->base, 8);
        q = pfs_bput(q, end, '-');
        q = pfs_bhex(q, end, v->base + v->len, 8);
        q = pfs_bput(q, end, ' ');
        q = pfs_bput(q, end, (v->prot & 1) ? 'r' : '-');
        q = pfs_bput(q, end, (v->prot & 2) ? 'w' : '-');
        q = pfs_bput(q, end, (v->prot & 4) ? 'x' : '-');
        q = pfs_bput(q, end, sharing);
        q = pfs_bstr(q, end, " 00000000 00:00 0");
        if (name) {
            q = pfs_bstr(q, end, "         ");
            q = pfs_bstr(q, end, name);
        }
        if (q == end)
            break;
        p = pfs_bput(q, end, '\n');
    }
    return pfs_finish(buf, bufsz, p);
}

/* basename helper — return pointer to last component after '/' */
static const char *
pfs_basename(const char *path)
{
    const char *last = path;
    while (*path) {
        if (*path == '/')
            last = path + 1;
        path++;
    }
    return last;
}

/* stat uses the first character of the state printed in status. */
static const char *
pfs_state(const aegis_process_t *proc)
{
    switch (proc->task.state) {
    case TASK_RUNNING: return "R (running)";
    case TASK_BLOCKED: return "S (sleeping)";
    case TASK_ZOMBIE:  return "Z (zombie)";
    case TASK_STOPPED: return "T (stopped)";
    default:           return "? (unknown)";
    }
}

/* procfs_open_file holds sched_lock. Count live members from any thread,
 * since the leader's cached count can be stale after group teardown. */
static uint32_t
pfs_threads_locked(const aegis_process_t *proc)
{
    uint32_t count = 0;
    const aegis_task_t *t = &proc->task;
    do {
        if (t->is_user && t->state != TASK_ZOMBIE &&
            ((const aegis_process_t *)t)->tgid == proc->tgid)
            count++;
        t = t->next;
    } while (t != &proc->task);
    return count;
}

static uint32_t
gen_status(char *buf, uint32_t bufsz, aegis_process_t *proc)
{
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bstr(buf, end, "Name:\t");
    p = pfs_bstr(p, end, pfs_basename(proc->exe_path));
    p = pfs_bstr(p, end, "\nState:\t");
    p = pfs_bstr(p, end, pfs_state(proc));
    p = pfs_bstr(p, end, "\nTgid:\t");
    p = pfs_bdec(p, end, proc->tgid);
    p = pfs_bstr(p, end, "\nPid:\t");
    p = pfs_bdec(p, end, proc->pid);
    p = pfs_bstr(p, end, "\nPPid:\t");
    p = pfs_bdec(p, end, proc->ppid);
    p = pfs_bstr(p, end, "\nUid:\t");
    p = pfs_bdec(p, end, proc->uid);
    p = pfs_bstr(p, end, "\nGid:\t");
    p = pfs_bdec(p, end, proc->gid);
    p = pfs_bstr(p, end, "\nVmSize:\t");
    p = pfs_bdec(p, end, vma_size_bytes(proc) / 1024);
    p = pfs_bstr(p, end, " kB\nThreads:\t");
    p = pfs_bdec(p, end, pfs_threads_locked(proc));
    p = pfs_bput(p, end, '\n');
    return pfs_finish(buf, bufsz, p);
}

static uint32_t
gen_stat(char *buf, uint32_t bufsz, aegis_process_t *proc)
{
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bdec(buf, end, proc->pid);
    p = pfs_bstr(p, end, " (");
    p = pfs_bstr(p, end, pfs_basename(proc->exe_path));
    p = pfs_bstr(p, end, ") ");
    p = pfs_bput(p, end, pfs_state(proc)[0]);
    p = pfs_bput(p, end, ' ');
    p = pfs_bdec(p, end, proc->ppid);
    p = pfs_bput(p, end, ' ');
    p = pfs_bdec(p, end, proc->pgid);
    p = pfs_bput(p, end, ' ');
    p = pfs_bdec(p, end, proc->sid);
    /* Preserve the 51 fields. Unreported values, including tty_nr and
     * the terminal's foreground process group (tpgid), stay zero. */
    for (unsigned field = 7; field <= 51 && p != end; field++) {
        p = pfs_bput(p, end, ' ');
        if (field == 20)
            p = pfs_bdec(p, end, pfs_threads_locked(proc));
        else if (field == 23)
            p = pfs_bdec(p, end, vma_size_bytes(proc));
        else
            p = pfs_bput(p, end, '0');
    }
    p = pfs_bput(p, end, '\n');
    return pfs_finish(buf, bufsz, p);
}

static uint32_t
gen_exe(char *buf, uint32_t bufsz, aegis_process_t *proc)
{
    return pfs_line(buf, bufsz, proc->exe_path);
}

static uint32_t
gen_cmdline(char *buf, uint32_t bufsz, aegis_process_t *proc)
{
    /* The terminating NUL belongs to argv[0] and counts towards file size. */
    char *p = pfs_bstr(buf, pfs_end(buf, bufsz), proc->exe_path);
    return pfs_finish(buf, bufsz, p) + (bufsz != 0);
}

#ifdef CONFIG_NVIDIA
static char *
display_timing(char *p, char *end, const struct nvidia_info *s)
{
    p = pfs_bstr(p, end, "refresh_millihz ");
    p = pfs_bdec(p, end, s->refresh_millihz);
    p = pfs_bstr(p, end, "\nvblank_ns ");
    p = pfs_bdec(p, end, s->vblank_ns);
    return pfs_bput(p, end, '\n');
}

static uint32_t
gen_nvidia(char *buf, uint32_t bufsz)
{
    struct nvidia_info s;
    if (!nvidia_read(&s))
        return pfs_line(buf, bufsz, "device none");
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bstr(buf, end, "device GeForce RTX 5070 GB205\npci 10de:2f04 ");
    p = pfs_bhex(p, end, s.bus, 2);
    p = pfs_bput(p, end, ':');
    p = pfs_bhex(p, end, s.dev, 2);
    p = pfs_bput(p, end, '.');
    p = pfs_bhex(p, end, s.fn, 1);
    p = pfs_bstr(p, end, "\nsubsystem ");
    p = pfs_bhex(p, end, s.subsystem & 0xffffu, 4);
    p = pfs_bput(p, end, ':');
    p = pfs_bhex(p, end, s.subsystem >> 16, 4);
    p = pfs_bstr(p, end, "\nboot0 ");
    p = pfs_bhex(p, end, s.boot0, 8);
    if (s.timer_running) {
        p = pfs_bstr(p, end, "\nptimer ");
        p = pfs_bdec(p, end, s.timer);
    } else {
        p = pfs_bstr(p, end, "\nptimer unavailable");
    }
    p = pfs_bstr(p, end, s.framebuffer ? "\nfirmware_fb yes\n" : "\nfirmware_fb no\n");
    if (s.timing) {
        p = pfs_bstr(p, end, "head ");
        p = pfs_bdec(p, end, s.head);
        p = pfs_bstr(p, end, "\nmode ");
        p = pfs_bdec(p, end, s.width);
        p = pfs_bput(p, end, 'x');
        p = pfs_bdec(p, end, s.height);
        p = pfs_bstr(p, end, "\nscanline ");
        p = pfs_bdec(p, end, s.scanline);
        p = display_timing(pfs_bput(p, end, '\n'), end, &s);
    } else {
        p = pfs_bstr(p, end, "timing unavailable\n");
    }
#ifdef CONFIG_NVIDIA_PERSISTENT
    struct nvidia_progress ce;
    nvidia_progress_read(&ce);
    p = pfs_bstr(p, end, "copy_engine ");
    p = pfs_bstr(p, end, ce.failed ? "failed" : ce.running ? "active" : "offline");
    p = pfs_bstr(p, end, "\ncopy_issued ");
    p = pfs_bdec(p, end, ce.issued);
    p = pfs_bstr(p, end, "\ncopy_retired ");
    p = pfs_bdec(p, end, ce.retired);
    p = pfs_bstr(p, end, "\ncopy_fences ");
    p = pfs_bdec(p, end, ce.fences);
    p = pfs_bstr(p, end, "\ncopy_verified_bursts ");
    p = pfs_bdec(p, end, ce.bursts);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    p = pfs_bstr(p, end, "\ncompute_issued ");
    p = pfs_bdec(p, end, ce.compute_issued);
    p = pfs_bstr(p, end, "\ncompute_retired ");
    p = pfs_bdec(p, end, ce.compute_retired);
    /* A verified batch always retires four grids of each program. */
    p = pfs_bstr(p, end, "\nfp32_add_grids ");
    p = pfs_bdec(p, end, ce.compute_retired / 2);
    p = pfs_bstr(p, end, "\nmatmul_grids ");
    p = pfs_bdec(p, end, ce.compute_retired / 2);
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    /* Count all five grids only after their complete round passes. */
    p = pfs_bstr(p, end, "\ntensor_rounds ");
    p = pfs_bdec(p, end, ce.tensor_rounds);
    p = pfs_bstr(p, end, "\ntiled_grids ");
    p = pfs_bdec(p, end, ce.tensor_rounds * 2);
    p = pfs_bstr(p, end, "\nhmma_grids ");
    p = pfs_bdec(p, end, ce.tensor_rounds);
    p = pfs_bstr(p, end, "\nq4_grids ");
    p = pfs_bdec(p, end, ce.tensor_rounds * 2);
#endif
    p = pfs_bput(p, end, '\n');
#endif
    return pfs_finish(buf, bufsz, p);
}
#endif

static uint32_t
gen_display(char *buf, uint32_t bufsz)
{
    uint32_t w, h, pitch;
    uint64_t phys;
    int gpu = virtio_gpu_framebuffer(&w, &h, &pitch) != NULL;
    if (!gpu && !fb_get_phys_info(&phys, &w, &h, &pitch))
        return 0;
    struct fb_stats stats;
    fb_stats_read(&stats);
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bstr(buf, end, gpu ? "backend virtio-gpu\nwidth " :
                                        "backend framebuffer\nwidth ");
    p = pfs_bdec(p, end, w);
    p = pfs_bstr(p, end, "\nheight ");
    p = pfs_bdec(p, end, h);
    p = pfs_bstr(p, end, stats.device_cursor ? "\ncursor device\n" : "\ncursor software\n");
    const struct { const char *key; uint64_t value; } fields[] = {
        {"frames ", stats.frames}, {"full_frames ", stats.full_frames},
        {"bytes ", stats.bytes}, {"present_ns ", stats.present_ns},
        {"cursor_moves ", stats.cursor_moves}, {"errors ", stats.errors}
    };
    for (unsigned i = 0; i < sizeof(fields)/sizeof(*fields); ++i) {
        p = pfs_bstr(p, end, fields[i].key);
        p = pfs_bdec(p, end, fields[i].value);
        p = pfs_bstr(p, end, "\n");
    }
#ifdef CONFIG_NVIDIA
    struct nvidia_info s;
    if (!gpu && nvidia_read(&s) && s.timing)
        p = display_timing(p, end, &s);
#endif
    return pfs_finish(buf, bufsz, p);
}

static uint32_t
gen_meminfo(char *buf, uint32_t bufsz)
{
    uint64_t total_kb = pmm_total_pages() * (PAGE_SIZE / 1024);
    uint64_t free_kb  = pmm_free_pages()  * (PAGE_SIZE / 1024);
    char *end = pfs_end(buf, bufsz);
    char *p = pfs_bstr(buf, end, "MemTotal:       ");
    p = pfs_bdec(p, end, total_kb);
    p = pfs_bstr(p, end, " kB\nMemFree:        ");
    p = pfs_bdec(p, end, free_kb);
    p = pfs_bstr(p, end, " kB\nMemAvailable:   ");
    p = pfs_bdec(p, end, free_kb);
    p = pfs_bstr(p, end, " kB\n");
    return pfs_finish(buf, bufsz, p);
}

/* /proc/uptime — seconds since boot, derived from the 100 Hz tick counter.
 * Linux format: "<seconds>.<centiseconds> <idle>\n".  We have no per-CPU idle
 * accounting, so the second field mirrors the first (good enough for an
 * uptime readout; nothing in userland parses the idle column). */
static uint32_t
gen_uptime(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
    uint64_t ticks = arch_get_ticks();
    for (int i = 0; i < 2; i++) {
        p = pfs_bdec(p, end, ticks / 100);
        p = pfs_bput(p, end, '.');
        p = pfs_bnum(p, end, ticks % 100, 10, 2);
        p = pfs_bput(p, end, i ? '\n' : ' ');
    }
    return pfs_finish(buf, bufsz, p);
}

/* /proc/cpuinfo — processor brand + logical CPU count.  Deliberately minimal:
 * the Settings app reads "model name" and "cpus" out of this.  On x86 the
 * brand string comes from CPUID leaves 0x80000002..4 (48 bytes); the vendor
 * from leaf 0. On ARM64 both come from MIDR_EL1. */
extern uint32_t g_cpu_count;   /* defined per-arch in smp.c / stubs.c */

static uint32_t
gen_cpuinfo(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);

    char vendor[13] = {0};
    char brand[49]  = {0};

#ifdef __x86_64__
    uint32_t a, b, c, d;

    /* Vendor string (leaf 0, in EBX/EDX/ECX order). */
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    *(uint32_t *)&vendor[0] = b;
    *(uint32_t *)&vendor[4] = d;
    *(uint32_t *)&vendor[8] = c;
    vendor[12] = '\0';

    /* Brand string (leaves 0x80000002..0x80000004), if supported. */
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                             : "a"(0x80000000));
    if (a >= 0x80000004) {
        uint32_t *bp = (uint32_t *)brand;
        for (uint32_t leaf = 0x80000002; leaf <= 0x80000004; leaf++) {
            __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                                     : "a"(leaf));
            *bp++ = a; *bp++ = b; *bp++ = c; *bp++ = d;
        }
        brand[48] = '\0';
    }
#endif

#ifdef __aarch64__
    /* aarch64 has no CPUID; the core identifies itself in MIDR_EL1 (ARM ARM
     * D13.2.xx): implementer in [31:24], part number in [15:4]. Decode it to
     * the marketing core name — the same thing Linux prints as "CPU part",
     * except spelled out. Anything unrecognised still reports its raw part
     * number rather than falling back to "Unknown Processor". */
    {
        uint64_t midr;
        __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
        unsigned impl = (unsigned)((midr >> 24) & 0xFF);
        unsigned part = (unsigned)((midr >> 4) & 0xFFF);

        const char *vname = "unknown";
        switch (impl) {
        case 0x41: vname = "ARM";       break;
        case 0x42: vname = "Broadcom";  break;
        case 0x43: vname = "Cavium";    break;
        case 0x4E: vname = "NVIDIA";    break;
        case 0x51: vname = "Qualcomm";  break;
        case 0x53: vname = "Samsung";   break;
        case 0x56: vname = "Marvell";   break;
        case 0x61: vname = "Apple";     break;
        case 0xC0: vname = "Ampere";    break;
        }
        pfs_bstr(vendor, pfs_end(vendor, sizeof(vendor)), vname);

        /* ARM-designed cores (impl 0x41). The Raspberry Pi line is in here:
         * Pi 3 = A53, Pi 4 = A72, Pi 5 (BCM2712) = A76. */
        const char *core = 0;
        if (impl == 0x41) {
            switch (part) {
            case 0xD03: core = "Arm Cortex-A53";     break;
            case 0xD04: core = "Arm Cortex-A35";     break;
            case 0xD05: core = "Arm Cortex-A55";     break;
            case 0xD07: core = "Arm Cortex-A57";     break;
            case 0xD08: core = "Arm Cortex-A72";     break;
            case 0xD09: core = "Arm Cortex-A73";     break;
            case 0xD0A: core = "Arm Cortex-A75";     break;
            case 0xD0B: core = "Arm Cortex-A76";     break;
            case 0xD0C: core = "Arm Neoverse-N1";    break;
            case 0xD0D: core = "Arm Cortex-A77";     break;
            case 0xD41: core = "Arm Cortex-A78";     break;
            case 0xD44: core = "Arm Cortex-X1";      break;
            case 0xD49: core = "Arm Neoverse-N2";    break;
            case 0xD4F: core = "Arm Neoverse-V2";    break;
            }
        }
        char *brand_end = pfs_end(brand, sizeof(brand));
        if (core) {
            pfs_bstr(brand, brand_end, core);
        } else {
            /* e.g. "CPU impl 0x41 part 0xd4b" — still identifies the silicon. */
            char *q = pfs_bstr(brand, brand_end, "CPU impl 0x");
            q = pfs_bhex(q, brand_end, impl, 2);
            q = pfs_bstr(q, brand_end, " part 0x");
            q = pfs_bhex(q, brand_end, part, 3);
            *q = '\0';
        }
    }
#endif

    /* Trim leading spaces the brand string often carries. */
    const char *bs = brand;
    while (*bs == ' ') bs++;

    p = pfs_bstr(p, end, "vendor_id\t: ");
    p = pfs_bstr(p, end, vendor[0] ? vendor : "unknown");
    p = pfs_bstr(p, end, "\nmodel name\t: ");
    p = pfs_bstr(p, end, bs[0] ? bs : "Unknown Processor");
    p = pfs_bstr(p, end, "\ncpus\t\t: ");
    p = pfs_bdec(p, end, g_cpu_count ? g_cpu_count : 1);
    p = pfs_bput(p, end, '\n');
    return pfs_finish(buf, bufsz, p);
}

/* /proc/smart — NVMe SMART/health (key: value lines). "device: none" when no
 * NVMe controller is present (or on non-x86). Settings → Storage renders it. */
static uint32_t
gen_smart(char *buf, uint32_t bufsz)
{
#ifdef __x86_64__
    nvme_smart_t s;
    if (nvme_smart_info(&s) == 0) {
        char *end = pfs_end(buf, bufsz);
        char *p = pfs_bstr(buf, end, "device: nvme0\nhealth: ");
        p = pfs_bstr(p, end, s.critical_warning ? "WARNING" : "OK");
        p = pfs_bstr(p, end, "\ntemperature: ");
        int64_t temp = s.temp_c;
        if (temp < 0) {
            p = pfs_bput(p, end, '-');
            temp = -temp;
        }
        p = pfs_bdec(p, end, temp);
        p = pfs_bstr(p, end, "\nspare: ");
        p = pfs_bdec(p, end, s.avail_spare);
        p = pfs_bstr(p, end, "\nused: ");
        p = pfs_bdec(p, end, s.pct_used);
        p = pfs_bstr(p, end, "\npoweronhours: ");
        p = pfs_bdec(p, end, s.power_on_hours);
        p = pfs_bstr(p, end, "\npowercycles: ");
        p = pfs_bdec(p, end, s.power_cycles);
        p = pfs_bput(p, end, '\n');
        return pfs_finish(buf, bufsz, p);
    }
#endif
    return pfs_line(buf, bufsz, "device: none");
}

/* /proc/hda — Intel HD Audio codec widget graph (pins + config-defaults +
 * connections). The map used to route real codecs; readable from a terminal
 * on machines with no serial console (e.g. laptops). */
static uint32_t
gen_hda(char *buf, uint32_t bufsz)
{
#ifdef __x86_64__
    /* hda_dump reserves 96 bytes for its last line. */
    char header[96];
    if (bufsz < sizeof(header)) {
        if (hda_dump(header, sizeof(header)) > 0) {
            char *p = pfs_bstr(buf, pfs_end(buf, bufsz), header);
            return pfs_finish(buf, bufsz, p);
        }
    } else {
        int n = hda_dump(buf, (int)bufsz);
        if (n > 0)
            return (uint32_t)n;
    }
#endif
    return pfs_line(buf, bufsz, "no HDA codec");
}

/* /proc/kbdstat — input-source event counters.  The bastion greeter
 * renders this live so "keyboard dead at greeter" reports from machines
 * with no serial console can be triaged on screen: counters incrementing
 * while typing = kernel sees input (delivery problem); frozen at 0 =
 * hardware/IRQ level. */
static uint32_t
gen_kbdstat(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
    uint32_t ps2, usb, serial;
    kbd_stats_get(&ps2, &usb, &serial);
    p = pfs_bstr(p, end, "ps2=");
    p = pfs_bdec(p, end, ps2);
    p = pfs_bstr(p, end, " usb=");
    p = pfs_bdec(p, end, usb);
    p = pfs_bstr(p, end, " serial=");
    p = pfs_bdec(p, end, serial);
#ifdef __x86_64__
    {
        /* i8042 bring-up outcome: cfg byte + what the device said.
         * Rendered on the bastion greeter — this is the remote-debug
         * channel for serial-less laptops. */
        static const char *st_name[] = {
            "absent", "ok", "f4", "nodev", "cfgfail"
        };
        uint8_t cfg = 0, st = 0;
        kbd_i8042_get(&cfg, &st);
        p = pfs_bstr(p, end, "  8042: cfg=0x");
        p = pfs_bhex(p, end, cfg, 2);
        p = pfs_bstr(p, end, " ");
        p = pfs_bstr(p, end, (st < 5) ? st_name[st] : "?");
    }
#endif
    p = pfs_bput(p, end, '\n');
    return pfs_finish(buf, bufsz, p);
}

static uint32_t
gen_version(char *buf, uint32_t bufsz)
{
    return pfs_line(buf, bufsz, "Aegis " AEGIS_VERSION);
}

static uint32_t
gen_kcmdline(char *buf, uint32_t bufsz)
{
    return pfs_line(buf, bufsz, arch_get_cmdline());
}

#ifdef AEGIS_DEVELOPMENT
/* /proc/development is the status indicator for the desktop. Only a tool
 * holding KFM can read the actual samples. No addresses or process data. */
static uint32_t
gen_development(char *buf, uint32_t bufsz)
{
    return pfs_line(buf, bufsz, "Aegis " AEGIS_VERSION " Development Mode");
}

static uint32_t
gen_kernel_profile(char *buf, uint32_t bufsz)
{
    char *end = pfs_end(buf, bufsz), *p = buf;
    uint64_t mhz = arch_tsc_hz() / 1000000;
    p = pfs_bstr(p, end, mhz ? "Phase   us   Free pages\n" : "Phase   cycles   Free pages\n");
    struct boot_phase sample;
    for (unsigned i = 1; development_phase(i, &sample); i++) {
        p = pfs_bstr(p, end, sample.name);
        p = pfs_bput(p, end, '\t');
        p = pfs_bdec(p, end, mhz ? sample.ticks / mhz : sample.ticks);
        p = pfs_bput(p, end, '\t');
        p = pfs_bdec(p, end, sample.free_pages);
        p = pfs_bput(p, end, '\n');
    }
    return pfs_finish(buf, bufsz, p);
}
#endif

static uint32_t
gen_scheduler(char *buf, uint32_t bufsz)
{
    return pfs_line(buf, bufsz, sched_policy_name());
}

/* /proc/dmesg — kernel log ring buffer (printk history).
 * The klog ring is 64KB but the procfs generation buffer is one kva page
 * (4096 bytes), so this returns only the newest ~4KB: klog_read copies
 * the TAIL of the ring when the destination is smaller than the log.
 *
 * A tail that is smaller than the full log starts at an arbitrary byte, i.e.
 * in the MIDDLE of a log line — so the first "line" a reader sees (e.g.
 * `dmesg | head -n 1`) would be a partial fragment with no leading "[SUBSYS]"
 * prefix.  When the buffer came back full (truncation happened), drop the
 * leading partial line so the snapshot begins on a real line boundary. */
static uint32_t
gen_dmesg(char *buf, uint32_t bufsz)
{
    if (!bufsz)
        return 0;
    uint32_t cap = bufsz - 1;
    uint32_t len = klog_read(buf, cap);

    if (len == cap) {
        /* Truncated: find the first newline and start just after it.  If the
         * snapshot somehow holds no newline at all (one >4KB line — printk
         * never emits that), leave it untouched rather than empty it. */
        uint32_t i = 0;
        while (i < len && buf[i] != '\n')
            i++;
        if (i < len) {
            i++;                       /* consume the '\n' */
            uint32_t kept = len - i;
            for (uint32_t j = 0; j < kept; j++)
                buf[j] = buf[i + j];
            len = kept;
        }
    }

    buf[len] = '\0';
    return len;
}

/* /proc/volumes adds generation and mode to the five fields of /proc/mounts
 * and omits mounts without a media generation. */
static char *
pfs_dynamic_mounts(char *p, char *end, int volumes)
{
    for (unsigned i = 0; i < MOUNT_MAX && p != end; i++) {
        mount_info_t info;
        if (!mount_info(i, &info) || (volumes && !info.generation))
            continue;

        char *q = pfs_bstr(p, end, info.source);
        q = pfs_bput(q, end, ' ');
        q = pfs_bstr(q, end, info.target);
        q = pfs_bput(q, end, ' ');
        q = pfs_bstr(q, end, info.type);
        q = pfs_bput(q, end, ' ');
        if (volumes) {
            q = pfs_bdec(q, end, info.generation);
            q = pfs_bput(q, end, ' ');
            q = pfs_bstr(q, end, info.offline ? "offline" : info.writable ? "rw" : "ro");
            q = pfs_bput(q, end, ' ');
        }
        q = pfs_bdec(q, end, info.total_kb);
        q = pfs_bput(q, end, ' ');
        q = pfs_bdec(q, end, info.free_kb);
        if (q == end)
            break;
        p = pfs_bput(q, end, '\n');
    }
    return p;
}

static uint32_t
gen_volumes(char *buf, uint32_t bufsz)
{
    char *p = pfs_dynamic_mounts(buf, pfs_end(buf, bufsz), 1);
    return pfs_finish(buf, bufsz, p);
}

/* The root line comes from the active filesystem. Built-in ramfs mounts
 * have no size accessor, so df treats their zero totals as unknown. */
static uint32_t
gen_mounts(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
    uint64_t total_kb = 0, free_kb = 0;
    if (g_rootfs->statfs(&total_kb, &free_kb) == 0) {
        const char *dev = g_rootfs->devname();
        const char *type = g_rootfs->name;
#ifdef CONFIG_FS_EXT2
        if (ext2_root_journaled())
            type = "ext3";
#endif
        char *q = pfs_bstr(p, end, dev ? dev : "ext2root");
        q = pfs_bstr(q, end, " / ");
        q = pfs_bstr(q, end, type);
        q = pfs_bput(q, end, ' ');
        q = pfs_bdec(q, end, total_kb);
        q = pfs_bput(q, end, ' ');
        q = pfs_bdec(q, end, free_kb);
        if (q == end)
            return pfs_finish(buf, bufsz, p);
        p = pfs_bput(q, end, '\n');
    }

    static const char *ramfs[] = {"ramfs /tmp ramfs 0 0", "ramfs /run ramfs 0 0"};
    for (unsigned i = 0; i < sizeof(ramfs) / sizeof(ramfs[0]); i++) {
        char *q = pfs_bstr(p, end, ramfs[i]);
        if (q == end)
            return pfs_finish(buf, bufsz, p);
        p = pfs_bput(q, end, '\n');
    }
    p = pfs_dynamic_mounts(p, end, 0);
    return pfs_finish(buf, bufsz, p);
}

/* A UI hint for hotplug, independent of the privileged disk inventory.
 * Fixed rows of slot number and opaque connection event. No hardware I/O. */
#ifdef __x86_64__
static uint32_t
gen_usb_events(char *buf, uint32_t bufsz)
{
    char *p=buf, *end=pfs_end(buf,bufsz);
    for (unsigned i=0; i<XHCI_MSC_MAX; ++i) {
        char *q=pfs_bdec(p,end,i);
        q=pfs_bput(q,end,' ');
        q=pfs_bdec(q,end,xhci_storage_event(i));
        if (q==end) break;
        p=pfs_bput(q,end,'\n');
    }
    return pfs_finish(buf,bufsz,p);
}
#endif

/* /proc/usbnet — live USB-ethernet (AX88179) bring-up diagnostics. The driver
 * detects the adapter and arms bulk RX but does not yet register a netdev, so
 * this is the only window into "was it found, is the link up, are frames
 * arriving" on a serial-less laptop. Boot printks ([XHCI] ax88179 ...) scroll
 * out of the 4KB /proc/dmesg tail; this is a live snapshot instead. */
static uint32_t
gen_usbnet(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
#ifdef __x86_64__
    xhci_usbnet_diag_t d;
    xhci_host_diag_t   h;
    int i;
    xhci_usbnet_diag(&d);

    /* --- USB-ethernet (AX88179) section --- */
    if (!d.present) {
        p = pfs_bstr(p, end, "device:     none (no ASIX AX88179 claimed)\n");
        if (d.saw_device) {
            /* A USB device enumerated but wasn't an AX88179 — show its VID/PID
             * so we know what chip it is (e.g. RTL8153 dongle = 0x0bda). */
            p = pfs_bstr(p, end, "last usb:   vid=0x");
            p = pfs_bhex(p, end, d.last_vid, 4);
            p = pfs_bstr(p, end, " pid=0x");
            p = pfs_bhex(p, end, d.last_pid, 4);
            p = pfs_bstr(p, end, " (enumerated, not a supported ethernet chip)\n");
        } else {
            p = pfs_bstr(p, end, "last usb:   no non-HID USB device enumerated\n");
        }
    } else {
        p = pfs_bstr(p, end, "device:     ASIX AX88179 USB ethernet\n");
        p = pfs_bstr(p, end, "configured: ");
        p = pfs_bstr(p, end, d.configured ? "yes (bulk endpoints set, RX armed)\n"
                                       : "no (configure failed)\n");
        p = pfs_bstr(p, end, "link:       ");
        p = pfs_bstr(p, end, d.link_up ? "UP" : "DOWN");
        p = pfs_bstr(p, end, " physr=0x");
        p = pfs_bhex(p, end, d.physr, 4);
        p = pfs_bstr(p, end, " bmsr=0x");
        p = pfs_bhex(p, end, d.bmsr, 4);
        p = pfs_bstr(p, end, " medium=0x");
        p = pfs_bhex(p, end, d.medium_rb, 4);
        p = pfs_bstr(p, end, d.link_reset_done ? " link_reset=yes" : " link_reset=no");
        p = pfs_bstr(p, end, " mdio_cc=");
        if (d.phy_cc == 0xFFu) p = pfs_bstr(p, end, "timeout");
        else                   p = pfs_bdec(p, end, d.phy_cc);
        p = pfs_bput(p, end, '\n');
        p = pfs_bstr(p, end, "mac regs:   rx_ctl=0x");
        p = pfs_bhex(p, end, d.rxctl_rb, 4);
        p = pfs_bstr(p, end, " plink=0x");
        p = pfs_bhex(p, end, d.plink_rb, 2);
        p = pfs_bstr(p, end, " genstat=0x");
        p = pfs_bhex(p, end, d.genstat_rb, 2);
        p = pfs_bstr(p, end, (d.genstat_rb & 0x04u) ? " (UA2)" : " (UA1+GPIO)");
        p = pfs_bstr(p, end, " bcd=0x");
        p = pfs_bhex(p, end, d.bcd_device, 4);
        p = pfs_bstr(p, end, (d.bcd_device >= 0x0200u) ? " (179A:FW_MODE forced)\n"
                                                    : "\n");
        p = pfs_bstr(p, end, "mac:        ");
        for (i = 0; i < 6; i++) {
            if (i) p = pfs_bput(p, end, ':');
            p = pfs_bhex(p, end, d.mac[i], 2);
        }
        p = pfs_bput(p, end, '\n');
        p = pfs_bstr(p, end, "netdev:     ");
        if (d.registered) {
            p = pfs_bstr(p, end, d.ifname);
            p = pfs_bstr(p, end, " (registered)\n");
        } else {
            p = pfs_bstr(p, end, "not registered\n");
        }
        p = pfs_bstr(p, end, "rx:         urbs=");
        p = pfs_bdec(p, end, d.rx_count);
        p = pfs_bstr(p, end, " frames=");
        p = pfs_bdec(p, end, d.rx_frames);
        p = pfs_bstr(p, end, " bytes=");
        p = pfs_bdec(p, end, d.rx_bytes);
        p = pfs_bput(p, end, '\n');
        p = pfs_bstr(p, end, "tx:         frames=");
        p = pfs_bdec(p, end, d.tx_count);
        p = pfs_bput(p, end, '\n');
        /* Interrupt endpoint = the authoritative link source on this UA2 chip
         * (MDIO is dead). link bit = intdata1 & (1<<16). */
        p = pfs_bstr(p, end, "int ep:     dci=");
        p = pfs_bdec(p, end, d.int_dci);
        p = pfs_bstr(p, end, d.int_armed ? " armed" : " NOT-armed");
        p = pfs_bstr(p, end, " reports=");
        p = pfs_bdec(p, end, d.int_count);
        p = pfs_bstr(p, end, " link=");
        p = pfs_bstr(p, end, d.link_up_intr ? "UP" : "down");
        p = pfs_bstr(p, end, " intdata1=0x");
        p = pfs_bhex(p, end, d.intdata1, 8);
        p = pfs_bstr(p, end, " intdata2=0x");
        p = pfs_bhex(p, end, d.intdata2, 8);
        p = pfs_bput(p, end, '\n');
        /* MDIO-free speed detection (MEDIUM signature-bit stick test). */
        p = pfs_bstr(p, end, "speed:      detected=");
        if (d.det_speed == 0u) {
            p = pfs_bstr(p, end, "NONE(no lock)");
        } else {
            p = pfs_bdec(p, end, d.det_speed);
            p = pfs_bput(p, end, 'M');
        }
        p = pfs_bstr(p, end, " gig_rb=0x");
        p = pfs_bhex(p, end, d.med_gig_rb, 4);
        p = pfs_bstr(p, end, " 100_rb=0x");
        p = pfs_bhex(p, end, d.med_100_rb, 4);
        p = pfs_bput(p, end, '\n');
        /* Endpoint assignment — confirm bulk-IN is armed on the right DCI
         * (the int EP being at dci=3 means an interrupt-first descriptor). */
        p = pfs_bstr(p, end, "endpoints:  bulk_in=0x");
        p = pfs_bhex(p, end, d.bulk_in_addr, 2);
        p = pfs_bstr(p, end, "(dci");
        p = pfs_bdec(p, end, d.bulk_in_dci);
        p = pfs_bstr(p, end, ") bulk_out=0x");
        p = pfs_bhex(p, end, d.bulk_out_addr, 2);
        p = pfs_bstr(p, end, "(dci");
        p = pfs_bdec(p, end, d.bulk_out_dci);
        p = pfs_bstr(p, end, ") int=0x");
        p = pfs_bhex(p, end, d.int_addr, 2);
        p = pfs_bstr(p, end, "(dci");
        p = pfs_bdec(p, end, d.int_dci);
        p = pfs_bstr(p, end, ") in_burst=");
        p = pfs_bdec(p, end, d.bulk_in_burst);
        p = pfs_bput(p, end, '\n');
    }

    /* --- xHCI host-controller section --- Aegis adopts ONE controller; a
     * USB-C port on a different one is never scanned. This shows the full
     * picture so we can tell which case we're in. */
    xhci_host_diag(&h);
    p = pfs_bstr(p, end, "\nxhci ctrls: ");
    p = pfs_bdec(p, end, h.total_controllers);
    p = pfs_bstr(p, end, " present, ");
    p = pfs_bdec(p, end, h.count);
    p = pfs_bstr(p, end, " scanned, adopted=");
    if (h.adopted_index < 0)
        p = pfs_bstr(p, end, "NONE");
    else
        p = pfs_bdec(p, end, (uint64_t)(h.adopted_index + 1));
    p = pfs_bput(p, end, '\n');
    for (i = 0; i < (int)h.count; i++) {
        p = pfs_bstr(p, end, "  #");
        p = pfs_bdec(p, end, (uint64_t)(i + 1));
        p = pfs_bstr(p, end, " ");
        p = pfs_bhex(p, end, h.ctrl[i].vendor, 4);
        p = pfs_bput(p, end, ':');
        p = pfs_bhex(p, end, h.ctrl[i].device, 4);
        p = pfs_bstr(p, end, "  ");
        p = pfs_bstr(p, end, h.ctrl[i].result == 1 ? "ADOPTED (had a connected port)"
                        : h.ctrl[i].result == 0 ? "empty (no device at boot)"
                        :                          "init failed");
        p = pfs_bput(p, end, '\n');
    }
    if (h.total_controllers > h.count)
        p = pfs_bstr(p, end, "  (remaining controllers not scanned — adopt stops at first)\n");
    if (h.adopted_index >= 0 && h.adopted_max_ports > 0) {
        uint32_t conn = 0, pn;
        for (pn = 1; pn <= h.adopted_max_ports; pn++)
            if (h.port[pn] & 0x1u) conn++;
        p = pfs_bstr(p, end, "adopted ports: ");
        p = pfs_bdec(p, end, conn);
        p = pfs_bstr(p, end, " of ");
        p = pfs_bdec(p, end, h.adopted_max_ports);
        p = pfs_bstr(p, end, " connected\n");
        for (pn = 1; pn <= h.adopted_max_ports; pn++) {
            static const char *stg[] = {
                "not-enumerated", "reset-timeout", "enable-slot-failed",
                "address-device-failed", "configure-ep-failed",
                "HID-ready", "handed-to-eth-probe"
            };
            uint8_t st;
            if (!(h.port[pn] & 0x1u)) continue;   /* only connected ports */
            p = pfs_bstr(p, end, "  port ");
            p = pfs_bdec(p, end, pn);
            p = pfs_bstr(p, end, ": speed=");
            p = pfs_bdec(p, end, (h.port[pn] >> 10) & 0xFu);
            p = pfs_bstr(p, end, h.is_usb3[pn] ? " usb3" : " usb2");
            st = h.enum_stage[pn];
            p = pfs_bstr(p, end, " enum=");
            p = pfs_bstr(p, end, st < 7u ? stg[st] : "?");
            /* show the command completion code + controller status for a failed stage */
            if (st == 3u || st == 4u) {   /* address-device / configure-ep failed */
                uint32_t us = h.enum_usbsts[pn];
                p = pfs_bstr(p, end, " cc=");
                if (h.enum_cc[pn] == 0xFFu)
                    p = pfs_bstr(p, end, "timeout");
                else
                    p = pfs_bdec(p, end, h.enum_cc[pn]);
                p = pfs_bstr(p, end, " usbsts=0x");
                p = pfs_bhex(p, end, us, 4);
                /* decode the fatal/halt bits: HCH(0) HSE(2) HCE(12) */
                if (us & (1u << 0)) p = pfs_bstr(p, end, "[HALTED]");
                if (us & (1u << 2)) p = pfs_bstr(p, end, "[HSE]");
                if (us & (1u << 12)) p = pfs_bstr(p, end, "[HCE]");
            }
            p = pfs_bstr(p, end, " portsc=0x");
            p = pfs_bhex(p, end, h.port[pn], 8);
            p = pfs_bput(p, end, '\n');
        }
    }
    p = pfs_bstr(p, end, "note: USB-eth SS MaxBurst + RX_CTL AP, safe 4K rxbuf. diag-rev=25\n");
#else
    p = pfs_bstr(p, end, "device:     n/a (no xHCI on this architecture)\n");
#endif
    return pfs_finish(buf, bufsz, p);
}

/* ── capability check ──────────────────────────────────────────────────── */

static int
procfs_check_access(uint32_t target_pid)
{
    aegis_task_t *cur = sched_current();
    if (!cur || !cur->is_user)
        return -1;
    aegis_process_t *caller = (aegis_process_t *)cur;
    if (target_pid == caller->pid)
        return 0; /* self always OK */
    return cap_check(caller->caps, CAP_TABLE_SIZE,
                     CAP_KIND_PROC_READ, CAP_RIGHTS_READ);
}

/* ── VFS ops for generated-content files ───────────────────────────────── */

static int
procfs_file_read(void *priv, void *buf, uint64_t off, uint64_t len)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)priv;
    if (off >= fp->len)
        return 0;
    uint64_t avail = fp->len - off;
    if (len > avail)
        len = avail;
    __builtin_memcpy(buf, fp->buf + off, (uint32_t)len);
    return (int)len;
}

/* fork()/dup() copy the fd slot verbatim, so two fds share one priv pointer.
 * Without a refcount the first close would free it under the surviving fd
 * (use-after-free + double-free on the second close). Bump on dup, free only
 * on last close. SEQ_CST atomics: fork/dup and close can run on different CPUs. */
static void
procfs_file_dup(void *priv)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)priv;
    if (fp) __atomic_fetch_add(&fp->refs, 1, __ATOMIC_SEQ_CST);
}

static void
procfs_file_close(void *priv)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)priv;
    if (!fp) return;
    if (__atomic_fetch_sub(&fp->refs, 1, __ATOMIC_SEQ_CST) > 1)
        return;  /* other fds still reference it */
    if (fp->buf)
        kva_free_pages(fp->buf, 1);
    kva_free_pages(fp, 1);
}

static int
procfs_file_stat(void *priv, k_stat_t *st)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev   = 5;
    st->st_ino   = 1;
    st->st_nlink = 1;
    st->st_mode  = S_IFREG | 0444;
    st->st_size  = (int64_t)fp->len;
    return 0;
}

static const vfs_ops_t s_procfs_file_ops = {
    .read    = procfs_file_read,
    .write   = 0,
    .close   = procfs_file_close,
    .readdir = 0,
    .dup     = procfs_file_dup,
    .stat    = procfs_file_stat,
    .poll    = 0,
};

/* ── /proc root node registry ──────────────────────────────────────────────
 * The single source of truth for the entries directly under /proc/. readdir,
 * procfs_open and procfs_stat all iterate this table instead of three
 * hand-maintained, drift-prone lists (an `index == N` ladder + a `pfs_streq`
 * chain + a `pfs_streq` OR-wall, each with its own PID-base offset). Adding a
 * /proc/<x> node is now one row here plus the gen_<x>() generator.
 *
 * `gen == NULL` marks a directory entry ("self"); files carry their generator.
 * dtype: 4 = DT_DIR, 8 = DT_REG. */
/* /proc/tasks — DIAG: one line per user task: "<pid> <name> st=<state>
 * sc=<last_syscall> wait=<waiting_for>".  state: 0=RUNNING 1=BLOCKED 2=ZOMBIE.
 * Shows what a hung/blocked process is stuck in (the syscall number it last
 * entered).  Walks the circular task list under sched_lock. */
static uint32_t
gen_tasks(char *buf, uint32_t bufsz)
{
    char *p = buf;
    char *end = pfs_end(buf, bufsz);
    aegis_task_t *cur = sched_current();
    if (!cur)
        return pfs_finish(buf, bufsz, p);

    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_task_t *t = cur;
    do {
        if (t->is_user) {
            aegis_process_t *proc = (aegis_process_t *)t;
            char *q = pfs_bdec(p, end, proc->pid);
            q = pfs_bput(q, end, ' ');
            q = pfs_bstr(q, end, pfs_basename(proc->exe_path));
            q = pfs_bstr(q, end, " st=");
            q = pfs_bdec(q, end, t->state);
            q = pfs_bstr(q, end, " sc=");
            q = pfs_bdec(q, end, t->last_syscall);
            q = pfs_bstr(q, end, " wait=");
            q = pfs_bdec(q, end, t->waiting_for);
            if (q == end)
                break;
            p = pfs_bput(q, end, '\n');
        }
        t = t->next;
    } while (t != cur && p != end);
    spin_unlock_irqrestore(&sched_lock, fl);
    return pfs_finish(buf, bufsz, p);
}

typedef struct {
    const char *name;
    uint8_t     dtype;
    uint16_t    mode;
    uint32_t  (*gen)(char *buf, uint32_t bufsz);
    /* Capability required to open this node, or CAP_KIND_NULL for the
     * genuinely public ones (meminfo, uptime, ...). Nodes that dump
     * whole-system or kernel-internal state — every task's identity and
     * backtrace, the kernel log, the trace ring — carry the same authority as
     * reading another process's /proc entry, so they gate on PROC_READ. */
    uint32_t    cap;
} procfs_root_node_t;

/* /proc/stackshot — reading it triggers a full stackshot (all tasks +
 * backtraces) to the kernel log / serial.  The read returns a short ack; the
 * dump itself goes to serial (too big and multi-line for a procfs buffer, and
 * the point is to capture it on the console of a possibly-wedged system). */
static uint32_t
gen_stackshot(char *buf, uint32_t bufsz)
{
    dump_all_tasks("/proc/stackshot", 1 /* blocking — see stackshot.h */);
    return pfs_line(buf, bufsz, "stackshot written to kernel log (see serial / dmesg)");
}

/* /proc/trace — reading it dumps the lockless trace ring (kbd inject/consume
 * tracepoints, by CPU) to the kernel log / serial. */
static uint32_t
gen_trace(char *buf, uint32_t bufsz)
{
    trace_dump("/proc/trace");
    return pfs_line(buf, bufsz, "trace ring written to kernel log (see serial / dmesg)");
}

static const procfs_root_node_t s_proc_root[] = {
    { "self",    4, S_IFDIR | 0555, (void *)0,     CAP_KIND_NULL },
    { "display", 8, S_IFREG | 0444, gen_display,   CAP_KIND_NULL },
    { "meminfo", 8, S_IFREG | 0444, gen_meminfo,   CAP_KIND_NULL },
    { "version", 8, S_IFREG | 0444, gen_version,   CAP_KIND_NULL },
#ifdef AEGIS_DEVELOPMENT
    { "development",    8, S_IFREG | 0444, gen_development,    CAP_KIND_NULL },
    { "kernel-profile", 8, S_IFREG | 0440, gen_kernel_profile, CAP_KIND_KFM },
#endif
    { "cmdline", 8, S_IFREG | 0444, gen_kcmdline,  CAP_KIND_NULL },
    { "scheduler", 8, S_IFREG | 0444, gen_scheduler, CAP_KIND_NULL },
    { "kbdstat", 8, S_IFREG | 0444, gen_kbdstat,   CAP_KIND_NULL },
    { "dmesg",   8, S_IFREG | 0440, gen_dmesg,     CAP_KIND_PROC_READ },
    { "mounts",  8, S_IFREG | 0444, gen_mounts,    CAP_KIND_NULL },
    { "volumes",  8, S_IFREG | 0444, gen_volumes,   CAP_KIND_NULL },
    { "usbnet",  8, S_IFREG | 0444, gen_usbnet,    CAP_KIND_NULL },
#ifdef __x86_64__
    { "usb-events", 8, S_IFREG | 0444, gen_usb_events, CAP_KIND_NULL },
#endif
    { "uptime",  8, S_IFREG | 0444, gen_uptime,    CAP_KIND_NULL },
    { "cpuinfo", 8, S_IFREG | 0444, gen_cpuinfo,   CAP_KIND_NULL },
    { "smart",   8, S_IFREG | 0444, gen_smart,     CAP_KIND_NULL },
    { "hda",     8, S_IFREG | 0444, gen_hda,       CAP_KIND_NULL },
    { "tasks",   8, S_IFREG | 0440, gen_tasks,     CAP_KIND_PROC_READ },
    /* stackshot/trace/dmesg: whole-system state and kernel addresses, and
     * stackshot's dump holds sched_lock across kilobytes of serial output.
     * Ungated these were an unprivileged system-wide freeze plus a kernel
     * address leak — PROC_READ, same authority as reading another task. */
    { "stackshot", 8, S_IFREG | 0440, gen_stackshot, CAP_KIND_PROC_READ },
    { "trace",   8, S_IFREG | 0440, gen_trace,     CAP_KIND_PROC_READ },
#ifdef CONFIG_NVIDIA
    { "nvidia",  8, S_IFREG | 0444, gen_nvidia,    CAP_KIND_NULL },
#endif
};
#define PROCFS_NROOT (sizeof(s_proc_root) / sizeof(s_proc_root[0]))

/* ── VFS ops for directory listings ────────────────────────────────────── */

static int
procfs_dir_readdir(void *priv, uint64_t index, char *name_out, uint8_t *type_out)
{
    procfs_dir_priv_t *dp = (procfs_dir_priv_t *)priv;
    char *end = pfs_end(name_out, 256); /* vfs_ops_t.readdir contract */

    if (dp->is_fd) {
        /* /proc/[pid]/fd/ — enumerate open fds */
        /* Whole enumeration under sched_lock: the PCB and its fd_table have
         * no refcount here, so a pointer taken and then used after the lock
         * dropped would read a page the reaper had already freed. The loop is
         * bounded by PROC_MAX_FDS and does no I/O, so holding the lock across
         * it is cheap. */
        irqflags_t pfl = spin_lock_irqsave(&sched_lock);
        aegis_process_t *proc = proc_find_by_pid_locked(dp->pid);
        if (!proc || !proc->fd_table) {
            spin_unlock_irqrestore(&sched_lock, pfl);
            return -1;
        }
        uint64_t found = 0;
        uint32_t i;
        int      hit = -1;
        for (i = 0; i < PROC_MAX_FDS; i++) {
            if (!proc->fd_table->fds[i].ops)
                continue;
            if (found == index) { hit = (int)i; break; }
            found++;
        }
        spin_unlock_irqrestore(&sched_lock, pfl);
        if (hit < 0)
            return -1;
        {   /* write decimal fd number into name_out */
            char *p = pfs_bdec(name_out, end, (uint64_t)hit);
            *p = '\0';
            *type_out = 8; /* DT_REG */
        }
        return 0;
    }

    if (dp->pid != 0) {
        /* /proc/[pid]/ — fixed entries */
        static const char *entries[] = {
            "maps", "status", "stat", "exe", "cmdline", "fd"
        };
        static const uint8_t types[] = {
            8, 8, 8, 8, 8, 4  /* DT_REG=8, DT_DIR=4 */
        };
        if (index < 6) {
            char *p = pfs_bstr(name_out, end, entries[index]);
            *p = '\0';
            *type_out = types[index];
            return 0;
        }
        return -1;
    }

    /* /proc/ root — fixed nodes from the registry, then live PIDs. */
    if (index < PROCFS_NROOT) {
        char *p = pfs_bstr(name_out, end, s_proc_root[index].name);
        *p = '\0';
        *type_out = s_proc_root[index].dtype;
        return 0;
    }

    /* Enumerate user processes from circular task list.
     * Walk under sched_lock — sched_add (fork/clone/spawn) and the
     * sys_waitpid zombie unlink mutate the chain concurrently on SMP. */
    uint64_t pidx = index - PROCFS_NROOT;
    aegis_task_t *cur = sched_current();
    if (!cur)
        return -1;
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_task_t *t = cur;
    uint64_t found = 0;
    do {
        if (t->is_user && procfs_check_access(((aegis_process_t *)t)->pid) == 0) {
            if (found == pidx) {
                aegis_process_t *proc = (aegis_process_t *)t;
                char *p = pfs_bdec(name_out, end, proc->pid);
                *p = '\0';
                *type_out = 4; /* DT_DIR */
                spin_unlock_irqrestore(&sched_lock, fl);
                return 0;
            }
            found++;
        }
        t = t->next;
    } while (t != cur);
    spin_unlock_irqrestore(&sched_lock, fl);

    return -1;
}

/* Same fork/dup-sharing hazard as procfs_file_dup/close above. */
static void
procfs_dir_dup(void *priv)
{
    procfs_dir_priv_t *dp = (procfs_dir_priv_t *)priv;
    if (dp) __atomic_fetch_add(&dp->refs, 1, __ATOMIC_SEQ_CST);
}

static void
procfs_dir_close(void *priv)
{
    procfs_dir_priv_t *dp = (procfs_dir_priv_t *)priv;
    if (!dp) return;
    if (__atomic_fetch_sub(&dp->refs, 1, __ATOMIC_SEQ_CST) > 1)
        return;  /* other fds still reference it */
    kva_free_pages(dp, 1);
}

static int
procfs_dir_stat(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev   = 5;
    st->st_ino   = 1;
    st->st_nlink = 2;
    st->st_mode  = S_IFDIR | 0555;
    return 0;
}

static const vfs_ops_t s_procfs_dir_ops = {
    .read    = 0,
    .write   = 0,
    .close   = procfs_dir_close,
    .readdir = procfs_dir_readdir,
    .dup     = procfs_dir_dup,
    .stat    = procfs_dir_stat,
    .poll    = 0,
};

/* ── path helpers ──────────────────────────────────────────────────────── */

/* Parse a decimal PID from path; advance *pp past the digits.
 * Returns 0 if no digits found. */
static uint32_t
pfs_parse_pid(const char **pp)
{
    const char *s = *pp;
    uint32_t pid = 0;
    while (*s >= '0' && *s <= '9') {
        /* Saturate rather than wrap. `pid * 10 + d` in uint32 meant
         * /proc/4294967297/... aliased to pid 1 — harmless today because
         * procfs_check_access still gates non-self targets, but a pid that
         * silently becomes a *different* pid is not a property to rely on.
         * 0 is never a valid pid, so callers already reject it. (audit L8) */
        if (pid > (0xFFFFFFFFu - (uint32_t)(*s - '0')) / 10u) {
            *pp = s;
            return 0;
        }
        pid = pid * 10 + (uint32_t)(*s - '0');
        s++;
    }
    *pp = s;
    return pid;
}

/* Open a generated-content file into *out.
 * Allocates a kva page for the buffer, calls the generator, sets up the fd. */
static int
procfs_open_file(uint32_t (*gen)(char *, uint32_t, aegis_process_t *),
                 uint32_t pid, vfs_file_t *out)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)kva_alloc_pages(1);
    char *buf = (char *)kva_alloc_pages(1);
    if (!fp || !buf) {
        if (fp) kva_free_pages(fp, 1);
        if (buf) kva_free_pages(buf, 1);
        return -ENOMEM;
    }
    fp->buf = buf;
    /* Resolve the PCB and run the generator inside ONE sched_lock hold. PCBs
     * carry no refcount, so a pointer resolved by the caller and passed in here
     * could already have been freed by sys_waitpid's reaper — every gen_*
     * dereferences it. The generators only format from PCB fields (no user
     * memory, no I/O, no allocation — the buffers above are allocated first,
     * deliberately outside the lock), so holding it across the call is safe.
     * kva_alloc_pages must NOT run under sched_lock: it can trigger a cross-CPU
     * TLB shootdown that spins for CPUs which cannot ack while blocked on this
     * very lock. */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_process_t *proc = proc_find_by_pid_locked(pid);
    if (!proc) {
        spin_unlock_irqrestore(&sched_lock, fl);
        kva_free_pages(buf, 1);
        kva_free_pages(fp, 1);
        return -ENOENT;
    }
    fp->len = gen(buf, PAGE_SIZE, proc);
    spin_unlock_irqrestore(&sched_lock, fl);
    fp->refs = 1;

    out->ops    = &s_procfs_file_ops;
    out->priv   = (void *)fp;
    out->offset = 0;
    out->size   = (uint64_t)fp->len;
    out->flags  = 0;
    out->kflags = 0;
    return 0;
}

/* Open a global file (meminfo, version) — generator takes no proc arg. */
static int
procfs_open_global(uint32_t (*gen)(char *, uint32_t), vfs_file_t *out)
{
    procfs_file_priv_t *fp = (procfs_file_priv_t *)kva_alloc_pages(1);
    char *buf = (char *)kva_alloc_pages(1);
    if (!fp || !buf) {
        if (fp) kva_free_pages(fp, 1);
        if (buf) kva_free_pages(buf, 1);
        return -ENOMEM;
    }
    fp->buf = buf;
    fp->len = gen(buf, PAGE_SIZE);
    fp->refs = 1;

    out->ops    = &s_procfs_file_ops;
    out->priv   = (void *)fp;
    out->offset = 0;
    out->size   = (uint64_t)fp->len;
    out->flags  = 0;
    out->kflags = 0;
    return 0;
}

/* Open a directory fd with a procfs_dir_priv_t. */
static int
procfs_open_dir(uint32_t pid, uint8_t is_fd, vfs_file_t *out)
{
    procfs_dir_priv_t *dp = (procfs_dir_priv_t *)kva_alloc_pages(1);
    if (!dp)
        return -ENOMEM;
    dp->pid   = pid;
    dp->is_fd = is_fd;
    dp->_pad[0] = 0;
    dp->_pad[1] = 0;
    dp->_pad[2] = 0;
    dp->refs  = 1;

    out->ops    = &s_procfs_dir_ops;
    out->priv   = (void *)dp;
    out->offset = 0;
    out->size   = 0;
    out->flags  = 0;
    out->kflags = 0;
    return 0;
}

/* Dispatch a per-pid subpath. path points AFTER the pid digits (e.g. "/maps" or ""). */
static int
procfs_open_pid(uint32_t pid, const char *path, vfs_file_t *out)
{
    int rc = procfs_check_access(pid);
    if (rc != 0)
        return -(int)ENOCAP;

    /* Existence check only — the PCB is never dereferenced here, so do not
     * hold a pointer to it past the lock. */
    if (!proc_pid_exists(pid))
        return -ENOENT;

    /* /proc/<pid> or /proc/<pid>/ → directory */
    if (path[0] == '\0' || (path[0] == '/' && path[1] == '\0'))
        return procfs_open_dir(pid, 0, out);

    /* Skip leading slash */
    if (path[0] == '/')
        path++;

    if (pfs_streq(path, "maps"))
        return procfs_open_file(gen_maps, pid, out);
    if (pfs_streq(path, "status"))
        return procfs_open_file(gen_status, pid, out);
    if (pfs_streq(path, "stat"))
        return procfs_open_file(gen_stat, pid, out);
    if (pfs_streq(path, "exe"))
        return procfs_open_file(gen_exe, pid, out);
    if (pfs_streq(path, "cmdline"))
        return procfs_open_file(gen_cmdline, pid, out);
    if (pfs_streq(path, "fd") || pfs_streq(path, "fd/"))
        return procfs_open_dir(pid, 1, out);

    return -ENOENT;
}

/* ── public API ────────────────────────────────────────────────────────── */

void
procfs_init(void)
{
    /* No-op — procfs is a VFS backend, not a hardware subsystem. */
}

/*
 * procfs_open — open a /proc path.
 * path is relative to /proc/ (prefix stripped by vfs_open).
 * e.g. "self/maps", "meminfo", "1/status", "" (root dir).
 */
int
procfs_open(const char *path, int flags, vfs_file_t *out)
{
    (void)flags;

    /* Root /proc/ directory */
    if (path[0] == '\0' || (path[0] == '/' && path[1] == '\0'))
        return procfs_open_dir(0, 0, out);

    /* Skip leading slash if present */
    if (path[0] == '/')
        path++;

    /* Global files (registry-driven; "self" has gen==NULL, handled below). */
    for (uint32_t i = 0; i < PROCFS_NROOT; i++) {
        if (s_proc_root[i].gen && pfs_streq(path, s_proc_root[i].name)) {
            if (s_proc_root[i].cap != CAP_KIND_NULL) {
                aegis_task_t *cur = sched_current();
                if (!cur || !cur->is_user)
                    return -EPERM;
                aegis_process_t *caller = (aegis_process_t *)cur;
                if (cap_check(caller->caps, CAP_TABLE_SIZE,
                              s_proc_root[i].cap, CAP_RIGHTS_READ) != 0)
                    return -EPERM;
            }
            return procfs_open_global(s_proc_root[i].gen, out);
        }
    }

    /* /proc/self/... → resolve to current pid */
    if (path[0] == 's' && path[1] == 'e' && path[2] == 'l' && path[3] == 'f') {
        aegis_task_t *cur = sched_current();
        if (!cur || !cur->is_user)
            return -ENOENT;
        aegis_process_t *caller = (aegis_process_t *)cur;
        return procfs_open_pid(caller->pid, path + 4, out);
    }

    /* /proc/<pid>/... */
    if (path[0] >= '0' && path[0] <= '9') {
        const char *p = path;
        uint32_t pid = pfs_parse_pid(&p);
        if (pid == 0)
            return -ENOENT;
        return procfs_open_pid(pid, p, out);
    }

    return -ENOENT;
}

/*
 * procfs_stat — stat a /proc path.
 * path is the full path including "/proc" prefix.
 */
int
procfs_stat(const char *path, k_stat_t *out)
{
    if (!path || !out)
        return -ENOENT;

    __builtin_memset(out, 0, sizeof(*out));

    /* /proc itself */
    if (pfs_streq(path, "/proc") || pfs_streq(path, "/proc/")) {
        out->st_dev   = 5;
        out->st_ino   = 1;
        out->st_nlink = 2;
        out->st_mode  = S_IFDIR | 0555;
        return 0;
    }

    /* Strip /proc/ prefix */
    const char *rel = path + 5; /* past "/proc" */
    if (*rel == '/')
        rel++;

    /* Use the same root entries as readdir and open, including "self". */
    for (uint32_t i = 0; i < PROCFS_NROOT; i++) {
        if (pfs_streq(rel, s_proc_root[i].name)) {
            /* Same gate open() applies, so stat cannot describe a node the
             * caller may not open (stackshot/trace/dmesg). */
            if (s_proc_root[i].cap != CAP_KIND_NULL) {
                aegis_task_t *cur = sched_current();
                if (!cur || !cur->is_user)
                    return -ENOENT;
                aegis_process_t *caller = (aegis_process_t *)cur;
                if (cap_check(caller->caps, CAP_TABLE_SIZE,
                              s_proc_root[i].cap, CAP_RIGHTS_READ) != 0)
                    return -ENOENT;
            }
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = (s_proc_root[i].dtype == 4) ? 2 : 1;
            out->st_mode  = s_proc_root[i].mode;
            return 0;
        }
    }

    /* /proc/self/ (trailing slash) → directory */
    if (pfs_streq(rel, "self/")) {
        out->st_dev   = 5;
        out->st_ino   = 1;
        out->st_nlink = 2;
        out->st_mode  = S_IFDIR | 0555;
        return 0;
    }

    /* /proc/self/<file> */
    if (rel[0] == 's' && rel[1] == 'e' && rel[2] == 'l' && rel[3] == 'f' && rel[4] == '/') {
        const char *sub = rel + 5;
        if (pfs_streq(sub, "fd") || pfs_streq(sub, "fd/")) {
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = 2;
            out->st_mode  = S_IFDIR | 0555;
            return 0;
        }
        if (pfs_streq(sub, "maps") || pfs_streq(sub, "status") ||
            pfs_streq(sub, "stat") || pfs_streq(sub, "exe") ||
            pfs_streq(sub, "cmdline")) {
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = 1;
            out->st_mode  = S_IFREG | 0444;
            return 0;
        }
        return -ENOENT;
    }

    /* /proc/<pid> or /proc/<pid>/<file> */
    if (rel[0] >= '0' && rel[0] <= '9') {
        const char *p = rel;
        uint32_t pid = pfs_parse_pid(&p);
        if (pid == 0)
            return -ENOENT;

        /* Gate on the same capability open() requires. stat() skipped this
         * entirely, so a process without PROC_READ could still probe which
         * pids exist (and the sizes of their /proc files) by stat'ing them.
         * ENOENT, not EPERM — the point is not to answer the question.
         * (audit L1) */
        if (procfs_check_access(pid) != 0)
            return -ENOENT;

        /* Check process exists (pointer deliberately not kept — see
         * proc_find_by_pid_locked). */
        if (!proc_pid_exists(pid))
            return -ENOENT;

        /* /proc/<pid> → directory */
        if (*p == '\0' || (*p == '/' && *(p + 1) == '\0')) {
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = 2;
            out->st_mode  = S_IFDIR | 0555;
            return 0;
        }

        if (*p == '/')
            p++;

        if (pfs_streq(p, "fd") || pfs_streq(p, "fd/")) {
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = 2;
            out->st_mode  = S_IFDIR | 0555;
            return 0;
        }
        if (pfs_streq(p, "maps") || pfs_streq(p, "status") ||
            pfs_streq(p, "stat") || pfs_streq(p, "exe") ||
            pfs_streq(p, "cmdline")) {
            out->st_dev   = 5;
            out->st_ino   = 1;
            out->st_nlink = 1;
            out->st_mode  = S_IFREG | 0444;
            return 0;
        }
        return -ENOENT;
    }

    return -ENOENT;
}
