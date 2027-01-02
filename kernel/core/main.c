/*
 * kernel/core/main.c — x86-64 kernel entry point.
 *
 * Arch isolation note (2026-04-12): This file is the x86-64 kernel
 * main. It pulls in x86-only subsystems (ACPI, LAPIC, IOAPIC, PCIe,
 * NVMe, xHCI, i8042) and is NOT built by the ARM64 Makefile
 * (kernel/arch/arm64/Makefile). The ARM64 port has its own entry
 * point at kernel/arch/arm64/main.c. Do not add arch-agnostic
 * initialization here — put it in a shared helper that both entries
 * can call, or guard it with #ifdef __x86_64__.
 */
#ifndef __x86_64__
#error "kernel/core/main.c is x86-64 only; arm64 uses kernel/arch/arm64/main.c"
#endif

#include "arch.h"
#include "cmdline.h"
#include "development.h"
#include "early_trap.h"
#include "fs_ops.h"
#include "printk.h"
#include "trace.h"
#include "poll.h"
#include "cap.h"
#include "pmm.h"
#include "vmm.h"
#include "kva.h"
#include "kasan.h"
#include "ubsan.h"
#include "sched.h"
#include "proc.h"
#include "vfs.h"
#include "console.h"
#include "acpi.h"
#include "smp.h"
#include "lapic.h"
#include "ioapic.h"
#include "pcie.h"
#include "nvme.h"
#include "ahci.h"
#include "pvscsi.h"
#include "hyperv.h"
#include "hv_kbd.h"
#include "hv_timesync.h"
#include "hv_mouse.h"
#include "hv_heartbeat.h"
#include "hv_shutdown.h"
#include "hv_kvp.h"
#include "vmbus.h"
#include "ext2.h"
#include "gpt.h"
#include "xhci.h"
#ifdef CONFIG_USB_DEBUG
#include "usb_debug.h"
#endif
#include "ps2_mouse.h"
#include "virtio_net.h"
#include "virtio_gpu.h"
#ifdef CONFIG_NVIDIA
#include "nvidia/nvidia.h"
#endif
#include "rtl8169.h"
#include "rtl8139.h"
#include "e1000.h"
#include "vmxnet3.h"
#include "iwl_ax200.h"
#include "hda.h"
#include "pvpanic.h"
#include "fb.h"
#include "ramdisk.h"
#include "ip.h"
#include "blkdev.h"
#include "cryptroot.h"
#include "random.h"
#include "bootinfo.h"
#include <stdint.h>

void poll_test(void);

static int mount_disk_root(const char *devname)
{
    const char *root = cryptroot_open(devname);
    return root ? g_rootfs->mount(root) : -1;
}

/*
 * kernel_main — top-level kernel entry point.
 *
 * Called from boot.asm after long mode is established and the stack
 * is set up at boot_stack_top (higher-half virtual address).
 *
 * Arguments (System V AMD64 ABI, set in boot.asm):
 *   mb_magic — multiboot2 magic (0x36D76289)
 *   mb_info  — physical address of multiboot2 info struct
 */

/* Task 0: idle — enables interrupts and halts until next tick.
 * Never exits. Shutdown is triggered by sched_exit when the last user
 * process calls sys_exit.
 * Registered via sched_spawn_idle: NOT a run-queue member — the scheduler
 * selects it only when nothing else is runnable, so it no longer burns a
 * round-robin slice.  The BSP's LAPIC preemption timer is armed in
 * kernel_main before sched_start (not here), so preemption does not
 * depend on idle ever being scheduled. */
static void
task_idle(void)
{
    arch_enable_irq();
    /* Use sti;hlt;cli (arch_wait_for_irq) — NOT a bare hlt. The idle task can
     * be re-entered via ctx_switch with interrupts already disabled (e.g. it was
     * preempted mid-interrupt, saving IF=0; or a long IRQs-off kernel section
     * like a large COW fork hands off to it). A bare hlt with IF=0 halts the CPU
     * forever (no interrupt can wake it). sti;hlt;cli enables IRQs for each halt
     * so idle is always wakeable, matching the AP idle loop in smp.c. */
    for (;;)
        arch_wait_for_irq();
}

void kernel_main(uint32_t mb_magic, void *mb_info);

/* kernel_main_limine — Limine boot protocol continuation (see
 * kernel/core/limine.c). Runs on the kernel's own boot stack with the
 * bootloader's page tables still live. Adopt the ingested bootinfo into
 * arch_mm's statics, then run the ordinary kernel_main with no mb2 info —
 * arch_mm_init(NULL) knows the ingest already happened. */
void
kernel_main_limine(const aegis_bootinfo_t *bi)
{
    arch_mm_ingest(bi);
    kernel_main(0, NULL);
}

/* Boot phase profiler: record raw TSC at each milestone; converted to ms and
 * dumped once the TSC is calibrated (see the [BOOTPROF] table near the end). */
#define BOOT_NPHASE 24
static struct {
    const char *name;
    uint64_t tsc;
#ifdef AEGIS_DEVELOPMENT
    uint64_t free_pages;
#endif
} s_bph[BOOT_NPHASE];
static int s_bph_n;
static int g_bootprof;   /* `bootprof` cmdline → print the per-phase [BOOTPROF] table */
static void
bph(const char *name)
{
#if defined(CONFIG_USB_DEBUG) && !defined(CONFIG_USB_DEBUG_FTDI)
    /* Before interrupts, give the native link a chance to send the
     * previous driver's messages even if the next driver hangs. */
    usb_debug_drain(2);
#endif
    if (s_bph_n < BOOT_NPHASE) {
        s_bph[s_bph_n].name = name;
        s_bph[s_bph_n].tsc  = arch_get_cycles();
#ifdef AEGIS_DEVELOPMENT
        if (s_bph_n) s_bph[s_bph_n].free_pages = pmm_free_pages();
#endif
        s_bph_n++;
    }
}

#ifdef AEGIS_DEVELOPMENT
int
development_phase(unsigned index, struct boot_phase *out)
{
    if (index == 0 || index >= (unsigned)s_bph_n) return 0;
    out->name = s_bph[index].name;
    out->ticks = s_bph[index].tsc - s_bph[index - 1].tsc;
    out->free_pages = s_bph[index].free_pages;
    return 1;
}
#endif

void
kernel_main(uint32_t mb_magic, void *mb_info)
{
    /* PVH direct boot (microVM): the entry forwarded hvm_start_info's magic +
     * pointer. Translate it into arch_mm's statics via the shared ingest path,
     * then clear mb_info so arch_mm_init() below takes its already-ingested
     * branch (same as the Limine path). */
    if (mb_magic == PVH_BOOT_MAGIC) {
        pvh_boot_ingest(mb_info);
        mb_info = NULL;
    }

    /* Boot stopwatch: raw TSC at kernel entry, converted to ms once the TSC is
     * calibrated and reported just before init is spawned. A permanent baseline
     * for boot-speed work — see the [BOOT] line below. */
    uint64_t boot_tsc0 = arch_get_cycles();
    bph("(entry)");

    arch_init();            /* serial_init + vga_init                        */
    /* From here until idt_init() there is no IDT, so any fault would be a
     * triple fault with no output — exactly how the ubuntu-26.04 regression
     * presented. Install the reporting IDT as soon as the serial port is up,
     * and name each stage below so a report says which step was running. */
    early_trap_init();
    early_trap_stage("arch_pat_init");
    arch_pat_init();        /* PAT MSR: PA1=WC for framebuffer mapping       */
    early_trap_stage("arch_mm_init");
    arch_mm_init(mb_info);  /* parse multiboot2 memory map + cmdline         */
    /* Identify the actual handoff, independently of the boot entry name. */
    printk("[BOOT] protocol: %s\n", g_boot_limine ? "Limine" :
           mb_magic == PVH_BOOT_MAGIC ? "PVH" :
           mb_magic == 0x36d76289u ? "Multiboot2" : "unknown");
    const char *cmdline = arch_get_cmdline();
    /* Text mode always keeps the console visible, even with quiet. */
    int text_mode = cmdline_has(cmdline, "boot=text");
    int sunrise = !text_mode && cmdline_has(cmdline, "quiet") &&
                  cmdline_has(cmdline, "splash=sunrise");
    if (!text_mode && cmdline_has(cmdline, "quiet"))
        printk_set_quiet(1);

    /* AP scheduling, COW fork and demand-paged file mappings default on. */
    if (cmdline_has(cmdline, "nosmp_sched"))
        g_ap_sched_enabled = 0;
    if (cmdline_has(cmdline, "nocow"))
        g_cow_fork = 0;
    if (cmdline_has(cmdline, "nolazyfile"))
        g_lazyfile = 0;

    /* Opt-in diagnostics must leave normal boot output unchanged. */
    if (cmdline_has(cmdline, "proc_trace"))
        g_proc_trace = 1;       /* [PROC] fork/exec/exit events */
    if (cmdline_has(cmdline, "perfbench_mm"))
        g_perfbench_mm = 1;     /* [PERFMM] fork address-space duplication cycles */
    if (cmdline_has(cmdline, "bootprof"))
        g_bootprof = 1;         /* [BOOTPROF] per-phase timings */
    if (cmdline_has(cmdline, "hwwatch"))
        g_hwwatch = 1;          /* trap writes to g_percpu[].self */
    if (cmdline_has(cmdline, "pmm_debug"))
        pmm_set_debug(1);       /* double-free sentinel */
    if (cmdline_has(cmdline, "pmm_acct"))
        pmm_set_acct(1);        /* page ref/unref ledger */

    if (cmdline && *cmdline)
        printk("[CMDLINE] OK: %s\n", cmdline);
    else
        printk("[CMDLINE] OK: (none)\n");
    early_trap_stage("pmm_init");
    pmm_init();             /* bitmap allocator — [PMM] OK                   */
    early_trap_stage("vmm_init");
    vmm_init();             /* page tables, higher-half map — [VMM] OK       */
    early_trap_stage("kva_init");
    kva_init();             /* kernel virtual allocator — [KVA] OK           */
    kasan_init();           /* [KASAN] OK (KASAN=1 build only; else no-op)    */
#ifdef KASAN
    /* `kasantest` cmdline token: prove the instrumentation catches an OOB. */
    if (cmdline_has(cmdline, "kasantest")) {
        extern void kasan_selftest(void);
        kasan_selftest();
    }
#endif
    ubsan_init();           /* [UBSAN] OK (UBSAN=1 build only; else no-op)    */
#ifdef UBSAN
    /* `ubsantest` cmdline token: prove the instrumentation catches UB. */
    if (cmdline_has(cmdline, "ubsantest")) {
        extern void ubsan_selftest(void);
        ubsan_selftest();
    }
#endif
    bph("mem");
    /* Swap the 4GB bootstrap bitmap for a full RAM-sized one now that KVA is
     * up (needs no identity map — it's higher-half). After this, all of RAM
     * is usable; before it, only the first 4GB. No-op on a <=4GB machine. */
    pmm_init_late();        /* full bitmap — [PMM] OK (only if >4GB)          */
    /* Bootstrap page tables are now placed (below 1GB via the identity map).
     * From here, prefer high (>=4GB) RAM for general allocations so the low
     * pool stays available for device DMA. No-op on a <=4GB machine. */
    pmm_set_alloc_high_pref(1);
    arch_set_master_pml4(vmm_get_master_pml4()); /* store master PML4 for ISR/SYSCALL */
    fb_init(sunrise);       /* replace firmware output in one blit          */
    bph("fb");
    if (!text_mode && !sunrise)
        fb_boot_splash();   /* draw logo immediately (graphical boot only)   */
    cap_init();             /* capability stub — [CAP] OK                    */
    smp_percpu_init_bsp();  /* per-CPU data — [SMP] OK                       */
    idt_init();             /* 48 interrupt gates — [IDT] OK                 */
    /* The real IDT is in place, so the early-trap window is closed. Report how
     * deep the boot stack actually went: it grows down into the bootstrap page
     * tables, and an overflow there corrupts a live page table and triple-faults
     * somewhere unrelated. This turns an invisible limit into a number. */
    printk("[STACK] boot stack high-water: %lu of 65536 bytes\n",
           (unsigned long)boot_stack_used());
    pic_init();             /* remap 8259A — [PIC] OK                        */
    pit_init();             /* 100 Hz timer — [PIT] OK                       */
    /* The local APIC comes from the BSP's APIC_BASE MSR. Its masked
     * countdown can run during input, CPU, ACPI and PCI setup. */
    lapic_init();
    poll_sources_init();    /* register per-tick device pollers (silent)     */
    if (sunrise && fb_available)
        poll_source_register(fb_sunrise_poll, POLL_PRIO_CONSOLE, "sunrise");
    kbd_init();             /* PS/2 keyboard — [KBD] OK                      */
    ps2_mouse_init();       /* PS/2 mouse — [MOUSE] OK                       */
    arch_gdt_init();        /* ring-3 GDT + TSS descriptors — [GDT] OK       */
    arch_tss_init();        /* TSS RSP0 for ring-3 → ring-0 transitions      */
    arch_syscall_init();    /* enable SYSCALL/SYSRET MSRs — [SYSCALL] OK     */
    arch_smap_init();       /* SMAP detect + enable — [SMAP] OK/WARN         */
    arch_smep_init();       /* SMEP detect + enable — [SMEP] OK/WARN         */
    arch_sse_init();        /* enable SSE for user mode (CR0/CR4 bits)       */
    random_init();          /* ChaCha20 CSPRNG — [RNG] OK                    */
    bph("cpu+io");

    /* Map boot modules into KVA as RAM blkdevs */
    {
        uint64_t mod_phys = 0,  mod_size = 0;
        uint64_t mod2_phys = 0, mod2_size = 0;
        uint64_t mod3_phys = 0, mod3_size = 0;
        arch_get_module(&mod_phys, &mod_size);
        int packed = ramdisk_try_packed(0, mod_phys, mod_size);
        if (!packed)
            ramdisk_init(mod_phys, mod_size);
        /* Never fall through to an installed system on a failed live boot. */
        if (packed < 0 || (mod_size && !blkdev_get("ramdisk0")))
            panic_halt("[BOOT] could not load supplied root filesystem");
        arch_get_module2(&mod2_phys, &mod2_size);
        int packed2 = ramdisk_try_packed(1, mod2_phys, mod2_size);
        if (packed2 < 0)
            panic_halt("[BOOT] could not load second packed disk");
        if (!packed2)
            ramdisk_init2(mod2_phys, mod2_size);
        arch_get_module3(&mod3_phys, &mod3_size);
        ramdisk_init_fw(mod3_phys, mod3_size); /* module2 = iwlwifi firmware blob */

        /* Raw disks and firmware were copied. Packed disks still own their
         * original frames, including blocks shared by both snapshots. */
        if ((!packed && mod_size) || (!packed2 && mod2_size) || mod3_size) {
            if (!packed) pmm_unreserve_region(mod_phys, mod_size);
            if (!packed2) pmm_unreserve_region(mod2_phys, mod2_size);
            pmm_unreserve_region(mod3_phys, mod3_size);
            printk("[PMM] OK: module pages reclaimed\n");
        }
    }

    vfs_init();
    console_init();         /* register stdout device (silent)               */
    /* `mounttest` cmdline: exercise the mount table + VFS routing end to end. */
    if (cmdline_has(cmdline, "mounttest")) {
        extern void mount_selftest(void);
        mount_selftest();
    }
#ifdef CONFIG_NET
    /* `socktest` cmdline: prove the lazy UDP-ring alloc/free contract. */
    if (cmdline_has(cmdline, "socktest")) {
        extern void sock_selftest(void);
        sock_selftest();
    }
#endif
    bph("fs-base");
    acpi_init();            /* parse MCFG+MADT — [ACPI] OK                   */
    bph("acpi");
    fw_cfg_init();          /* QEMU/Proxmox fw_cfg host-injected config; silent */
#ifdef CONFIG_HYPERV
    hyperv_init();          /* Hyper-V hypercall + SynIC foundation; silent off-HV */
#endif
    ioapic_init();          /* I/O APIC — [IOAPIC] OK or silent skip         */
    bph("apic");
    /* Flush i8042 output buffer after PIC→IOAPIC transition.
     * Stale scancodes from BIOS/GRUB can hold IRQ1 asserted on the
     * i8042, preventing new keyboard interrupts until the buffer is
     * drained.  This fixes intermittent "no keyboard on boot" on bare
     * metal (2/3 boots affected on ThinkPad X13 Zen 2).
     * BOUND the drain: on platforms with no i8042 (Hyper-V Gen 2, which has
     * no legacy devices) port 0x64 reads 0xFF, so bit 0 is always set — an
     * unbounded loop here hangs the boot before PCIe. 64 reads is plenty to
     * drain a real controller's 16-byte buffer. */
    for (int i8042_drain = 0;
         (inb(0x64) & 0x01) && i8042_drain < 64;
         i8042_drain++)
        (void)inb(0x60);
    pcie_init();            /* enumerate PCIe devices — [PCIE] OK            */
    bph("pcie");
    /* Finish the BSP measurement before any device needs a deadline.
     * Every AP inherits this period. Channel 2 is never shared. */
    lapic_timer_calibrate();
    bph("intr+calib");
#ifdef CONFIG_USB_DEBUG
    /* USB first in a development build. One deadline covers all ports. */
    xhci_init();
    usb_debug_boot();
    bph("usb-debug");
#endif
    fb_check_amd();         /* warn if AMD GPU present but no UEFI fb tag    */
#ifdef AEGIS_DEVELOPMENT
    virtio_gpu_init(1);     /* keep the firmware scanout for confirmation    */
#else
    virtio_gpu_init(sunrise); /* keep the firmware screen through unlock    */
#endif
#if defined(CONFIG_NVIDIA) && !defined(CONFIG_NVIDIA_PERSISTENT)
    nvidia_init();
#endif
#ifdef CONFIG_NVIDIA_COPY_TEST
    nvidia_copy_test();
#endif
    virtio_rng_init();      /* virtio-rng entropy — [RNG] mix or silent skip */
#ifdef CONFIG_NVME
#if defined(CONFIG_USB_DEBUG) && !defined(CONFIG_USB_DEBUG_FTDI)
    usb_debug_drain(2);
#endif
    nvme_init();            /* NVMe block device — [NVME] OK or silent skip  */
#endif
#ifdef CONFIG_AHCI
    ahci_init();            /* AHCI/SATA disk — [AHCI] OK or silent skip     */
#endif
    virtio_blk_init();      /* virtio-blk disk — [BLK] OK or silent skip     */
    virtio_scsi_init();     /* virtio-scsi disk — [SCSI] OK or silent skip   */
#ifdef CONFIG_VMWARE
    pvscsi_init();          /* VMware PVSCSI disk — [PVSCSI] OK or silent skip */
#endif
    virtio_pmem_init();     /* virtio-pmem disk — [PMEM] OK or silent skip   */
    virtio_console_init();  /* virtio-console — [VCON] OK or silent skip     */
    virtio_9p_init();       /* virtio-9p host share — [9P] OK or silent skip */
#ifdef CONFIG_VIRTIO_VSOCK
    virtio_vsock_init();    /* virtio-vsock host↔guest socket (NET+VIRTIO)   */
#endif
    virtio_balloon_init();  /* virtio-balloon — [BALLOON] OK or silent skip  */
    virtio_input_init();    /* virtio-input kbd/tablet — [VINPUT] OK or skip  */
#ifdef CONFIG_HYPERV
    vmbus_init();           /* Hyper-V VMBus connect + offer enumeration; silent off-HV */
    storvsc_init();         /* Hyper-V synthetic SCSI → hvdisk0; silent if absent */
#ifdef CONFIG_NET
    netvsc_init();          /* Hyper-V synthetic NIC → eth0 (needs NET+HYPERV); silent if absent */
#endif
    hv_kbd_init();          /* Hyper-V synthetic keyboard (Gen 2 has no i8042); silent if absent */
    hv_timesync_init();     /* Hyper-V time-sync IC → wall clock; silent if absent */
    hv_mouse_init();        /* Hyper-V synthetic mouse (Gen 2 has no PS/2 mouse); silent if absent */
    hv_heartbeat_init();    /* Hyper-V heartbeat IC → guest reports healthy; silent if absent */
    hv_shutdown_init();     /* Hyper-V shutdown IC → host-initiated graceful stop; silent if absent */
    hv_kvp_init();          /* Hyper-V KVP/data-exchange IC → guest OS info to host; silent if absent */
#endif
    bph("dev-probe");
#ifndef CONFIG_USB_DEBUG
    /* USB input/storage must exist before the root prompt. */
    xhci_init();
#endif
#ifdef AEGIS_DEVELOPMENT
    bph("input");
    development_confirm();
    bph("confirmation");
    g_bootprof = 1;
#endif
#ifdef AEGIS_LOCAL_DRIVER
    extern void local_driver_init(void);
    local_driver_init();
    bph("local-driver");
#endif
    gpt_scan("nvme0");      /* GPT partitions — [GPT] OK or silent (no NVMe) */
    gpt_scan("sata0");      /* GPT on AHCI/SATA — silent if absent           */
    gpt_scan("vblk0");      /* GPT on virtio-blk — silent if absent          */
    gpt_scan("scsi0");      /* GPT on virtio-scsi — silent if absent         */
    gpt_scan("pvscsi0");    /* GPT on VMware PVSCSI — silent if absent        */
    gpt_scan("hvdisk0");    /* GPT on Hyper-V StorVSC — silent if absent      */
    gpt_scan("pmem0");      /* GPT on virtio-pmem — silent if absent         */
    /* Discover data partitions on every attached stick, without adding
     * additional removable devices to the automatic root selection order. */
    for (unsigned i=0; i<XHCI_MSC_MAX; i++) {
        char name[]="usb0";
        name[3]+=(char)i;
        gpt_scan(name);
    }
    /* Mount ext2 root filesystem.
     * If a ramdisk module is present (live USB/CDROM boot), ALWAYS use it —
     * never silently pick up an NVMe install which may be stale or broken.
     * Only mount NVMe when no ramdisk exists (installed system booting
     * from its own disk without GRUB modules). */
    int mounted = 1;
    if (blkdev_get("ramdisk0")) {
        mounted = g_rootfs->mount("ramdisk0") == 0;
    } else if (mount_disk_root("nvme0p1") == 0) {
        /* installed system on NVMe */
    } else if (mount_disk_root("sata0p1") == 0) {
        /* Aegis partition on an AHCI/SATA disk */
    } else if (mount_disk_root("sata0") == 0) {
        /* whole-disk ext2 on SATA */
    } else if (mount_disk_root("vblk0p1") == 0) {
        /* Aegis partition on virtio-blk (cloud/QEMU disk) */
    } else if (mount_disk_root("vblk0") == 0) {
        /* whole-disk ext2 on virtio-blk (unpartitioned cloud image) */
    } else if (mount_disk_root("scsi0p1") == 0) {
        /* Aegis partition on a virtio-scsi disk */
    } else if (mount_disk_root("scsi0") == 0) {
        /* whole-disk ext2 on virtio-scsi */
    } else if (mount_disk_root("pvscsi0p1") == 0) {
        /* Aegis partition on a VMware PVSCSI disk */
    } else if (mount_disk_root("pvscsi0") == 0) {
        /* whole-disk ext2 on VMware PVSCSI */
    } else if (mount_disk_root("hvdisk0p1") == 0) {
        /* Aegis partition on a Hyper-V StorVSC disk (Gen 2 VM) */
    } else if (mount_disk_root("hvdisk0") == 0) {
        /* whole-disk ext2 on Hyper-V StorVSC */
    } else if (mount_disk_root("usb0p1") == 0) {
        /* installed system on USB */
    } else if (mount_disk_root("usb0") == 0) {
        /* whole-disk ext2 on USB */
    } else {
        mounted = 0;
        printk("[VFS] WARN: no root filesystem found\n");
    }
    cap_policy_load();      /* load /etc/aegis/caps.d/ — must be after ext2  */
    g_rootfs->anchors_reload();  /* register /etc/aegis/anchors install-anchors    */
    cap_anchor_audit();     /* WARN if a granting anchor isn't write-protected */
    cap_policy_detect_first_boot(); /* /etc/aegis/configured? → g_first_boot   */
#ifdef CONFIG_KERNEL_TESTS
    poll_test();            /* VFS .poll self-test — [POLL] OK               */
#endif
    bph("mount+cap");
#ifdef CONFIG_VIRTIO_NET
    virtio_net_init();      /* virtio-net NIC (NET+VIRTIO)                   */
#endif
#ifdef CONFIG_NET
    rtl8169_init();         /* RTL8168/8169 NIC — [NET] OK or silent skip   */
    rtl8139_init();         /* RTL8139 NIC — [NET] OK or silent skip        */
    e1000_init();           /* Intel e1000 NIC — [NET] OK or silent skip    */
    vmxnet3_init();         /* VMware vmxnet3 NIC — [NET] OK or silent skip  */
    /* The current station only registers when no wired eth0 exists.
     * Mark that registration, not every machine that happens to have a radio. */
    netdev_t *wired = netdev_get("eth0");
    iwl_ax200_init();
    if (!wired) {
        netdev_t *station = netdev_get("eth0");
        if (station) station->wireless = 1;
    }
#endif
#ifdef CONFIG_AUDIO_HDA
#if defined(CONFIG_USB_DEBUG) && !defined(CONFIG_USB_DEBUG_FTDI)
    usb_debug_drain(2);
#endif
    hda_init();             /* Intel HD Audio — [HDA] OK or silent skip      */
#endif
#ifdef CONFIG_PVPANIC
    pvpanic_init();         /* pvpanic guest→host notify — [PVPANIC] or skip */
#endif
#ifdef CONFIG_NET
    net_init();             /* Phase 25: protocol stack init + ICMP self-test ping */
#endif
    bph("usb+net");
    smp_start_aps();        /* wake APs via INIT-SIPI-SIPI — [SMP] OK       */
    bph("smp");
    hwwatch_arm_local();    /* DIAG: arm BSP watchpoints (no-op unless hwwatch);
                             * all g_percpu[].self are set by smp_start_aps now */
    sched_init();           /* init run queue (no tasks yet)                 */
    sched_spawn_idle(task_idle); /* BSP idle (cpu 0) — never enters run queue */
    /* One idle task per online AP (only when AP scheduling is enabled), so
     * every CPU has its own hlt fallback and two idle CPUs never adopt the
     * same task.  Pre-spawned here (BSP's sched_current() is valid) so the APs
     * can adopt theirs in ap_entry. With nosmp_sched the APs stay parked. */
    if (g_ap_sched_enabled)
        for (uint32_t c = 1; c < MAX_CPUS; c++)
            if (g_ap_online[c])
                sched_spawn_idle_for(c, task_idle);
    bph("sched");
    /* Boot stopwatch readout + per-phase breakdown (µs per phase, ms total).
     * kernel entry → here, before loading init and any persistent GPU.
     * Guard on a calibrated TSC (0 without invariant). */
    if (arch_tsc_hz()) {
        uint64_t mhz = arch_tsc_hz() / 1000000;
        if (mhz) {
            if (g_bootprof)
                for (int i = 1; i < s_bph_n; i++)
                    printk("[BOOTPROF] %s %lu us\n", s_bph[i].name,
                           (s_bph[i].tsc - s_bph[i - 1].tsc) / mhz);
            printk("[BOOT] kernel init: %lu ms\n",
                   (arch_get_cycles() - boot_tsc0) / (mhz * 1000));
        }
    }
    proc_spawn_init();      /* spawn init user process in ring 3             */
#ifdef AEGIS_DEVELOPMENT
    bph("init");
#endif
    /* Never signal a successful handoff on a missing or unusable init. */
    if (sunrise && mounted)
        fb_sunrise(1);
#ifdef CONFIG_AUDIO_HDA
    hda_start_jack_monitor();
#endif
#ifdef CONFIG_NVIDIA_PERSISTENT
    /* A missing or invalid init halts the boot without a shutdown path.
     * Only leave firmware running once PID 1 can request its teardown.
     * The scheduler still holds userspace until the worker is ready. */
    nvidia_init();
    nvidia_worker_start();
#endif
    /* All TCBs and stacks are in kva range at this point —
     * safe to remove the identity map. */
    vmm_teardown_identity(); /* pml4[0] = 0, CR3 reload — [VMM] OK          */
    fb_boot_splash_end();   /* leave the last frame in place for userland */
    /* Arm the BSP's LAPIC preemption timer (vector 0x30, ~100 Hz) BEFORE
     * sched_start so a tick is guaranteed no matter which task runs first —
     * preemption must not depend on task_idle ever being scheduled (the PIT
     * no longer calls sched_tick; LAPIC = preemption, PIT = timekeeping +
     * polling). All cores use the period measured after PCI discovery.
     * With IF=0, vector 0x30 stays pending until the first task enables
     * interrupts, after sched_start has set the s_sched_ready guard. */
    lapic_timer_init();
#ifdef CONFIG_FS_EXT2
    /* Run after LAPIC timer calibration so the benchmark can use the TSC. */
    if (cmdline_has(cmdline, "perfbench_fs"))
        ext2_perfbench();
#endif
    sched_start();          /* prints [SCHED] OK, switches into first task   */
    /* UNREACHABLE — sched_start() never returns */
    __builtin_unreachable();
}
