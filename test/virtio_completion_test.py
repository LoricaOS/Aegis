#!/usr/bin/env python3
"""Run the VirtIO balloon and GPU drivers against delayed host completions."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT, kernel_function

ARCH = """
#pragma once
#include <stdint.h>
void arch_pause(void);
uint64_t arch_clock_mono_ns(void);
void arch_enable_irq(void);
unsigned long arch_irq_save(void);
void arch_irq_restore(unsigned long);
static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
"""

HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include "virtio_gpu.c"
#include "pmm.h"
#include "cap.h"

typedef struct { cap_slot_t caps[CAP_TABLE_SIZE]; } aegis_process_t;
static aegis_process_t proc;
static aegis_process_t *current_proc(void) { return &proc; }
int fb_available;
static int copy_ok;
#define copy_to_user_checked(dst, src) \
    (copy_ok && memcpy((void *)(uintptr_t)(dst), (src), sizeof(*(src))) != NULL)
""" + kernel_function("kernel/cap/cap.c", "cap_check") + \
    kernel_function("kernel/syscall/sys_disk.c", "fb_copy_info") + \
    kernel_function("kernel/syscall/sys_disk.c", "sys_fb_flush") + r"""

/* Observe notifications while retaining the production rings and locks. */
#define virtq_notify ring_doorbell
#include "virtqueue.c"
#undef virtq_notify

static virtio_pci_common_cfg_t pci = { .queue_size = 16 };
static uint16_t doorbell;
static uint32_t config[2];   /* target, actual */
static virtq_t *inflate, *deflate;
static unsigned allocated, freed, live[258];
static _Thread_local unsigned long irqs;
static _Thread_local int presenter, in_command;
static int boot, stall, frozen, frames, transferring;
static unsigned transfers, binds;
static uint32_t reject_command;
static unsigned pauses;
static uint64_t now;
static atomic_int start_second, contended;

int virtio_pci_find_nth(uint16_t modern, uint16_t legacy, int skip, virtio_dev_t *out)
{
    (void)modern; (void)legacy; (void)skip;
    *out = (virtio_dev_t){ .common = &pci, .devcfg = (void *)config,
                           .notify_base = (void *)&doorbell };
    return 0;
}

void *kva_alloc_pages_low(uint64_t n)
{
    static _Alignas(4096) uint8_t pages[20][4096];
    static unsigned used;
    assert(n == 1 && used < 20);
    return pages[used++];
}
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void kva_free_pages(void *p, uint64_t n) { (void)p; (void)n; assert(0); }
void *kva_map_mmio(uint64_t pa, uint32_t n) { (void)pa; (void)n; return NULL; }
uint64_t pmm_alloc_page(void) { live[++allocated] = 1; return allocated * 4096; }
void pmm_free_page(uint64_t pa)
{
    assert(pa % 4096 == 0 && pa / 4096 <= allocated && live[pa / 4096]);
    live[pa / 4096] = 0;
    freed++;
}
void printk(const char *fmt, ...) { (void)fmt; }
unsigned long arch_irq_save(void) { unsigned long old = irqs; irqs = 0; return old; }
void arch_irq_restore(unsigned long old) { irqs = old; }
void arch_enable_irq(void) { assert(!boot); irqs = 1; }
void tlb_poll_incoming(void) { assert(presenter == 2 && irqs); }
uint64_t arch_clock_mono_ns(void) { return now; }

static uint16_t head(virtq_t *q)
{
    return q->avail->ring[(q->avail->idx - 1) % q->size];
}

static void complete(virtq_t *q, uint16_t id)
{
    q->used->ring[q->used->idx % q->size].id = id;
    q->used->idx++;
}

void virtq_notify(virtq_t *q)
{
    ring_doorbell(q);
    if (q != &s_ctrlq) {
        assert(!irqs);
        if (q->index == 0) inflate = q;
        else deflate = q;
        return;
    }
    assert(irqs == !boot);
    in_command = 1;
}

void arch_pause(void)
{
    /* Balloon ticks must never wait. Only a second presenter may spin for
     * ownership before issuing a command, and it must be interruptible. */
    assert(irqs == !boot);
    if (!in_command) {
        assert(presenter == 2);
        contended = 1;
        return;
    }
    pauses++;
    if (stall) {
        if (!frozen) now += 25000000;
        return;
    }
    uint32_t type = ((virtio_gpu_ctrl_hdr_t *)s_cmd_va)->type;
    virtio_gpu_resp_display_info_t *resp = (void *)s_resp_va;
    resp->hdr.type = VIRTIO_GPU_RESP_OK_NODATA;
    if (type == VIRTIO_GPU_CMD_GET_DISPLAY_INFO) {
        resp->hdr.type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
        resp->pmodes[0].r.width = resp->pmodes[0].r.height = 16;
    } else if (type == VIRTIO_GPU_CMD_SET_SCANOUT) {
        const virtio_gpu_set_scanout_t *ss = (void *)s_cmd_va;
        assert(ss->scanout_id == 0 && ss->resource_id == GPU_RESOURCE_ID);
        assert(ss->r.width == 16 && ss->r.height == 16);
        if (boot) assert(!transfers);
        else assert(presenter && transferring == presenter);
        binds++;
    } else if (type == VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D) {
        assert(!transferring);
        transfers++;
        transferring = presenter;
        if (presenter == 1) {
            start_second = 1;
            while (!contended) {}
        }
    } else if (type == VIRTIO_GPU_CMD_RESOURCE_FLUSH) {
        assert(binds && transferring == presenter);
        transferring = 0;
        frames++;
    }
    if (type == reject_command) {
        resp->hdr.type = 0x1200; /* VIRTIO_GPU_RESP_ERR_UNSPEC */
        transferring = 0;
    }
    complete(&s_ctrlq, head(&s_ctrlq));
    in_command = 0;
}

static void test_balloon(void)
{
    virtio_balloon_init();
    config[0] = 300;
    virtio_balloon_poll();
    assert(inflate && allocated == 256 && !config[1]);
    uint32_t *pfns = (void *)(uintptr_t)inflate->desc[head(inflate)].addr;
    config[0] = 0;
    for (int i = 0; i < 8; i++) virtio_balloon_poll();
    complete(inflate, head(inflate) ^ 1);
    virtio_balloon_poll();
    assert(!config[1] && !freed && !deflate && inflate->avail->idx == 1);
    assert(pfns[0] == 1 && pfns[255] == 256 && inflate->nfree == 15);
    complete(inflate, head(inflate));
    virtio_balloon_poll();
    assert(config[1] == 256 && deflate && pfns[0] == 256 && pfns[255] == 1);
    virtio_balloon_poll();
    assert(!freed && deflate->avail->idx == 1);
    complete(deflate, head(deflate));
    virtio_balloon_poll();
    assert(freed == 256 && !config[1] && deflate->nfree == 16);
    /* Failed publication never transferred ownership. */
    inflate->nfree = 0;
    config[0] = 1;
    virtio_balloon_poll();
    assert(allocated == 257 && freed == 257 && !config[1]);
}

static void *second_flush(void *unused)
{
    (void)unused;
    presenter = 2;
    irqs = 1;
    while (!start_second) {}
    assert(sys_fb_flush() == 0);
    assert(irqs);
    return NULL;
}

int main(int argc, char **argv)
{
    test_balloon();
    proc.caps[0] = (cap_slot_t){CAP_KIND_FB, CAP_RIGHTS_READ};
    assert(sys_fb_flush() == SYS_ERR(ENOCAP));
    proc.caps[0].rights = CAP_RIGHTS_WRITE;
    assert(sys_fb_flush() == SYS_ERR(ENODEV));
    fb_available = 1;
    assert(sys_fb_flush() == 0); /* Direct scanout needs no transfer. */
    struct { uint64_t addr; uint32_t w, h, pitch, bpp; } info = {0};
    assert(!fb_copy_info((uintptr_t)&info, 123, 4, 5, 16));
    copy_ok = 1;
    assert(fb_copy_info((uintptr_t)&info, 123, 4, 5, 16));
    assert(info.addr == 123 && info.w == 4 && info.h == 5 &&
           info.pitch == 16 && info.bpp == 32);
    boot = 1;
    if (argc > 1 && !strcmp(argv[1], "frozen")) {
        frozen = stall = 1;
        virtio_gpu_init(0);
        assert(!virtio_gpu_active() && !irqs && pauses == GPU_POLL_LIMIT);
        return 0;
    }
    int deferred = argc > 1 && !strcmp(argv[1], "deferred");
    virtio_gpu_init(deferred);
    assert(virtio_gpu_active() && !irqs);
    boot = 0;
    uint32_t w, h, pitch;
    uint8_t *pixels = virtio_gpu_framebuffer(&w, &h, &pitch);
    assert(pixels && w == 16 && h == 16 && pitch == 64);
    if (deferred) {
        assert(!transfers && !binds && !frames);
        for (unsigned i = 0; i < h * pitch; i++) assert(pixels[i] == 0);
        memset(pixels, 0x5a, h * pitch);
        /* Neither failure should flush a blank frame or lose the handoff. */
        presenter = 3;
        reject_command = VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D;
        assert(sys_fb_flush() == SYS_ERR(EIO));
        assert(!irqs && transfers == 1 && !binds && !frames);
        reject_command = VIRTIO_GPU_CMD_SET_SCANOUT;
        assert(sys_fb_flush() == SYS_ERR(EIO));
        assert(!irqs && transfers == 2 && binds == 1 && !frames);
        reject_command = 0;
    } else {
        assert(transfers == 1 && binds == 1 && frames == 1);
        assert(pixels[4] != 0); /* Legacy boot paints the RGB gradient. */
    }
    pthread_t thread;
    presenter = 1;
    assert(pthread_create(&thread, NULL, second_flush, NULL) == 0);
    assert(sys_fb_flush() == 0);
    assert(pthread_join(thread, NULL) == 0);
    assert(!irqs && contended && frames == 3 - deferred && s_ctrlq.nfree == 16);
    assert(binds == (deferred ? 2u : 1u)); /* Only one successful bind. */
    if (deferred)
        for (unsigned i = 0; i < h * pitch; i++) assert(pixels[i] == 0x5a);

    /* No FLUSH after a timed-out TRANSFER, and no scratch reuse until
     * a matching late completion returns that chain. */
    uint16_t before = s_ctrlq.avail->idx;
    pauses = 0;
    stall = 1;
    assert(sys_fb_flush() == SYS_ERR(EIO));
    assert(!irqs && pauses == 4 && s_ctrlq.avail->idx == before + 1);
    uint8_t saved[4096];
    memcpy(saved, (void *)s_cmd_va, sizeof(saved));
    complete(&s_ctrlq, head(&s_ctrlq) ^ 1);
    assert(sys_fb_flush() == SYS_ERR(EIO));
    assert(!memcmp(saved, (void *)s_cmd_va, sizeof(saved)));
    assert(s_ctrlq.nfree == 14 && s_ctrlq.avail->idx == before + 1);
    complete(&s_ctrlq, head(&s_ctrlq));
    stall = 0;
    assert(sys_fb_flush() == 0);
    assert(!irqs && frames == 4 - deferred && s_ctrlq.nfree == 16);
    assert(binds == (deferred ? 2u : 1u));
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-virtio-completion-") as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text(ARCH)
    (tmp / "test.c").write_text(HARNESS)
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", "-DCONFIG_PCI=1",
        f"-I{tmp}", "-Ikernel/arch/x86_64", "-Ikernel/core", "-Ikernel/drivers",
        "-Ikernel/mm", "-Ikernel/cap", "kernel/drivers/virtio_balloon.c", "kernel/drivers/virtio_core.c",
        str(tmp / "test.c"), "-o", str(tmp / "test"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)
    for args in ([], ["frozen"], ["deferred"]):
        subprocess.run([str(tmp / "test"), *args], check=True, timeout=10)

print("VirtIO balloon ticks, deferred scanout, IRQ-safe GPU waits, concurrent flushes and late completions: PASS")
