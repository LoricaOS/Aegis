#!/usr/bin/env python3
"""Exercise the GPU driver and real virtqueues against a simulated cursor device."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT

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
#include <string.h>
#include "virtio_gpu.c"
#define virtq_notify ring_doorbell
#include "virtqueue.c"
#undef virtq_notify

static virtio_pci_common_cfg_t pci = { .queue_size = 16 };
static uint16_t doorbell;
static unsigned long irqs;
static uint64_t now;
static int no_cursorq, stall_cursor, bad_fence, stall_transfer;
static unsigned creates, attaches, transfers, updates, moves, hides;
static struct fb_cursor_image image = { .hot_x = 3, .hot_y = 5 };
static uint32_t (*pixels)[64];

int virtio_pci_find_nth(uint16_t modern, uint16_t legacy, int skip, virtio_dev_t *out)
{
    (void)modern; (void)legacy; (void)skip;
    *out = (virtio_dev_t){ .common = &pci, .notify_base = (void *)&doorbell };
    return 0;
}

void *kva_alloc_pages_low(uint64_t n)
{
    static _Alignas(4096) uint8_t arena[32 * 4096];
    static unsigned used;
    if (no_cursorq && pci.queue_select == 1 && !(pci.device_status & VIRTIO_STATUS_DRIVER_OK))
        return NULL;
    assert(used + n <= 32);
    void *p = arena + used * 4096;
    used += n;
    memset(p, 0xa5, n * 4096);
    return p;
}
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void kva_free_pages(void *p, uint64_t n) { (void)p; (void)n; assert(0); }
void *kva_map_mmio(uint64_t pa, uint32_t n) { (void)pa; (void)n; return NULL; }
void printk(const char *fmt, ...) { (void)fmt; }
unsigned long arch_irq_save(void) { unsigned long old = irqs; irqs = 0; return old; }
void arch_irq_restore(unsigned long old) { irqs = old; }
void arch_enable_irq(void) { irqs = 1; }
void tlb_poll_incoming(void) { assert(0); }
uint64_t arch_clock_mono_ns(void) { return now; }
void arch_pause(void) { assert(irqs); now += 25000000; }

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
    assert(q->index == doorbell && (pci.device_status & VIRTIO_STATUS_DRIVER_OK));
    virtq_desc_t d = q->desc[head(q)];
    void *req = (void *)(uintptr_t)d.addr;
    if (q->index == 1) {
        assert(irqs && d.len == 56 && !d.flags);
        virtio_gpu_update_cursor_t *c = req;
        assert(!c->scanout_id && !c->hdr.flags && !c->padding && !c->pos_padding);
        if (c->hdr.type == 0x0301) {
            assert(c->resource_id == 2 && c->x == 31 && c->y == 9);
            moves++;
        } else {
            assert(c->hdr.type == 0x0300);
            if (!c->resource_id) {
                hides++;
            } else {
                assert(transfers && c->resource_id == 2 && c->x == 1 && c->y == 2);
                assert(c->hot_x == image.hot_x && c->hot_y == image.hot_y);
                updates++;
            }
        }
        if (!stall_cursor)
            complete(q, head(q));
        return;
    }
    assert(q->index == 0 && d.flags == VIRTQ_DESC_F_NEXT);
    virtio_gpu_resp_display_info_t *resp = (void *)s_resp_va;
    resp->hdr.type = VIRTIO_GPU_RESP_OK_NODATA;
    switch (((virtio_gpu_ctrl_hdr_t *)req)->type) {
    case VIRTIO_GPU_CMD_GET_DISPLAY_INFO:
        resp->hdr.type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
        resp->pmodes[0].r.width = resp->pmodes[0].r.height = 32;
        break;
    case VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: {
        virtio_gpu_resource_create_2d_t *c = req;
        if (c->resource_id == GPU_RESOURCE_ID || c->resource_id == GPU_BACK_ID) break;
        assert(irqs && c->resource_id == 2 && c->width == 64 && c->height == 64);
        assert(c->format == 1 && ++creates == 1);
        break;
    }
    case VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: {
        virtio_gpu_attach_backing_t *a = req;
        if (a->resource_id == GPU_RESOURCE_ID || a->resource_id == GPU_BACK_ID) {
            virtio_gpu_mem_entry_t *fb = (void *)(uintptr_t)q->desc[d.next].addr;
            assert(a->nr_entries == 1 && fb->addr == (uintptr_t)s_fb);
            break;
        }
        assert(creates && a->resource_id == 2 && a->nr_entries == 4 && ++attaches == 1);
        virtio_gpu_mem_entry_t *ents = (void *)(uintptr_t)q->desc[d.next].addr;
        pixels = (void *)(uintptr_t)ents[0].addr;
        for (unsigned i = 0; i < 4; i++) {
            assert(ents[i].addr == (uintptr_t)&pixels[16 * i] && ents[i].length == 4096);
        }
        break;
    }
    case VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: {
        virtio_gpu_transfer_to_host_2d_t *t = req;
        if (t->resource_id == GPU_RESOURCE_ID || t->resource_id == GPU_BACK_ID) break;
        assert(irqs && attaches && t->resource_id == 2 && t->hdr.flags == 1);
        assert(t->r.width == 64 && t->r.height == 64 && !t->offset);
        for (unsigned y = 0; y < 64; y++)
            for (unsigned x = 0; x < 64; x++)
                assert(pixels[y][x] == (y < 20 && x < 16 ? image.pixels[y][x] : 0));
        transfers++;
        if (stall_transfer) return;
        if (bad_fence != 2) {
            resp->hdr.flags = 1;
            resp->hdr.fence_id = t->hdr.fence_id + bad_fence;
        }
        break;
    }
    }
    complete(q, head(q));
}

int main(int argc, char **argv)
{
    (void)argv;
    no_cursorq = argc > 1;
    virtio_gpu_init(0);
    assert(virtio_gpu_active() && !irqs && !creates);
    if (no_cursorq) {
        assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
        assert(!creates && virtio_gpu_present(NULL, 0, NULL) == 4096);
        return 0;
    }
    assert(virtio_gpu_cursor(FB_CURSOR_HIDE, 0, 0, NULL));
    assert(!virtio_gpu_cursor(FB_CURSOR_MOVE, 31, 9, NULL));
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, NULL));
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 32, 2, &image));
    image.hot_x = 16;
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    image.hot_x = 3;
    assert(!creates && !moves && !hides && !irqs);

    image.pixels[0][0] = 0x80112233;
    image.pixels[19][15] = 0xff556677;
    assert(virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    assert(!irqs && updates == 1 && transfers == 1);
    irqs = 1;
    uint16_t control = s_ctrlq.avail->idx;
    assert(virtio_gpu_cursor(FB_CURSOR_MOVE, 31, 9, NULL));
    assert(virtio_gpu_cursor(FB_CURSOR_HIDE, 0, 0, NULL));
    assert(!virtio_gpu_cursor(FB_CURSOR_MOVE, 31, 9, NULL));
    assert(irqs && moves == 1 && hides == 1 && control == s_ctrlq.avail->idx);

    image.pixels[0][0] = 0;
    bad_fence = 1;
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    bad_fence = 2; /* An omitted fence must not inherit the previous matching id. */
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    assert(updates == 1);
    bad_fence = 0;
    assert(virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    assert(updates == 2 && transfers == 4);

    /* Keep both queues independent while one is waiting for a late reply. */
    stall_transfer = 1;
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    image.pixels[0][0] = 42;
    assert(!virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));
    assert(!pixels[0][0] && updates == 2);
    assert(virtio_gpu_cursor(FB_CURSOR_MOVE, 31, 9, NULL));
    complete(&s_ctrlq, head(&s_ctrlq));
    stall_transfer = 0;
    assert(virtio_gpu_cursor(FB_CURSOR_UPDATE, 1, 2, &image));

    stall_cursor = 1;
    assert(!virtio_gpu_cursor(FB_CURSOR_MOVE, 31, 9, NULL));
    struct fb_rect full = { 0, 0, 32, 32 };
    assert(virtio_gpu_present(&full, 1, NULL) == 4096);
    complete(&s_cursorq, head(&s_cursorq) ^ 1);
    assert(!virtio_gpu_cursor(FB_CURSOR_HIDE, 0, 0, NULL));
    assert(s_cursor_cmd->hdr.type == 0x0301 && s_cursorq.nfree == 15);
    complete(&s_cursorq, head(&s_cursorq));
    stall_cursor = 0;
    assert(virtio_gpu_cursor(FB_CURSOR_HIDE, 0, 0, NULL));
    assert(hides == 2 && s_cursorq.nfree == 16 && s_ctrlq.nfree == 16);
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-gpu-cursor-") as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text(ARCH)
    (tmp / "test.c").write_text(HARNESS)
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DCONFIG_PCI=1",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", f"-I{tmp}",
        "-Ikernel/arch/x86_64", "-Ikernel/core", "-Ikernel/drivers", "-Ikernel/mm",
        "kernel/drivers/virtio_core.c", str(tmp / "test.c"), "-o", str(tmp / "test"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)
    for args in ([], ["missing-queue"]):
        subprocess.run([str(tmp / "test"), *args], check=True, timeout=10)

print("VirtIO GPU cursor upload, move, hide, late completions and optional queue passed")
