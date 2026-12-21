#!/usr/bin/env python3
"""Exercise HDA writes with a simulated playback position and timer."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef __unused
#include "aegis_errno.h"

/* Keep the production spinlock and timed wait with host-safe arch hooks. */
#define ARCH_H
#define AEGIS_SMP_H
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long flags) { (void)flags; }
static inline void arch_pause(void) {}
static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
uint64_t arch_get_ticks(void);
static struct aegis_task_t *percpu_current(void);

#include "hda.c"

static aegis_task_t task;
static _Alignas(uint32_t) uint8_t mmio[64];
static uint8_t dma[4096], samples[4096];
static hda_bdl_entry_t bdl;
static uint64_t ticks;
static unsigned blocks, wakes;
static int pending_signal, drain_at_deadline;

static aegis_task_t *percpu_current(void) { return &task; }
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
int signal_check_pending(void) { return pending_signal; }

uint64_t arch_get_ticks(void)
{
    if (drain_at_deadline && ticks == task.sleep_deadline) {
        drain_at_deadline = 0;
        w32(SD_LPIB, 4);
    }
    return ticks;
}

void sched_block(void)
{
    assert(s_space_wq.head && task.sleep_deadline > ticks);
    blocks++;
    ticks = task.sleep_deadline;
}

void waitq_add(waitq_t *queue, waitq_entry_t *entry)
{
    assert(queue == &s_space_wq && !queue->head);
    queue->head = entry;
}

void waitq_remove(waitq_t *queue, waitq_entry_t *entry)
{
    assert(queue->head == entry);
    queue->head = NULL;
}

void waitq_wake_all(waitq_t *queue)
{
    assert(queue == &s_space_wq && s_lock.owner == s_lock.next);
    wakes++;
}

int main(void)
{
    s_ready = 1;
    s_mmio = mmio;
    s_buf = dma;
    s_buf_bytes = sizeof(dma);
    s_bdl = &bdl;
    memset(samples, 0x42, sizeof(samples));

    assert(hda_audio_write(samples, sizeof(dma) - 4) == sizeof(dma) - 4);
    assert(hda_audio_write(samples, 8) == 4);
    assert(s_wpos == sizeof(dma) && memcmp(dma, samples, sizeof(dma)) == 0);
    assert(s_dead && blocks == 1 && wakes == 1 && !s_space_wq.head);
    assert(hda_audio_write(samples, 4) == -EIO);
    assert(hda_audio_write(samples, 0) == 0 && blocks == 1);

    hda_audio_close();
    assert(hda_audio_write(samples, sizeof(dma)) == sizeof(dma) && !s_dead);
    assert(hda_audio_write(samples, 4) == -EIO && s_dead && blocks == 2);

    hda_audio_close();
    assert(hda_audio_write(samples, sizeof(dma)) == sizeof(dma) && !s_dead);
    pending_signal = 1;
    assert(hda_audio_write(samples, 4) == -EINTR && !s_dead && blocks == 2);
    pending_signal = 0;
    drain_at_deadline = 1;
    assert(hda_audio_write(samples, 4) == 4 && !s_dead && blocks == 3);
    assert(s_wpos == sizeof(dma) + 4);
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-hda-write-") as tmp:
    source = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    source.write_text(HARNESS)
    strip_unused = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
        "-fdata-sections", "-fsanitize=undefined", "-fno-sanitize-recover=all",
        strip_unused,
    ]
    command += [
        f"-Ikernel/{d}"
        for d in ("arch/x86_64", "core", "drivers", "include", "mm", "sched", "signal")
    ]
    subprocess.run([*command, str(source), "-o", str(binary)], cwd=ROOT, check=True)
    subprocess.run([str(binary)], check=True, timeout=10)

print("HDA playback budget, short writes, sticky errors and restart: PASS")
