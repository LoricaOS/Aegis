#!/usr/bin/env python3
"""Exercise audio controls and writes with and without a simulated HDA device."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

from c_source import ROOT, kernel_function

HEADER = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef __unused
#include "cap.h"
typedef struct { cap_slot_t caps[CAP_TABLE_SIZE]; } aegis_process_t;
static aegis_process_t proc;
static aegis_process_t *current_proc(void) { return &proc; }
""" + kernel_function("kernel/cap/cap.c", "cap_check")

CONTROLS = kernel_function("kernel/fs/dev_table.c", "audio_write_fn")
for name in ("sys_audio_volume", "sys_audio_stop", "sys_audio_position"):
    CONTROLS += kernel_function("kernel/syscall/sys_io.c", name)
CONTROLS += r"""
static void check_unavailable(void)
{
    proc.caps[0] = (cap_slot_t){ CAP_KIND_AUDIO_CONTROL, CAP_RIGHTS_READ };
    assert(sys_audio_stop() == SYS_ERR(ENOCAP));
    assert(sys_audio_volume(25) == SYS_ERR(ENOCAP));
    proc.caps[0].rights = CAP_RIGHTS_WRITE;
    assert(sys_audio_stop() == SYS_ERR(ENODEV));
    assert(sys_audio_volume(25) == SYS_ERR(ENODEV));
    assert(sys_audio_position() == 0);
    assert(audio_write_fn(NULL, NULL, 0) == 0);
    assert(audio_write_fn(NULL, "data", 4) == -ENODEV);
}
"""

# Select the syscall and device branches after including host headers.
X86 = "#undef __x86_64__\n#define __x86_64__ 1\n"
NON_X86 = "#undef __x86_64__\n"
NO_DEVICE = CONTROLS + "int main(void) { check_unavailable(); }\n"

HARNESS = HEADER + r"""
/* Keep the production spinlock and timed wait with host-safe arch hooks. */
#define ARCH_H
#define AEGIS_SMP_H
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long flags) { (void)flags; }
static inline void arch_enable_irq(void) {}
static inline void arch_disable_irq(void) {}
static inline void arch_pause(void);
static inline uint64_t arch_tsc_hz(void) { return 1000000; }
static inline uint64_t arch_get_cycles(void) { static uint64_t cycle; return ++cycle; }
static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
uint64_t arch_get_ticks(void);
static struct aegis_task_t *percpu_current(void);

#include "hda.c"
""" + X86 + CONTROLS + r"""

static aegis_task_t task;
static _Alignas(uint32_t) uint8_t mmio[128];
static uint8_t dma[4096], samples[4096];
static hda_bdl_entry_t bdl;
static uint64_t ticks;
static unsigned blocks, wakes;
static int pending_signal, drain_at_deadline;
static unsigned replies;
static uint32_t command;

/* Complete exactly the requested number of immediate codec commands. */
static inline void arch_pause(void)
{
    if (replies && m16(HDA_ICIS) == ICIS_ICB) {
        --replies;
        command = m32(HDA_ICOI);
        w16(HDA_ICIS, ICIS_IRV);
    }
}

static aegis_task_t *percpu_current(void) { return &task; }
void tlb_poll_incoming(void) { /* no cross-CPU translations in this fixture */ }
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
    check_unavailable();
    s_ready = 1;
    s_mmio = mmio;
    s_buf = dma;
    s_buf_bytes = sizeof(dma);
    s_bdl = &bdl;
    memset(samples, 0x42, sizeof(samples));

    assert(audio_write_fn(NULL, samples, sizeof(dma) - 4) == sizeof(dma) - 4);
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

    w32(SD_LPIB, 384);
    proc.caps[0].rights = CAP_RIGHTS_READ;
    assert(sys_audio_stop() == SYS_ERR(ENOCAP) && s_streaming);
    assert(sys_audio_volume(0) == SYS_ERR(ENOCAP) && m32(HDA_ICOI) == 0);
    assert(sys_audio_position() == 2);
    proc.caps[0].rights = CAP_RIGHTS_WRITE;
    assert(sys_audio_stop() == 0 && !s_streaming && s_closed && !s_wpos);
    assert(!(m32(SD_CTL) & SDCTL_RUN) && sys_audio_position() == 0);
    assert(sys_audio_stop() == 0);

    /* The producer pauses after 12 ms. The next tick sees a 1 ms overrun.
     * Resume on the same open stream without counting the gap as played. */
    unsigned before_pause = blocks;
    assert(hda_audio_write(samples, 2304) == 2304 && s_streaming);
    w32(SD_LPIB, 2496);
    hda_poll();
    memset(samples, 0x24, sizeof(samples));
    assert(hda_audio_write(samples, 192) == 192);
    assert(!s_streaming && !(m32(SD_CTL) & SDCTL_RUN) && !s_dead && blocks == before_pause);
    assert(sys_audio_position() == 12);
    assert(hda_audio_write(samples, 2112) == 2112 && s_streaming);
    assert(memcmp(dma, samples, 2304) == 0);
    w32(SD_LPIB, 384);
    assert(sys_audio_position() == 14);

    /* A write can also be the first to see the ring drain. Closing a short
     * refill must play only that tail, then a new session starts at zero. */
    w32(SD_LPIB, 2304);
    assert(hda_audio_write(samples, 192) == 192 && !s_streaming);
    assert(sys_audio_position() == 24);
    hda_audio_close();
    assert(s_streaming);
    w32(SD_LPIB, 192);
    hda_poll();
    assert(!s_streaming && sys_audio_position() == 25);
    assert(hda_audio_write(samples, 192) == 192 && sys_audio_position() == 0);
    assert(sys_audio_stop() == 0);

    /* Crossing the ring boundary with queued bytes is not an underrun. */
    assert(hda_audio_write(samples, sizeof(dma)) == sizeof(dma));
    w32(SD_LPIB, 3840);
    assert(hda_audio_write(samples, 512) == 512);
    w32(SD_LPIB, 128);
    hda_poll();
    assert(s_streaming && sys_audio_position() == 22);
    w32(SD_LPIB, 704);
    hda_poll();
    assert(!s_streaming && sys_audio_position() == 24);
    hda_audio_close();
    assert(!s_streaming && sys_audio_position() == 24);
    assert(sys_audio_stop() == 0 && sys_audio_position() == 0);

    /* Keep the ring full across 4 GiB of playback. At close the write
     * offset is also the next byte to play, so no space can be cleared yet. */
    w32(SD_LPIB, 0);
    assert(hda_audio_write(samples, sizeof(dma)) == sizeof(dma));
    const uint64_t played = UINT64_C(1) << 32;
    for (uint64_t pos = 2048; pos <= played; pos += 2048) {
        w32(SD_LPIB, pos % sizeof(dma));
        assert(hda_audio_write(samples, 2048) == 2048);
    }
    assert(sys_audio_position() == played / 192);
    hda_audio_close();
    assert(memcmp(dma, samples, sizeof(dma)) == 0);
    w32(SD_LPIB, 1920);
    hda_poll();
    for (unsigned i = 0; i < sizeof(dma); i++)
        assert(dma[i] == (i < 1920 ? 0 : samples[i]));
    w32(SD_LPIB, 0);
    hda_poll();
    assert(!s_streaming && sys_audio_position() == (played + sizeof(dma)) / 192);

    /* Silence after the last sample must wrap without erasing queued data. */
    assert(hda_audio_write(samples, sizeof(dma) - 4) == sizeof(dma) - 4);
    w32(SD_LPIB, 1920);
    hda_poll();
    hda_audio_close();
    for (unsigned i = 0; i < sizeof(dma); i++)
        assert(dma[i] == (i < 1920 || i >= sizeof(dma) - 4 ? 0 : samples[i]));
    assert(sys_audio_stop() == 0);

    /* A disk-heavy launch can hold up the producer for two seconds.
     * Start at the same 128 KiB watermark, then let the device consume
     * two seconds with no refill and verify it hasn't lapped the writer. */
    static uint8_t ring[MAX_AUDIO_PAGES * 4096], cue[48000 * 4 * 2 + 4];
    static hda_bdl_entry_t desc[MAX_AUDIO_PAGES];
    assert(sizeof(ring) >= sizeof(cue));
    s_buf = ring;
    s_buf_bytes = sizeof(ring);
    s_bdl = desc;
    w32(SD_LPIB, 0);
    memset(cue, 0x37, sizeof(cue));
    assert(hda_audio_write(cue, 131068) == 131068 && !s_streaming);
    assert(hda_audio_write(cue, 4) == 4 && s_streaming);
    assert(m32(SD_CBL) == sizeof(ring) && m16(SD_LVI) == MAX_AUDIO_PAGES - 1);
    assert(hda_audio_write(cue + 131072, sizeof(cue) - 131072) == sizeof(cue) - 131072);
    assert(memcmp(ring, cue, sizeof(cue)) == 0);
    w32(SD_LPIB, 384000);
    hda_poll();
    assert(sys_audio_position() == 2000 && s_streaming);
    hda_audio_close();
    w32(SD_LPIB, sizeof(cue));
    hda_poll();
    assert(!s_streaming && sys_audio_position() == 2000);

    /* A previous RUN that won't clear must not be mistaken for a reset.
     * No new descriptors may be installed until the old stream stops. */
    assert(hda_audio_write(samples, 4) == 4);
    w32(SD_CTL, SDCTL_RUN);
    w32(SD_CBL, 1234);
    assert(hda_audio_write(cue, 131072) == -EIO);
    assert(s_dead && !s_streaming && m32(SD_CBL) == 1234);
    hda_audio_close();
    assert(!s_streaming);
    assert(hda_audio_write(cue, 131072) == 131072 && s_streaming && !s_dead);
    assert(sys_audio_stop() == 0);

    s_route.dac = 2;
    s_route.pin = 3;
    s_route.volume_node = s_route.dac;
    s_route.can_mute = 1;
    s_route.unity = 40;
    replies = 1;
    assert(sys_audio_volume(25) == 0 && !replies);
    assert(command == (2u << 20 | VERB_SET_AMP | 0xB00Au));
    replies = 1;
    assert(sys_audio_volume(120) == 0 && command == (2u << 20 | VERB_SET_AMP | 0xB028u));
    replies = 1;
    assert(sys_audio_volume(0) == 0 && command == (2u << 20 | VERB_SET_AMP | 0xB080u));
    assert(sys_audio_volume(50) == SYS_ERR(EIO)); /* DAC never replied */
    uint32_t last = m32(HDA_ICOI);
    assert(sys_audio_volume(20) == SYS_ERR(EIO)); /* controller still busy */
    assert(m32(HDA_ICOI) == last);
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-hda-write-") as tmp:
    source = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    strip_unused = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffunction-sections",
        "-fdata-sections", "-fsanitize=undefined", "-fno-sanitize-recover=all",
        strip_unused,
    ]
    command += [
        f"-Ikernel/{d}"
        for d in ("arch/x86_64", "cap", "core", "drivers", "include", "mm", "sched", "signal")
    ]
    for program in (
        HARNESS,
        HEADER + '#include "hda_stub.c"\n' + X86 + NO_DEVICE,
        HEADER + NON_X86 + NO_DEVICE,
    ):
        source.write_text(program)
        subprocess.run([*command, str(source), "-o", str(binary)], cwd=ROOT, check=True)
        subprocess.run([str(binary)], check=True, timeout=10)

print("Audio controls, availability, short writes, 4 GiB playback, close and underrun recovery: PASS")
