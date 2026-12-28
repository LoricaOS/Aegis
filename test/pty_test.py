#!/usr/bin/env python3
"""Exercise both PTY rings and the real tty and wait-queue code on the host."""

from c_source import ROOT, run_host_c


program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef __unused /* Darwin macro conflicts with k_stat_t. */
#define AEGIS_SPINLOCK_H
#define AEGIS_SCHED_H
#define AEGIS_PROC_H
#define AEGIS_UACCESS_USER_H
#define ARCH_H
#define SPINLOCK_INIT 0
#define TASK_ZOMBIE 3
typedef int spinlock_t, irqflags_t;
#include "kernel/fs/fd_table.h"
#include "kernel/signal/signal.h"
#include "kernel/cap/cap.h"

static spinlock_t sched_lock;
static int held, pending, wakes, blocks, signals, ttou;
static void spin_lock(spinlock_t *lock) {
    assert(!*lock && (lock != &sched_lock || !held));
    *lock = 1; held++;
}
static void spin_unlock(spinlock_t *lock) {
    assert(*lock && held); *lock = 0; held--;
}
static int spin_lock_irqsave(spinlock_t *lock) { spin_lock(lock); return 0; }
static void spin_unlock_irqrestore(spinlock_t *lock, int flags) {
    assert(!flags); spin_unlock(lock);
}
typedef struct aegis_task_t {
    int is_user, state, read_nonblock, write_nonblock;
    uint64_t sleep_deadline;
    struct aegis_task_t *next;
} aegis_task_t;
typedef struct {
    aegis_task_t task;
    uint32_t pid, pgid, sid;
    uint64_t signal_mask;
    k_sigaction_t sigactions[64];
    cap_slot_t caps[CAP_TABLE_SIZE];
    fd_table_t *fd_table;
} aegis_process_t;
static fd_table_t table;
static aegis_process_t process = {.task.is_user=1, .fd_table=&table, .pgid=1};
static aegis_task_t *sched_current(void) { return &process.task; }
static void sched_block(void);
static void sched_wake_locked(aegis_task_t *t) {
    assert(sched_lock && t == sched_current()); wakes++;
}
static uint64_t arch_clock_mono_ns(void) { return 0; }
static uint64_t arch_get_ticks(void) { return 0; }
int signal_check_pending(void) { return pending; }
void signal_send_pgrp(uint32_t pgid, int signo) {
    assert(!held && pgid == 1);
    if (signo == SIGTTOU) ttou++;
    else { assert(signo == SIGINT); signals++; }
}
static int has_input_fd;
int kbd_vfs_has_input_fd(void) { return has_input_fd; }
int cap_check(const cap_slot_t *c, uint32_t n, uint32_t k, uint32_t r) {
    (void)c; (void)n; (void)k; (void)r; return -ENOCAP;
}
#define copy_from_user_checked(dst, src) (memcpy(dst, (void *)(src), sizeof(*dst)), 1)
#define copy_to_user_checked(dst, src) (memcpy((void *)(dst), src, sizeof(*src)), 1)
#include "kernel/sched/waitq.c"
#include "kernel/tty/tty.c"
#include "kernel/tty/pty.c"

enum { CAPACITY = PTY_BUF_SIZE - 1, IN = 1, OUT = 4, HUP = 16 };
static vfs_file_t master, slave;
static pty_pair_t *pair;
static char fill[CAPACITY], data[CAPACITY];
static int put(vfs_file_t f, const char *bytes, int n) {
    return f.ops->write(f.priv, bytes, n);
}
static int get(vfs_file_t f, int n) {
    return f.ops->read(f.priv, data, 0, n);
}
static int events(vfs_file_t f) { return f.ops->poll(f.priv); }
static void open_pair(void) {
    assert(!held && !pending);
    assert(ptmx_open(0, &master) == 0);
    pair = master.priv;
    pair->locked = 0;
    table.fds[0] = master;
    assert(pts_open(pair->index, 0400, &slave) == 0);
    assert(events(master) == OUT && events(slave) == OUT);
}

/* Run a peer operation at each sleep. Each must wake the linked waiter,
 * including the second read needed to fit CRLF in a previously full ring. */
static enum { DRAIN_OUTPUT, DRAIN_INPUT, FLUSH_INPUT, CLOSE_MASTER, CLOSE_SLAVE } action;
static void sched_block(void) {
    int before = wakes;
    assert(!held && !process.task.read_nonblock && ++blocks <= 6);
    switch (action) {
    case DRAIN_OUTPUT: assert(get(master, 1) == 1 && data[0] == 'A'); break;
    case DRAIN_INPUT: assert(get(slave, 1) == 1 && data[0] == 'A'); break;
    case FLUSH_INPUT: {
        k_termios_t term = pair->tty.termios;
        assert(tty_ioctl(&pair->tty, TCSETSF, (uintptr_t)&term) == 0);
        break;
    }
    case CLOSE_MASTER: master.ops->close(pair); break;
    case CLOSE_SLAVE: slave.ops->close(pair); break;
    }
    assert(wakes == before + 1 && !held);
}

static void read_retries(void) {
    open_pair();
    /* The pending signal interrupts the wait after the queued prefix.
     * A retry can still edit it and must not echo the prefix twice. */
    assert(put(master, "taX", 3) == 3);
    pending = 1;
    assert(get(slave, 8) == -EINTR && !(events(slave) & IN));
    pending = 0;
    assert(put(master, "\177p\r", 3) == 3);
    assert(get(slave, 2) == 2 && !memcmp(data, "ta", 2));
    assert(events(slave) & IN);
    assert(get(slave, 8) == 2 && !memcmp(data, "p\n", 2));
    assert(!(events(slave) & IN));
    assert(get(master, 16) == 8 && !memcmp(data, "taX\b \bp\n", 8));

    /* Nonblocking retries wait for a delimiter, including a configured
     * EOF. An EOF on an empty line is consumed exactly once. */
    process.task.read_nonblock = 1;
    pair->tty.termios.c_lflag = K_ICANON;
    pair->tty.termios.c_cc[K_VEOF] = '!';
    assert(put(master, "ab", 2) == 2);
    assert(get(slave, 1) == -EAGAIN && !(events(slave) & IN));
    assert(get(slave, 8) == -EAGAIN && !pair->slave_waiters.head);
    assert(put(master, "c!!D\n", 5) == 5);
    assert(get(slave, 8) == 3 && !memcmp(data, "abc", 3));
    assert(get(slave, 8) == 0);
    assert(get(slave, 8) == 2 && !memcmp(data, "D\n", 2));
    assert(get(slave, 1) == -EAGAIN);

    /* Even a long line has room for its newline. */
    int limit = sizeof(pair->tty.linebuf);
    assert(put(master, fill, limit) == limit);
    assert(get(slave, CAPACITY) == -EAGAIN);
    assert(put(master, "\n", 1) == 1);
    assert(get(slave, CAPACITY) == limit);
    assert(!memcmp(data, fill, limit - 1) && data[limit - 1] == '\n');

    /* Switching modes without a flush releases the buffered prefix
     * before new raw bytes. TCSETSF discards the prefix instead. */
    k_termios_t term = pair->tty.termios;
    assert(put(master, "old", 3) == 3 && get(slave, 8) == -EAGAIN);
    assert(tty_ioctl(&pair->tty, TCSETSF, (uintptr_t)&term) == 0);
    assert(put(master, "ab", 2) == 2 && get(slave, 8) == -EAGAIN);
    term.c_lflag = 0;
    assert(tty_ioctl(&pair->tty, TCSETS, (uintptr_t)&term) == 0);
    assert(events(slave) & IN);
    assert(put(master, "r", 1) == 1);
    assert(get(slave, 8) == 2 && !memcmp(data, "ab", 2));
    assert(get(slave, 1) == 1 && data[0] == 'r');
    assert(get(slave, 1) == -EAGAIN);
    pair->tty.termios.c_cc[K_VMIN] = 0;
    assert(get(slave, 1) == 0 && !blocks);
    process.task.read_nonblock = 0;
    master.ops->close(pair);
    slave.ops->close(pair);
}

int main(void) {
    /* Plain raw and canonical readers must keep the original console keys. */
    tty_t console = {0};
    assert(!tty_console_alttab());
    tty_set_console(&console);
    assert(!tty_console_alttab());
    k_termios_t mode = { .c_lflag = K_ALTTAB | K_ICANON };
    has_input_fd = 1;
    assert(!tty_ioctl(&console, TCSETS, (uintptr_t)&mode));
    assert(!tty_console_alttab());
    mode.c_lflag &= ~K_ICANON;
    assert(!tty_ioctl(&console, TCSETS, (uintptr_t)&mode));
    assert(tty_console_alttab());
    mode.c_lflag = 0;
    assert(!tty_ioctl(&console, TCSETS, (uintptr_t)&mode));
    assert(!tty_console_alttab());
    tty_set_console(NULL);
    has_input_fd = 0;

    memset(fill, 'A', sizeof(fill));
    read_retries();
    open_pair();
    process.task.write_nonblock = 1;
    assert(put(slave, fill, CAPACITY) == CAPACITY && !(events(slave) & OUT));
    assert(put(slave, "Z", 1) == -EAGAIN && !blocks);
    assert(get(master, 1) == 1 && data[0] == 'A' && (events(slave) & OUT));
    assert(put(slave, "\n", 1) == -EAGAIN);
    assert(put(slave, "Z", 1) == 1 && !(events(slave) & OUT));
    assert(get(master, CAPACITY) == CAPACITY);
    assert(!memcmp(data, fill, CAPACITY - 1) && data[CAPACITY-1] == 'Z');
    assert(put(slave, fill, CAPACITY - 4) == CAPACITY - 4);
    assert(put(slave, "B\nCD\n", 5) == 3);
    assert(get(master, CAPACITY) == CAPACITY);
    assert(!memcmp(data + CAPACITY - 4, "B\r\nC", 4));
    assert(put(slave, fill, CAPACITY - 2) == CAPACITY - 2);
    assert(put(slave, "B\nC", 3) == 1);
    pair->tty.termios.c_oflag = 0;
    assert(put(slave, "\n", 1) == 1 && put(slave, "C", 1) == -EAGAIN);
    assert(get(master, CAPACITY) == CAPACITY && !memcmp(data + CAPACITY - 2, "B\n", 2));
    pair->tty.termios.c_oflag = K_OPOST | K_ONLCR;

    /* Canonical echo must never sleep or acquire sched_lock inside tty_global_lock. */
    process.task.write_nonblock = 0;
    assert(put(master, "E\n", 2) == 2 && get(slave, 2) == 2 && get(master, 2) == 2);
    assert(!memcmp(data, "E\n", 2));
    assert(put(slave, fill, CAPACITY) == CAPACITY);
    assert(put(master, "F\n", 2) == 2 && get(slave, 2) == 2 && !blocks);
    pending = 1;
    assert(put(slave, "Z", 1) == -EINTR && !pair->slave_waiters.head);
    pending = 0;
    action = DRAIN_OUTPUT;
    assert(put(slave, "\n", 1) == 1 && blocks == 2);
    assert(get(master, CAPACITY) == CAPACITY && !memcmp(data + CAPACITY - 2, "\r\n", 2));
    assert(put(slave, fill, CAPACITY) == CAPACITY);
    action = CLOSE_MASTER;
    assert(put(slave, "Z", 1) == -EIO && blocks == 3);
    assert((events(slave) & (OUT|HUP)) == HUP && !pair->slave_waiters.head);
    slave.ops->close(pair);

    /* A live terminal enforces TOSTOP. An existing hangup takes priority. */
    open_pair();
    pair->tty.termios.c_lflag |= K_TOSTOP;
    pair->tty.fg_pgrp = process.pgid + 1;
    assert(put(slave, "B", 1) == -EINTR && ttou == 1);
    master.ops->close(pair);
    assert(put(slave, "B", 1) == -EIO && ttou == 1);
    slave.ops->close(pair);

    open_pair();
    pair->tty.termios.c_lflag = K_ISIG;
    pair->tty.fg_pgrp = process.pgid;
    process.task.write_nonblock = 1;
    assert(put(master, fill, CAPACITY) == CAPACITY && !(events(master) & OUT));
    assert(put(master, "Z", 1) == -EAGAIN);
    assert(put(master, "\003Z", 2) == 1 && signals == 1);
    process.task.write_nonblock = 0;
    pending = 1;
    assert(put(master, "Z", 1) == -EINTR && !pair->master_waiters.head);
    pending = 0;
    action = DRAIN_INPUT;
    assert(put(master, "ZY", 2) == 1 && blocks == 4);
    action = FLUSH_INPUT;
    assert(put(master, "Z", 1) == 1 && blocks == 5 && (events(master) & OUT));
    assert(get(slave, 1) == 1 && data[0] == 'Z');
    assert(put(master, fill, CAPACITY) == CAPACITY);
    action = CLOSE_SLAVE;
    assert(put(master, "Z", 1) == -EIO && blocks == 6);
    assert((events(master) & (OUT|HUP)) == HUP && !pair->master_waiters.head);
    master.ops->close(pair);
    assert(!held && !pair->in_use);
}
'''

includes = []
for path in ("core", "fs", "sched", "proc", "cap", "signal", "arch/x86_64"):
    includes += ["-iquote", ROOT / "kernel" / path]
run_host_c(program, "-I", ROOT, *includes, "-O1", "-fsanitize=address,undefined")
print("PTY read retries, readiness, atomic newline expansion, partial writes and writer wakeups: ok")
