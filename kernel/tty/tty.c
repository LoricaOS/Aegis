#include "tty.h"
#include "pty.h"
#include "printk.h"
#include "../mm/uaccess_user.h"
#include "signal.h"
#include "proc.h"
#include "sched.h"
#include "spinlock.h"
#include "cap.h"
#include "kbd_vfs.h"
#include "arch.h"
#include <stdint.h>

static spinlock_t tty_global_lock = SPINLOCK_INIT;

/* sched_lock guards the scheduler's circular task list.  Declared in
 * sched.c; mirrored here the same way proc.c/signal.c/sys_identity.c reach
 * it.  Required by tty_pgrp_in_session() to walk processes safely.  Lock
 * ordering is sched_lock > tty_global_lock,
 * so any code that needs both MUST take sched_lock first and MUST NOT hold
 * tty_global_lock while taking sched_lock. */
extern spinlock_t sched_lock;

/*
 * tty_pgrp_in_session — POSIX tcsetpgrp() validity check.
 *
 * Returns 1 if some non-zombie user process has process-group id `pgid`
 * AND belongs to session `sid`; stopped jobs still count.  POSIX requires
 * the target process group of TIOCSPGRP to be non-empty in the same session
 * as the controlling terminal.  This both rejects bogus pgids and stops a
 * process from steering a tty toward a group outside its own session.
 *
 * Walks the scheduler task list under sched_lock (same pattern as
 * proc_find_by_pid / signal_send_pgrp).  MUST be called WITHOUT holding
 * tty_global_lock (sched_lock > tty_global_lock).
 */
static int
tty_pgrp_in_session(uint32_t pgid, uint32_t sid)
{
    if (pgid == 0)
        return 0;

    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_task_t *cur = sched_current();
    if (!cur) {
        spin_unlock_irqrestore(&sched_lock, fl);
        return 0;
    }

    int found = 0;
    aegis_task_t *t = cur;
    do {
        if (t->is_user && t->state != TASK_ZOMBIE) {
            aegis_process_t *p = (aegis_process_t *)t;
            if (p->pgid == pgid && p->sid == sid) {
                found = 1;
                break;
            }
        }
        t = t->next;
    } while (t != cur);

    spin_unlock_irqrestore(&sched_lock, fl);
    return found;
}

/* ── Console tty singleton (set by console driver) ───────────────── */

static tty_t *s_console_tty;

tty_t *tty_console(void)
{
    return s_console_tty;
}

/* Each keyboard contributes at most one Ctrl and one Shift. Sample at
 * pointer event creation so a release cannot change an enqueued click. */
static unsigned pointer_ctrl, pointer_shift;

void tty_pointer_keys(unsigned old, unsigned now)
{
    irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
    if ((old ^ now) & 1) {
        if (now & 1) ++pointer_ctrl;
        else if (pointer_ctrl) --pointer_ctrl;
    }
    if ((old ^ now) & 2) {
        if (now & 2) ++pointer_shift;
        else if (pointer_shift) --pointer_shift;
    }
    spin_unlock_irqrestore(&tty_global_lock, fl);
}

uint8_t tty_pointer_modifiers(void)
{
    irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
    uint32_t flags = s_console_tty ? s_console_tty->termios.c_lflag : 0;
    uint8_t bits = (pointer_ctrl ? 64 : 0) | (pointer_shift ? 128 : 0);
    spin_unlock_irqrestore(&tty_global_lock, fl);
    return (flags & (K_POINTER_MODS | K_ICANON)) == K_POINTER_MODS ? bits : 0;
}

int tty_console_alttab(void)
{
    irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
    uint32_t flags = s_console_tty ? s_console_tty->termios.c_lflag : 0;
    spin_unlock_irqrestore(&tty_global_lock, fl);
    return (flags & (K_ALTTAB | K_ICANON)) == K_ALTTAB;
}

/* Called by the console driver to register the console tty. */
void tty_set_console(tty_t *tty)
{
    s_console_tty = tty;
}

/* tty_receive_isig — receive-time signal-character processing.
 *
 * Called where bytes ENTER a tty's input path (kbd ring injection for the
 * console, master→slave ring for PTYs), BEFORE buffering.  Returns 1 if c
 * was a signal character that has been consumed (signal sent to the
 * foreground pgrp), 0 if the byte should be buffered normally.
 *
 * Without this, ISIG processing only happened in the tty READ loop, so a
 * foreground process that never reads stdin (e.g. `yes`) could not be
 * interrupted — the ^C sat in the input ring forever.
 *
 * Guards: ISIG must be enabled (raw-mode apps get the raw byte) and
 * fg_pgrp must be nonzero — in graphical mode the console tty has no
 * foreground pgrp and Lumen consumes the kbd ring directly; its control
 * bytes must never be stolen.
 *
 * Safe from ISR context (serial RX, PS/2 kbd, USB-HID-via-PIT): all of
 * these enter through an IDT interrupt gate, so IF=0 for the duration.
 *
 * Locking.  termios (c_lflag, c_cc[]) and fg_pgrp are mutated under
 * tty_global_lock by TCSETS* / TIOCSPGRP / the read+write paths.  Reading
 * them lock-free here raced a concurrent termios update and could observe a
 * torn c_cc[] entry or a stale/garbage fg_pgrp — signalling the wrong
 * process group, or none.  We therefore snapshot every field we need under
 * tty_global_lock into locals, drop the lock, and only THEN deliver the
 * signal.
 *
 * Why taking tty_global_lock here is deadlock-free:
 *   - Lock ordering is sched_lock > tty_global_lock.  signal_send_pgrp takes
 *     sched_lock, so it MUST run with tty_global_lock released — which it
 *     does (snapshot-then-deliver).  The two locks are never held nested, so
 *     no inversion is possible.
 *   - Self-deadlock on the ISR CPU is impossible: tty_global_lock is ALWAYS
 *     acquired via spin_lock_irqsave (IF=0 while held), and these callers
 *     reach us through an interrupt gate (IF=0).  Code that holds
 *     tty_global_lock cannot be interrupted on its own CPU, so the ISR can
 *     never find the lock held by the very thread it preempted.  (Same
 *     invariant signal_send_pgrp documents for sched_lock.)
 *   - The PTY caller (pty_master_write) is in syscall context and holds
 *     NEITHER tty_global_lock NOR pair->lock when it calls us, so the brief
 *     tty_global_lock here neither nests under nor inverts pair->lock.
 *
 * Callers must NOT hold their own ring locks (kbd_lock / pair->lock) here. */
int
tty_receive_isig(tty_t *tty, char c)
{
    uint8_t ch = (uint8_t)c;
    uint32_t lflag, fg;
    uint8_t cc_intr, cc_quit, cc_susp;
    int signum;
    irqflags_t fl;

    if (!tty)
        return 0;

    /* Consistent snapshot of the termios fields + fg_pgrp under the same
     * lock that writes them, so we never act on a half-updated termios. */
    fl = spin_lock_irqsave(&tty_global_lock);
    lflag   = tty->termios.c_lflag;
    fg      = tty->fg_pgrp;
    cc_intr = tty->termios.c_cc[K_VINTR];
    cc_quit = tty->termios.c_cc[K_VQUIT];
    cc_susp = tty->termios.c_cc[K_VSUSP];
    spin_unlock_irqrestore(&tty_global_lock, fl);

    /* ISIG disabled (raw app) or no foreground pgrp (graphical mode: Lumen
     * owns the kbd ring) → leave the byte for the ring. */
    if (!(lflag & K_ISIG) || fg == 0)
        return 0;

    if (ch == cc_intr)
        signum = SIGINT;
    else if (ch == cc_quit)
        signum = SIGQUIT;
    else if (ch == cc_susp)
        signum = SIGTSTP;
    else
        return 0;

    /* Deliver only after dropping tty_global_lock (sched_lock > tty_global_lock). */
    signal_send_pgrp(fg, signum);
    return 1;
}

tty_t *tty_find_controlling(uint32_t session_id)
{
    if (session_id == 0) return (tty_t *)0;
    tty_t *t;

    /* Check the console tty first. */
    if (s_console_tty && s_console_tty->session_id == session_id)
        return s_console_tty;
    /* Search the PTY pool. */
    t = pty_find_by_session(session_id);
    if (t)
        return t;
    return (tty_t *)0;
}

/* All controlling-terminal claim paths share this target ownership lock. */
int tty_claim(tty_t *tty, uint32_t sid, uint32_t pgid)
{
    if (!tty || sid == 0) return -1;
    /* spawn creates a fresh session while explicitly transferring stdio.
     * A delegated console holder may attach after the foreground controller
     * selects its pgrp; merely holding a background fd cannot steal a tty. */
    int delegated = 0;
    aegis_task_t *task = sched_current();
    if (tty == s_console_tty && task && task->is_user) {
        aegis_process_t *proc = (aegis_process_t *)task;
        delegated = proc->sid == sid && proc->pgid == pgid &&
                    kbd_vfs_has_input_fd();
    }
    irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
    int rc = -1;
    if (tty->session_id == 0 || tty->session_id == sid ||
        (delegated && tty->fg_pgrp == pgid)) {
        tty->session_id = sid;
        tty->fg_pgrp = pgid;
        rc = 0;
    }
    spin_unlock_irqrestore(&tty_global_lock, fl);
    return rc;
}

/* FB/WRITE already grants direct display/input access (see /dev/mouse).
 * A console login uses its controlling session or a delegated input fd. */
int tty_console_allowed(void)
{
    aegis_task_t *task = sched_current();
    if (!task || !task->is_user) return 1;
    aegis_process_t *proc = (aegis_process_t *)task;
    return (s_console_tty && s_console_tty->session_id != 0 &&
            s_console_tty->session_id == proc->sid) ||
           cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_FB,
                     CAP_RIGHTS_WRITE) == 0 || kbd_vfs_has_input_fd();
}

/* ── Defaults ────────────────────────────────────────────────────── */

void tty_init_defaults(tty_t *tty)
{
    __builtin_memset(tty, 0, sizeof(*tty));
    tty->termios.c_iflag = K_ICRNL;
    tty->termios.c_oflag = K_OPOST | K_ONLCR;
    tty->termios.c_lflag = K_ICANON | K_ECHO | K_ISIG;
    tty->termios.c_cc[K_VINTR]  = 0x03; /* Ctrl-C */
    tty->termios.c_cc[K_VQUIT]  = 0x1C; /* Ctrl-\ */
    tty->termios.c_cc[K_VERASE] = 0x7F; /* DEL */
    tty->termios.c_cc[K_VEOF]   = 0x04; /* Ctrl-D */
    tty->termios.c_cc[K_VSUSP]  = 0x1A; /* Ctrl-Z */
    tty->termios.c_cc[K_VMIN]   = 1;
    tty->termios.c_cc[K_VTIME]  = 0;
    tty->winsize = (k_winsize_t){ .rows = 25, .cols = 80 };
}

/* ── Foreground check ────────────────────────────────────────────── */

int tty_is_fg(tty_t *tty)
{
    aegis_task_t *task = sched_current();
    if (!task || !task->is_user) return 1;
    aegis_process_t *proc = (aegis_process_t *)task;
    if (tty == s_console_tty) {
        if (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_FB,
                      CAP_RIGHTS_WRITE) == 0)
            return 1;
        /* The foreground controller can select a spawned child's new session
         * when it has explicitly delegated the console input description.
         * Read/poll check that authority separately, outside tty locks. */
    } else if (tty->session_id != 0 && tty->session_id != proc->sid) return 0;
    return tty->fg_pgrp == 0 || proc->pgid == tty->fg_pgrp;
}

/* ── Echo helper ─────────────────────────────────────────────────── */

/* PTY output wakes the master via sched_lock. Emit only after dropping
 * tty_global_lock, using the echo setting observed for this character. */
static void tty_echo(tty_t *tty, uint32_t lflag, const char *s, uint32_t n)
{
    if (lflag & K_ECHO)
        tty->write_out(tty, s, n, 0);
}

/* ── Read ────────────────────────────────────────────────────────── */

int tty_read(tty_t *tty, char *buf, uint32_t len)
{
    uint32_t copied = 0;
    char ch;
    irqflags_t fl;

    if (len == 0)
        return 0;

    if (tty == s_console_tty && !tty_console_allowed())
        return -ENOCAP;
    if (!tty_is_fg(tty)) {
        aegis_process_t *proc = (aegis_process_t *)sched_current();
        if (proc->sigactions[SIGTTIN].sa_handler == SIG_IGN ||
            (proc->signal_mask & (1ULL << SIGTTIN)))
            return -5;  /* EIO: ignoring/blocking a signal grants no input */
        signal_send_pgrp(proc->pgid, SIGTTIN);
        return -4;
    }

    /* Snapshot termios flags under lock */
    fl = spin_lock_irqsave(&tty_global_lock);
    uint32_t lflag = tty->termios.c_lflag;
    uint32_t iflag = tty->termios.c_iflag;
    char cc_vintr  = (char)tty->termios.c_cc[K_VINTR];
    char cc_vsusp  = (char)tty->termios.c_cc[K_VSUSP];
    char cc_vquit  = (char)tty->termios.c_cc[K_VQUIT];
    char cc_veof   = (char)tty->termios.c_cc[K_VEOF];
    char cc_verase = (char)tty->termios.c_cc[K_VERASE];
    uint8_t vmin   = tty->termios.c_cc[K_VMIN];
    uint8_t vtime  = tty->termios.c_cc[K_VTIME];

    /* On a switch to raw mode, drain any earlier input first. */
    if (!(lflag & K_ICANON) && !tty->line_ready) {
        spin_unlock_irqrestore(&tty_global_lock, fl);
        /* VMIN=0 starts one first-byte timer for the entire read, even
         * when ISIG consumes a character. VTIME is in deciseconds. */
        uint64_t deadline = TTY_WAIT_FOREVER;
        if (!vmin)
            deadline = vtime && !sched_current()->read_nonblock
                     ? arch_clock_mono_ns() + vtime * 100000000ULL : 0;
        for (;;) {
            int rc = tty->read_raw(tty, &ch, deadline);
            if (rc <= 0)
                return rc;
            /* CR→NL if ICRNL */
            if ((iflag & K_ICRNL) && ch == '\r')
                ch = '\n';

            /* Signal generation in raw mode (ISIG without ICANON).
             * Consume the character and deliver the signal. */
            if (lflag & K_ISIG) {
                if (ch == cc_vintr) {
                    if (tty->fg_pgrp)
                        signal_send_pgrp(tty->fg_pgrp, SIGINT);
                    continue;
                }
                if (ch == cc_vsusp) {
                    if (tty->fg_pgrp)
                        signal_send_pgrp(tty->fg_pgrp, SIGTSTP);
                    continue;
                }
                if (ch == cc_vquit) {
                    if (tty->fg_pgrp)
                        signal_send_pgrp(tty->fg_pgrp, SIGQUIT);
                    continue;
                }
            }

            buf[0] = ch;
            return 1;
        }
    }

    /* EINTR/EAGAIN leave an editable prefix in linebuf. Only a completed
     * line can be delivered immediately, resuming after any short read. */
    uint32_t newline_echo = 0;
    while (!tty->line_ready) {
        spin_unlock_irqrestore(&tty_global_lock, fl);

        /* read_raw may block (sched_block) — lock is NOT held */
        int rc = tty->read_raw(tty, &ch, TTY_WAIT_FOREVER);
        if (rc <= 0)
            return rc;

        /* CR→NL translation */
        if ((iflag & K_ICRNL) && ch == '\r')
            ch = '\n';

        fl = spin_lock_irqsave(&tty_global_lock);
        uint32_t echo_flags = tty->termios.c_lflag;

        /* Signal generation (ISIG) */
        if ((lflag & K_ISIG) && (ch == cc_vintr || ch == cc_vsusp || ch == cc_vquit)) {
            int sig = ch == cc_vintr ? SIGINT : ch == cc_vsusp ? SIGTSTP : SIGQUIT;
            tty->line_len = 0;
            uint32_t fg = tty->fg_pgrp;
            spin_unlock_irqrestore(&tty_global_lock, fl);
            tty_echo(tty, echo_flags, sig == SIGINT ? "^C" : sig == SIGTSTP ? "^Z" : "^\\", 2);
            tty->write_out(tty, "\n", 1, 0);
            if (fg)
                signal_send_pgrp(fg, sig);
            return -4;
        }

        /* A bare EOF returns zero. After text it ends the line without
         * adding a byte. Keep the lock through the first copy below. */
        if (ch == '\n' || ch == cc_veof) {
            if (ch == '\n' && tty->line_len < sizeof(tty->linebuf)) {
                tty->linebuf[tty->line_len++] = '\n';
                newline_echo = echo_flags;
            }
            break;
        }

        /* Erase (backspace / DEL) */
        if (ch == cc_verase || ch == '\b') {
            int erased = tty->line_len > 0;
            if (erased)
                tty->line_len--;
            spin_unlock_irqrestore(&tty_global_lock, fl);
            if (erased)
                tty_echo(tty, echo_flags, "\b \b", 3);
        } else {
            /* Reserve one byte for the terminating newline. */
            int stored = (uint8_t)ch >= 0x20 && tty->line_len < sizeof(tty->linebuf) - 1;
            if (stored)
                tty->linebuf[tty->line_len++] = ch;
            spin_unlock_irqrestore(&tty_global_lock, fl);
            if (stored)
                tty_echo(tty, echo_flags, &ch, 1);
        }
        fl = spin_lock_irqsave(&tty_global_lock);
    }

    /* Copy to the caller's kernel buffer, resuming at the saved offset. */
    while (copied < len && tty->line_pos < tty->line_len) {
        buf[copied++] = tty->linebuf[tty->line_pos++];
    }
    if (tty->line_pos >= tty->line_len) {
        tty->line_len = 0;
        tty->line_pos = 0;
    }
    tty->line_ready = tty->line_len != 0;
    spin_unlock_irqrestore(&tty_global_lock, fl);
    tty_echo(tty, newline_echo, "\n", 1);
    return (int)copied;
}

/* ── Write ───────────────────────────────────────────────────────── */

int tty_write(tty_t *tty, const char *buf, uint32_t len)
{
    if (!len)
        return 0;

    /* SIGTTOU: background process writing with TOSTOP set */
    irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
    int tostop = (tty->termios.c_lflag & K_TOSTOP) && !tty_is_fg(tty);
    uint32_t oflag = tty->termios.c_oflag;
    spin_unlock_irqrestore(&tty_global_lock, fl);

    if (tostop) {
        aegis_task_t *t = sched_current();
        if (t && t->is_user) {
            aegis_process_t *proc = (aegis_process_t *)t;
            signal_send_pgrp(proc->pgid, SIGTTOU);
        }
        return -4; /* EINTR */
    }

    unsigned flags = sched_current()->write_nonblock ? 0 : TTY_WRITE_WAIT;
    if (!(oflag & K_OPOST) || !(oflag & K_ONLCR))
        return tty->write_out(tty, buf, len, flags);

    /* Count source bytes. A short span stops the write before the next
     * newline, and a newline counts only once both output bytes fit. */
    uint32_t done = 0;
    while (done < len) {
        uint32_t end = done;
        while (end < len && buf[end] != '\n')
            end++;
        if (end > done) {
            int rc = tty->write_out(tty, buf + done, end - done, flags);
            if (rc <= 0)
                return done ? (int)done : rc;
            done += (uint32_t)rc;
            if (done < end || done == len)
                break;
            flags = 0;
        }
        int rc = tty->write_out(tty, "\r\n", 2, flags | TTY_WRITE_ATOMIC);
        if (rc != 2)
            return done ? (int)done : (rc < 0 ? rc : -EIO);
        done++;
        flags = 0;
    }
    return (int)done;
}

/* ── Ioctl ───────────────────────────────────────────────────────── */

int tty_ioctl(tty_t *tty, uint32_t cmd, uint64_t arg)
{
    if (tty == s_console_tty && !tty_console_allowed())
        return -ENOCAP;

    /* TIOCSPGRP — set the foreground process group.
     *
     * The open tty fd scopes this operation; explicit baseline IPC/READ
     * authority permits job control only within the caller's tty session.
     * It grants neither process inspection nor control of unrelated ttys
     * or groups.  The legacy sys_setfg path retains its PROC_READ/WRITE
     * requirement.  Here the existing controlling-tty representation is
     * a nonzero tty->session_id matching the caller's sid, and the target
     * must be a non-empty group in that session.
     *
     * Handled here, BEFORE taking tty_global_lock, because the
     * session-membership walk needs sched_lock and the canonical lock
     * order is sched_lock > tty_global_lock.  User copies can fault and
     * must also complete before taking either spinlock. */
    if (cmd == TIOCSPGRP) {
        uint32_t val;
        if (!copy_from_user_checked(&val, arg))
            return -EFAULT;

        aegis_task_t *t = sched_current();
        if (!t || !t->is_user)
            return -1; /* EPERM — no user context */
        aegis_process_t *proc = (aegis_process_t *)t;

        /* Required even for uid 0 or a caller holding the tty fd. */
        if (cap_check(proc->caps, CAP_TABLE_SIZE,
                      CAP_KIND_IPC, CAP_RIGHTS_READ) < 0)
            return -1; /* EPERM */

        /* (a) tty must be the caller's controlling terminal. */
        if (tty->session_id == 0 || tty->session_id != proc->sid)
            return -1; /* EPERM — not the controlling tty */

        /* (b) target pgrp must be a non-empty group in this session. */
        if (!tty_pgrp_in_session(val, proc->sid))
            return -1; /* EPERM — no such group in session */

        irqflags_t pf = spin_lock_irqsave(&tty_global_lock);
        /* A concurrent claim must not redirect this update to another
         * session while the scheduler membership walk was in progress. */
        if (tty->session_id == 0 || tty->session_id != proc->sid) {
            spin_unlock_irqrestore(&tty_global_lock, pf);
            return -1;
        }
        tty->fg_pgrp = val;
        spin_unlock_irqrestore(&tty_global_lock, pf);
        return 0;
    }

    if (cmd == TIOCSCTTY) {
        aegis_task_t *t = sched_current();
        if (!t || !t->is_user) return -1;
        aegis_process_t *proc = (aegis_process_t *)t;
        if (proc->sid != proc->pid) return -1;
        tty_t *existing = tty_find_controlling(proc->sid);
        if (existing && existing != tty) return -1;
        return tty_claim(tty, proc->sid, proc->pgid);
    }

    /* User copies can fault. Snapshot getters under the lock and commit
     * setters only after a full copy, so faults cannot partially edit a tty. */
    switch (cmd) {
    case TCGETS: {
        k_termios_t term;
        irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
        __builtin_memcpy(&term, &tty->termios, sizeof(term));
        spin_unlock_irqrestore(&tty_global_lock, fl);
        return copy_to_user_checked(arg, &term) ? 0 : -EFAULT;
    }
    case TCSETS:
    case TCSETSW:
    case TCSETSF: {
        k_termios_t term;
        if (cmd == TCSETSF && !tty->flush_input)
            return -EOPNOTSUPP;
        if (!copy_from_user_checked(&term, arg))
            return -EFAULT;
        /* Writes go straight to the console or the PTY master's queue.
         * There is no pending tty output to drain for TCSETSW/TCSETSF. */
        irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
        if (cmd == TCSETSF) {
            /* Discarding input requires the same foreground access as
             * consuming it. Check after the potentially faulting copy. */
            if (!tty_is_fg(tty)) {
                spin_unlock_irqrestore(&tty_global_lock, fl);
                return -EPERM;
            }
            tty->flush_input(tty);
            tty->line_len = tty->line_pos = 0;
            tty->line_ready = 0;
        } else if (!(term.c_lflag & K_ICANON) && tty->line_len) {
            /* A switch to raw mode releases even an unfinished prefix. */
            tty->line_ready = 1;
        }
        tty->termios = term;
        spin_unlock_irqrestore(&tty_global_lock, fl);
        if (cmd == TCSETSF && tty->input_space)
            tty->input_space(tty);
        return 0;
    }
    case TIOCGPGRP: {
        irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
        uint32_t val = tty->fg_pgrp;
        spin_unlock_irqrestore(&tty_global_lock, fl);
        return copy_to_user_checked(arg, &val) ? 0 : -EFAULT;
    }
    case TIOCGWINSZ: {
        irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
        k_winsize_t ws = tty->winsize;
        spin_unlock_irqrestore(&tty_global_lock, fl);
        return copy_to_user_checked(arg, &ws) ? 0 : -EFAULT;
    }
    case TIOCSWINSZ: {
        k_winsize_t ws;
        if (!copy_from_user_checked(&ws, arg))
            return -EFAULT;
        irqflags_t fl = spin_lock_irqsave(&tty_global_lock);
        uint32_t fg = 0;
        if (__builtin_memcmp(&tty->winsize, &ws, sizeof(ws))) {
            tty->winsize = ws;
            fg = tty->fg_pgrp;
        }
        spin_unlock_irqrestore(&tty_global_lock, fl);
        if (fg)
            signal_send_pgrp(fg, SIGWINCH);
        return 0;
    }
    default:
        return -ENOTTY;
    }
}
