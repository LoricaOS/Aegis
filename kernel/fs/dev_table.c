/* Kernel character devices. The OS supplies regular files on the root filesystem. */
#include "dev_table.h"
#include "kbd_vfs.h"
#include "random.h"
#include "spinlock.h"
#include "usb_mouse.h"
#include "sched.h"
#include "proc.h"
#include "cap.h"
#include "../sched/waitq.h"
#include "../include/aegis_errno.h"
#include <stdint.h>
#ifdef __x86_64__
#include "hda.h"
#endif

/* ── /dev/urandom VFS device ────────────────────────────────────────────── */

static int
urandom_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    (void)priv; (void)off;
    if (len > 4096) len = 4096;
    if (random_get_bytes(buf, (size_t)len) != 0)
        return -EAGAIN;
    return (int)len;
}

static int
urandom_write_fn(void *priv, const void *buf, uint64_t len)
{
    /* Accept writes without mixing them into the pool. */
    (void)priv; (void)buf;
    return (int)(len > 256 ? 256 : len);
}

static void
urandom_close_fn(void *priv)
{
    (void)priv;
}

static int
urandom_stat_fn(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode  = S_IFCHR | 0666;
    st->st_ino   = 5;
    st->st_rdev  = makedev(1, 9);   /* Linux: /dev/urandom = 1:9 */
    st->st_dev   = 1;
    st->st_nlink = 1;
    return 0;
}

static const vfs_ops_t s_urandom_ops = {
    .read    = urandom_read_fn,
    .write   = urandom_write_fn,
    .close   = urandom_close_fn,
    .readdir = (void *)0,
    .dup     = (void *)0,
    .stat    = urandom_stat_fn,
    .poll    = (void *)0,
};

static vfs_file_t s_urandom_file = {
    .ops    = &s_urandom_ops,
    .priv   = (void *)0,
    .offset = 0,
    .size   = 0,
};

/* ── /dev/null VFS device ───────────────────────────────────────────────── */

static int
null_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    (void)priv; (void)buf; (void)off; (void)len;
    return 0;   /* always at EOF */
}

static int
null_write_fn(void *priv, const void *buf, uint64_t len)
{
    /* Discard everything, acknowledge the full length (cap to int range). */
    (void)priv; (void)buf;
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    return (int)len;
}

static void
null_close_fn(void *priv)
{
    (void)priv;
}

static int
null_stat_fn(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode  = S_IFCHR | 0666;
    st->st_ino   = 4;
    st->st_rdev  = makedev(1, 3);   /* Linux: /dev/null = 1:3 */
    st->st_dev   = 1;
    st->st_nlink = 1;
    return 0;
}

static const vfs_ops_t s_null_ops = {
    .read    = null_read_fn,
    .write   = null_write_fn,
    .close   = null_close_fn,
    .readdir = (void *)0,
    .dup     = (void *)0,
    .stat    = null_stat_fn,
    .poll    = (void *)0,
};

static vfs_file_t s_null_file = {
    .ops    = &s_null_ops,
    .priv   = (void *)0,
    .offset = 0,
    .size   = 0,
};

/* ── /dev/audio VFS device — PCM sink → HDA playback ────────────────────────
 * write() appends 48 kHz/16-bit/stereo PCM; close() drains the tail.
 * Without a playback device, nonempty writes fail with -ENODEV. */
static spinlock_t s_audio_ref_lock = SPINLOCK_INIT;
static uint32_t   s_audio_refs;

static void
audio_ref_fn(void *priv)
{
    (void)priv;
    irqflags_t flags = spin_lock_irqsave(&s_audio_ref_lock);
    s_audio_refs++;
    spin_unlock_irqrestore(&s_audio_ref_lock, flags);
}

static int
audio_write_fn(void *priv, const void *buf, uint64_t len)
{
    (void)priv;
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
#ifdef __x86_64__
    return hda_audio_write(buf, (uint32_t)len);
#else
    (void)buf;
    return len ? -ENODEV : 0;
#endif
}

static void
audio_close_fn(void *priv)
{
    (void)priv;
    irqflags_t flags = spin_lock_irqsave(&s_audio_ref_lock);
    if (s_audio_refs == 0) {
        spin_unlock_irqrestore(&s_audio_ref_lock, flags);
        return;
    }
    s_audio_refs--;
    if (s_audio_refs != 0) {
        spin_unlock_irqrestore(&s_audio_ref_lock, flags);
        return;
    }
#ifdef __x86_64__
    hda_audio_close();
#endif
    spin_unlock_irqrestore(&s_audio_ref_lock, flags);
}

static int
audio_stat_fn(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode  = S_IFCHR | 0666;
    st->st_ino   = 9;
    st->st_rdev  = makedev(14, 4);   /* Linux: /dev/audio = 14:4 */
    st->st_dev   = 1;
    st->st_nlink = 1;
    return 0;
}

static const vfs_ops_t s_audio_ops = {
    .read    = null_read_fn,          /* reads return EOF */
    .write   = audio_write_fn,
    .close   = audio_close_fn,
    .readdir = (void *)0,
    .dup     = audio_ref_fn,
    .stat    = audio_stat_fn,
    .poll    = (void *)0,
};

static vfs_file_t s_audio_file = {
    .ops    = &s_audio_ops,
    .priv   = (void *)0,
    .offset = 0,
    .size   = 0,
};

/* ── /dev/mouse VFS device ──────────────────────────────────────────────── */

extern waitq_t g_mouse_waiters;

static struct waitq *
mouse_get_waitq_fn(void *priv)
{
    (void)priv;
    return &g_mouse_waiters;
}

static int
mouse_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    (void)priv; (void)off;
    /* Pointer input is privileged. /dev/mouse was mode 0444 with NO capability
     * check at all, so any process could tap every mouse event system-wide —
     * enough to reconstruct on-screen PIN or password entry — and, because
     * mouse_poll CONSUMES from a shared ring, could starve the compositor of
     * its own input by draining it first. Compare /dev/console at 0600 and the
     * framebuffer behind CAP_KIND_FB.
     *
     * CAP_KIND_FB is the right gate rather than a new kind: whoever drives
     * scanout is exactly who should be reading pointer input, and lumen
     * already holds it. Mode also tightened to 0400 so the DAC agrees with the
     * capability. */
    {
        aegis_task_t *t = sched_current();
        if (t && t->is_user) {
            aegis_process_t *p = current_proc();
            if (cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_FB,
                          CAP_RIGHTS_READ) != 0)
                return -EACCES;
        }
    }
    uint32_t count = 0;
    uint32_t max_events = (uint32_t)(len / sizeof(mouse_event_t));

    if (max_events == 0) return 0;

    /* Non-blocking: drain available events only */
    mouse_event_t evt;
    while (count < max_events && mouse_poll(&evt)) {
        __builtin_memcpy((uint8_t *)buf + count * sizeof(mouse_event_t),
                         &evt, sizeof(mouse_event_t));
        count++;
    }

    if (count == 0) return -EAGAIN;
    return (int)(count * sizeof(mouse_event_t));
}

static void
mouse_close_fn(void *priv)
{
    (void)priv;
}

static int
mouse_stat_fn(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode  = S_IFCHR | 0400;   /* pointer input is privileged */
    st->st_ino   = 8;
    st->st_rdev  = makedev(13, 0);
    st->st_dev   = 1;
    st->st_nlink = 1;
    return 0;
}

/* Without this, /dev/mouse falls through the NULL-.poll "always ready" default,
 * so a compositor's idle poll() (which includes the mouse fd) returns instantly
 * every iteration and busy-loops a whole CPU core instead of sleeping. */
static uint16_t
mouse_poll_fn(void *priv)
{
    (void)priv;
    return mouse_has_data() ? 0x0001u : 0u;   /* POLLIN only when the ring has data */
}

static const vfs_ops_t s_mouse_ops = {
    .read      = mouse_read_fn,
    .write     = (void *)0,
    .close     = mouse_close_fn,
    .readdir   = (void *)0,
    .dup       = (void *)0,
    .stat      = mouse_stat_fn,
    .poll      = mouse_poll_fn,
    .get_waitq = mouse_get_waitq_fn,
};

static vfs_file_t s_mouse_file = {
    .ops    = &s_mouse_ops,
    .priv   = (void *)0,
    .offset = 0,
    .size   = 0,
};

/* The same rows drive open, stat and the /dev directory listing. A NULL
 * name hides an alias from readdir. A NULL file supplies metadata only. */
typedef struct {
    const char       *path;
    const char       *name;
    const vfs_file_t *file;
    uint16_t          mode;
    uint32_t          ino;
    uint32_t          rdev;
} dev_special_t;

static const dev_special_t s_dev_table[] = {
    /* path,            name,      file,            mode,            ino, rdev */
    { "/dev/urandom",  "urandom", &s_urandom_file, S_IFCHR|0666, 5, makedev(1,9)  },
    { "/dev/random",   "random",  &s_urandom_file, S_IFCHR|0666, 5, makedev(1,9)  },
    { "/dev/null",     "null",    &s_null_file,    S_IFCHR|0666, 4, makedev(1,3)  },
    { "/dev/audio",    "audio",   &s_audio_file,   S_IFCHR|0666, 9, makedev(14,4) },
    { "/dev/mouse",    "mouse",   &s_mouse_file,   S_IFCHR|0400, 8, makedev(13,0) },
    /* The console aliases have stat metadata. Only /dev/tty is opened
     * here, through the caller's controlling terminal and access checks. */
    { "/dev/console",  "tty",     (const vfs_file_t *)0, S_IFCHR|0600, 2, makedev(5,1) },
    { "/dev/tty",      (const char *)0, (const vfs_file_t *)0, S_IFCHR|0600, 2, makedev(5,1) },
    { "/dev/stdin",    (const char *)0, (const vfs_file_t *)0, S_IFCHR|0600, 2, makedev(5,1) },
    { "/dev/stdout",   (const char *)0, (const vfs_file_t *)0, S_IFCHR|0600, 2, makedev(5,1) },
    { "/dev/stderr",   (const char *)0, (const vfs_file_t *)0, S_IFCHR|0600, 2, makedev(5,1) },
    /* stat-only row: ptmx_open() allocates a PTY master dynamically */
    { "/dev/ptmx",     (const char *)0, (const vfs_file_t *)0, S_IFCHR|0666, 6, makedev(5,2) },
    { (const char *)0, (const char *)0, (const vfs_file_t *)0, 0, 0, 0 } /* sentinel */
};

static int
dev_path_equal(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static const dev_special_t *
dev_lookup(const char *path)
{
    for (const dev_special_t *e = s_dev_table; e->path; e++)
        if (dev_path_equal(path, e->path)) return e;
    return (const dev_special_t *)0;
}

int
dev_table_stat(const char *path, k_stat_t *out)
{
    const dev_special_t *e = dev_lookup(path);
    if (!e) return -ENOENT;
    __builtin_memset(out, 0, sizeof(*out));
    out->st_mode  = e->mode;
    out->st_ino   = e->ino;
    out->st_rdev  = e->rdev;
    out->st_dev   = 1;
    out->st_nlink = 1;
    return 0;
}

static int
dir_stat_fn(void *priv, k_stat_t *st)
{
    (void)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev   = 1;
    st->st_ino   = 1;  /* /dev directory */
    st->st_nlink = 2;
    st->st_mode  = S_IFDIR | 0555;
    return 0;
}

static int
dir_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    (void)priv; (void)buf; (void)off; (void)len;
    return -EISDIR;
}

static void
dir_close_fn(void *priv)
{
    (void)priv;
}

static int
dev_dir_readdir_fn(void *priv, uint64_t index, char *name_out, uint8_t *type_out)
{
    (void)priv;
    const dev_special_t *e;
    uint64_t i = 0;
    for (e = s_dev_table; e->path; e++) {
        if (!e->name) continue;
        if (i == index) {
            const char *n = e->name;
            uint64_t j;
            for (j = 0; n[j]; j++) name_out[j] = n[j];
            name_out[j] = '\0';
            *type_out = 8; /* Preserve the existing /dev d_type. */
            return 0;
        }
        i++;
    }
    return -1; /* end of entries */
}

static const vfs_ops_t dev_dir_ops = {
    .read    = dir_read_fn,
    .write   = (void *)0,
    .close   = dir_close_fn,
    .readdir = dev_dir_readdir_fn,
    .dup     = (void *)0,
    .stat    = dir_stat_fn,
    .poll    = (void *)0,
};

int
dev_table_open(const char *path, vfs_file_t *out)
{
    if (dev_path_equal(path, "/dev")) {
        *out = (vfs_file_t){ .ops = &dev_dir_ops };
        return 0;
    }
    if (dev_path_equal(path, "/dev/tty"))
        return tty_open_current(out);

    const dev_special_t *e = dev_lookup(path);
    if (!e || !e->file) return -ENOENT;
    *out = *e->file;
    if (e->file == &s_audio_file)
        audio_ref_fn(out->priv);
    return 0;
}
