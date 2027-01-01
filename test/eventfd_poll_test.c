/* Host regression for eventfd readiness notifications (make test-eventfd-poll). */
#define _ANSI_SOURCE 1
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Darwin uses this name for an attribute in its system headers. */
#undef __unused

/* Replace privileged arch and current-task access, keeping the real spinlock,
 * wait queues, and fd dispatch. */
#define ARCH_H
#define AEGIS_SMP_H
static unsigned long arch_irq_save(void) { return 0; }
static void arch_irq_restore(unsigned long flags) { (void)flags; }
static void arch_pause(void) { abort(); }
void tlb_poll_incoming(void) { abort(); } /* no contention in this fixture */
static struct aegis_task_t *percpu_current(void);
uint64_t __uaccess_copy(void *dst, const void *src, uint64_t len);

#include "../kernel/fs/eventfd.c"
#include "../kernel/fs/fd_table.c"
#include "../kernel/sched/waitq.c"
#include "../kernel/syscall/fd_waitq.c"

static aegis_process_t process;
static unsigned freed;
spinlock_t sched_lock = SPINLOCK_INIT;

static struct aegis_task_t *percpu_current(void) { return (aegis_task_t *)&process; }
void *kva_alloc_pages(uint64_t n) { return calloc(n, AEGIS_PAGE_SIZE); }
void kva_free_pages(void *va, uint64_t n) {
    if (va == process.fd_table) {
        assert(n == FD_TABLE_PAGES);
        for (size_t i = 0; i < sizeof(fd_table_t); i += 4) {
            uint32_t word;
            __builtin_memcpy(&word, (char *)va + i, 4);
            assert(word == FD_TABLE_POISON);
        }
    }
    ++freed;
    free(va);
}
void printk(const char *fmt, ...) { (void)fmt; }
void panic_halt(const char *msg) { fputs(msg, stderr); abort(); }
int signal_fatal_pending(void) { return 0; }
void sched_block(void) { abort(); }
void sched_wake_locked(aegis_task_t *task) { task->wake_pending = 1; }

static void
check_reused_slot(void)
{
    fd_table_t *t = process.fd_table;
    int fd = (int)sys_eventfd2(0, 0);
    fd_pin_t pin;
    assert(fd >= 0 && fd_waitq_pin(fd, &pin));
    eventfd_t *original = pin.object.priv;
    assert(refcount_read(&original->refs) == 2);
    aegis_task_t poller = {0};
    waitq_entry_t entry = { .task = &poller };
    waitq_add(pin.q, &entry);

    /* A CLONE_FILES sibling closes and reuses the descriptor. */
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    vfs_file_t old = t->fds[fd];
    t->fds[fd] = (vfs_file_t){0};
    spin_unlock_irqrestore(&t->lock, fl);
    unsigned before = freed;
    old.ops->close(old.priv);
    assert(freed == before && refcount_read(&original->refs) == 1);
    assert((int)sys_eventfd2(1, 0) == fd);
    fd_object_pin_t current;
    assert(fd_table_pin_object(t, fd, &current));
    assert(current.priv != original && current.ops->poll(current.priv) == 5);
    assert(pin.object.ops->poll(original) == 4 && pin.q == &original->read_waiters);
    waitq_remove(pin.q, &entry);
    fd_waitq_unpin(&pin);
    assert(freed == before + 1 && !pin.q && !pin.object.ops && !pin.object.priv);
    fd_waitq_unpin(&pin);
    fd_table_unpin_object(&current);
    assert(freed == before + 1);
    assert(!fd_table_pin_object(t, -1, &current));
    assert(!current.ops && !current.priv);
}

static void
check_eventfd_wake(uint32_t flags)
{
    const uint16_t pollin = 0x0001, pollout = 0x0004;
    const uint64_t full = UINT64_MAX - 1;
    int fd = (int)sys_eventfd2(0, flags);
    assert(fd >= 0);

    fd_pin_t pin;
    assert(fd_waitq_pin(fd, &pin));
    const vfs_ops_t *ops = pin.object.ops;
    eventfd_t *event = pin.object.priv;
    aegis_task_t poller = {0}, writer = {0};
    waitq_entry_t poll_entry = { .task = &poller };
    waitq_entry_t write_entry = { .task = &writer };

    assert(ops->poll(event) == pollout);
    waitq_add(pin.q, &poll_entry);
    waitq_add(&event->write_waiters, &write_entry);

    assert(ops->write(event, &full, sizeof(full)) == sizeof(full));
    assert(ops->poll(event) == pollin);
    assert(poller.wake_pending);
    assert(!writer.wake_pending);
    poller.wake_pending = 0;

    /* No timer wakes the poller. Reading the saturated counter must do it. */
    uint64_t value;
    assert(ops->read(event, &value, 0, sizeof(value)) == sizeof(value));
    assert(poller.wake_pending && "eventfd read must wake POLLOUT pollers");
    assert(writer.wake_pending);
    assert(value == (flags ? 1 : full));
    assert(ops->poll(event) == (flags ? (pollin | pollout) : pollout));

    if (flags) {
        /* A second semaphore read frees space with no change in readiness. */
        poller.wake_pending = writer.wake_pending = 0;
        assert(ops->read(event, &value, 0, sizeof(value)) == sizeof(value));
        assert(!poller.wake_pending);
        assert(writer.wake_pending);
    }

    waitq_remove(&event->write_waiters, &write_entry);
    waitq_remove(pin.q, &poll_entry);
    fd_waitq_unpin(&pin);
}

int
main(void)
{
    process.fd_table = fd_table_alloc();
    assert(process.fd_table);
    check_eventfd_wake(0);
    check_eventfd_wake(EFD_SEMAPHORE);
    check_reused_slot();
    fd_table_unref(process.fd_table);
    puts("eventfd poll wakeups: PASS");
    return 0;
}
