#!/usr/bin/env python3
"""Static regression guard for atomic descriptor-slot installation."""

from pathlib import Path

from c_source import function as body


root = Path(__file__).resolve().parents[1]

helper = body((root / "kernel/fs/fd_table.c").read_text(), "fd_table_install")
lock = helper.index("spin_lock_irqsave(&t->lock)")
find = helper.index("fd_first_free_locked(t, 0)")
install = helper.index("t->fds[fd] = *file")
unlock = helper.index("spin_unlock_irqrestore(&t->lock")
assert lock < find < install < unlock < helper.index("return fd;")

for path, function in (
    ("kernel/syscall/sys_disk.c", "layout_open"),
    ("kernel/fs/eventfd.c", "sys_eventfd2"),
    ("kernel/fs/memfd.c", "memfd_open_fd"),
    ("kernel/net/epoll.c", "epoll_open_fd"),
):
    text = body((root / path).read_text(), function)
    build = text.index("vfs_file_t file = {")
    assert build < text.index("fd_table_install(proc->fd_table, &file)"), function

eventfd = body((root / "kernel/fs/eventfd.c").read_text(), "sys_eventfd2")
assert eventfd.index("fd_table_install(") < eventfd.index("return (uint64_t)fd") < eventfd.index("eventfd_close_fn(e);")

print("fd install static checks: PASS")
