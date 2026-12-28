#!/usr/bin/env python3
"""Focused source-level guard for descriptor lifetime regression fixes."""

from c_source import kernel_function as body

file_src = "kernel/syscall/sys_file.c"
dir_src = "kernel/syscall/sys_dir.c"
exec_src = "kernel/syscall/sys_exec.c"

for function, source in (
    ("sys_fstat", file_src),
    ("sys_lseek", file_src),
    ("sys_getdents64", dir_src),
):
    text = body(source, function)
    assert "fd_table_pin(" in text, f"{function} must pin before callbacks"
    assert "fd_table_unpin(" in text, f"{function} must release its pin"

assert "fd_table_set_offset(" in body(file_src, "sys_lseek"), (
    "lseek must publish through the identity-checked table helper"
)
assert "fd_table_advance_offset(" in body(dir_src, "sys_getdents64"), (
    "getdents must publish through the identity-checked table helper"
)

dup_low = body(file_src, "fd_dup_lowest")
dup_exact = body(file_src, "fd_dup_exact")
for function, text in (("fd_dup_lowest", dup_low), ("fd_dup_exact", dup_exact)):
    lock = text.index("spin_lock_irqsave")
    ref = text.index("source.ops->dup(source.priv)")
    install = text.index("table->fds[newfd] = source")
    unlock = text.index("spin_unlock_irqrestore", install)
    assert lock < ref < install < unlock, (
        f"{function} must reference and install the source under one table lock"
    )

assert dup_exact.index("source.ops->dup(source.priv)") < dup_exact.index(
    "replaced_ops  = table->fds[newfd].ops"
), "dup2 must retain the source before detaching an aliasing target"

dup3 = body(file_src, "sys_dup3")
assert "flags & ~0x80000ULL" in dup3, "dup3 must reject unsupported flags"
assert "fd_dup_exact" in dup3, "dup3 CLOEXEC installation must be atomic"

publish = body(file_src, "finish_open")
open_lock = publish.index("spin_lock_irqsave(&table->lock)")
open_install = publish.index("table->fds[fd] = *opened")
open_unlock = publish.index("spin_unlock_irqrestore(&table->lock")
assert open_lock < open_install < publish.index("table->opening[fd] = 0") < open_unlock
assert publish.index("opened->flags = flags") < open_lock
assert "open_kernel_path(" in body(file_src, "sys_open")
for name, backend in (("open_kernel_path", "vfs_open_ex("), ("sys_openat", "vfs_openat_ext2(")):
    opening = body(file_src, name)
    call = opening.index(backend)
    assert opening.index("reserve_open(") < call < opening.index("opened.kflags", call)
    assert opening.index("opened.kflags", call) < opening.index("return finish_open(")

pipe2 = body(file_src, "sys_pipe2")
pipe_copy = pipe2.index("if (copy_to_user(")
pipe_lock = pipe2.index("spin_lock_irqsave(&proc->fd_table->lock)", pipe_copy)
read_install = pipe2.index("proc->fd_table->fds[rfd] = read_end")
write_install = pipe2.index("proc->fd_table->fds[wfd] = write_end")
pipe_unlock = pipe2.index("spin_unlock_irqrestore", write_install)
assert pipe2.index("spin_unlock_irqrestore") < pipe_copy < pipe_lock
assert pipe_lock < read_install < write_install < pipe_unlock
assert "spin_unlock_irqrestore" not in pipe2[read_install:write_install]
assert pipe2.index("g_pipe_read_ops.close(p)", pipe_unlock) > pipe_unlock
assert pipe2.index("g_pipe_write_ops.close(p)", pipe_unlock) > pipe_unlock

execve = body(exec_src, "sys_execve")
lock = execve.index("spin_lock_irqsave(&proc->fd_table->lock)")
detach = execve.index("__builtin_memset(slot", lock)
unlock = execve.index("spin_unlock_irqrestore(&proc->fd_table->lock", lock)
close = execve.index("ops->close(priv)")
assert lock < detach < unlock < close, "exec must close detached slots after unlocking"

spawn = body(exec_src, "sys_spawn")
parent_lock = spawn.index("spin_lock_irqsave(&parent->fd_table->lock)")
first_ref = spawn.index("source.ops->dup(source.priv)")
parent_unlock = spawn.index("spin_unlock_irqrestore(&parent->fd_table->lock")
child_install = spawn.index("child->fd_table->fds[fd_i] = source")
assert parent_lock < first_ref < parent_unlock < child_install

print("fd lifetime static checks: PASS")
