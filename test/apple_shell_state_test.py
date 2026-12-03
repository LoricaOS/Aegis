#!/usr/bin/env python3
"""Run the actual software-terminal scope guards; never touch a target."""
from apple_suite_state_test import prefix, body, main, run_cases

# Reuse the existing actual-source harness, adding only descriptor-table mocks.
# Runtime timing is tested separately; these calls use the masked host frame.
prefix = "#define APPLE_SHELL_CHECKPOINT 1\n" + prefix
prefix = prefix.replace("typedef struct aegis_process {", r'''
typedef unsigned irqflags_t;
struct fd_table { unsigned lock; struct { void *ops; } fds[PROC_MAX_FDS]; };
static struct fd_table table;
static irqflags_t spin_lock_irqsave(unsigned *p) { (void)p; return 0; }
static void spin_unlock_irqrestore(unsigned *p, irqflags_t f) { (void)p; (void)f; }
typedef struct aegis_process {
    struct fd_table *fd_table;
''')
setup = main[main.index("static void setup"):main.index("int main(")]
setup = setup.replace("process.pid=process.tgid=pid;",
                      "process.pid=process.tgid=pid; process.fd_table=&table;")
shell_main = r'''
int main(int argc, char **argv) {
    assert(argc==2);
    const char *name=argv[1];
    setup(2);
    apple_suite_report.stage=2; apple_suite_report.owner=2;
    cpu_state_t *s=(cpu_state_t *)(stack+4096);
    s->spsr=0x3c0; s->elr=0x400100; s->sp_el0=AEGIS_USER_STACK_TOP-1024;
    s->x[8]=63; s->x[0]=0;
    if (!strcmp(name,"pipe-input")) pending[2].fds[0]=17;
    if (!strcmp(name,"pty-input")) pending[2].fds[0]=8;
    if (!strcmp(name,"dup-input")) s->x[8]=23;
    if (!strcmp(name,"pty-path")) {
        assert(path_kind((uintptr_t)"/dev/pts/0",1)==8); return 0;
    }
    if (!strcmp(name,"exec-other")) {
        s->x[8]=221; s->x[0]=(uintptr_t)"/run/aegis-shell-file";
    }
    if (!strcmp(name,"exec-malformed")) {
        s->x[8]=221; s->x[0]=(uintptr_t)"/bin/stsh";
    }
    if (!strncmp(name,"mmap-",5)) {
        s->x[8]=222; s->x[0]=0x500000; s->x[1]=4096;
        s->x[2]=0; s->x[3]=0x32; s->x[4]=UINT64_MAX;
        if (!strcmp(name,"mmap-executable")) s->x[2]=5;
        if (!strcmp(name,"mmap-file")) s->x[4]=3;
        if (!strcmp(name,"mmap-oversized")) s->x[1]=16*1024*1024+1;
    }
    if (!strcmp(name,"pty-unowned-success") || !strcmp(name,"pty-owned-success")) {
        s->x[8]=56; s->x[0]=-100ULL; s->x[1]=(uintptr_t)"/dev/pts/0"; s->x[2]=2;
        if (!strcmp(name,"pty-owned-success")) pending[2].fds[3]=7;
        apple_suite_before_sync(s,0x15ULL<<26);
        s->x[0]=4; apple_suite_syscall_result(s); assert(pending[2].fds[4]==8); return 0;
    }
    if (!strcmp(name,"pipe-pair")) {
        int pair[]={3,4}; pending[2].nr=59; pending[2].a=(uintptr_t)pair;
        s->x[0]=0; apple_suite_syscall_result(s);
        assert(pending[2].fds[3]==17 && pending[2].fds[4]==17); return 0;
    }
    if (!strcmp(name,"fork-fds")) {
        pending[2].nr=220; pending[2].fds[0]=17; pending[2].fds[3]=8;
        s->x[0]=3; apple_suite_syscall_result(s);
        assert(pending[3].fds[0]==17 && pending[3].fds[3]==8 && !exec_baseline[3]); return 0;
    }
    if (!strcmp(name,"dup-fds")) {
        pending[2].nr=24; pending[2].a=3; pending[2].fds[3]=17;
        s->x[0]=0; apple_suite_syscall_result(s); assert(pending[2].fds[0]==17); return 0;
    }
    if (!strcmp(name,"exec-closed-fds")) {
        pending[2].nr=221; pending[2].fds[3]=pending[2].fds[4]=17;
        table.fds[4].ops=&table;
        strcpy(process.exe_path,"/bin/configure");
        s->x[0]=0; s->elr=0x400000;
        apple_suite_syscall_result(s);
        assert(!pending[2].fds[3] && pending[2].fds[4]==17); return 0;
    }
    if (!strcmp(name,"ioctl-master") || !strcmp(name,"ioctl-hardware")) {
        s->x[8]=29; s->x[0]=3; s->x[1]=0x80045430;
        pending[2].fds[3]=!strcmp(name,"ioctl-master")?7:16;
    }
    struct { int fd; uint16_t events, revents; } pollfd={0,0,0};
    struct { int64_t seconds,nanoseconds; } timeout={0,0};
    if (!strncmp(name,"poll-",5)) {
        s->x[8]=73; s->x[0]=(uintptr_t)&pollfd; s->x[1]=1; s->x[2]=(uintptr_t)&timeout;
        if (!strcmp(name,"poll-software")) pending[2].fds[0]=17;
        if (!strcmp(name,"poll-console")) pending[2].fds[0]=16;
        if (!strcmp(name,"poll-blocking")) { pending[2].fds[0]=17; timeout.seconds=1; }
    }
    struct { uint64_t base,length; } vector={4096,4097};
    if (!strncmp(name,"writev-",7)) {
        s->x[8]=66; s->x[0]=1; s->x[1]=(uintptr_t)&vector; s->x[2]=1;
        if (!strcmp(name,"writev-bounded")) vector.length=4096;
    }
    if (!strcmp(name,"hex-result") || !strcmp(name,"child-output")) {
        s->x[8]=64; s->x[0]=1; s->x[1]=(uintptr_t)"[S]a:0\n"; s->x[2]=7;
        apple_suite_report.next=10;
        if (!strcmp(name,"child-output")) apple_suite_report.owner=3;
        apple_suite_before_sync(s,0x15ULL<<26);
        assert(pending[2].result==!strcmp(name,"hex-result")); return 0;
    }
    apple_suite_before_sync(s,0x15ULL<<26);
    return 0;
}
'''
cases = {
    "input":79, "pipe-input":0, "pty-input":0, "dup-input":79, "pty-path":0,
    "pty-unowned-success":87, "pty-owned-success":0, "pipe-pair":0,
    "fork-fds":0, "dup-fds":0, "exec-closed-fds":0, "ioctl-master":0, "ioctl-hardware":79,
    "poll-input":79, "poll-console":79, "poll-blocking":79, "poll-software":0,
    "writev-oversized":79, "writev-bounded":0, "hex-result":0, "child-output":0,
    "exec-other":80, "exec-malformed":80, "mmap-guard":0,
    "mmap-executable":78, "mmap-file":78, "mmap-oversized":78,
}
if __name__ == "__main__":
    run_cases(prefix + body + setup + shell_main, cases)
    print(f"PASS: {len(cases)} actual software-fd/PTY/poll/output/authority scope cases")
