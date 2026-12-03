#!/usr/bin/env python3
"""Actual interactive-only observer gates retain software fd/signal scope."""
from apple_shell_state_test import prefix, body, setup, run_cases

main = r'''
int main(int argc,char **argv) {
    assert(argc==2); const char *name=argv[1];
    setup(2); apple_suite_report.stage=2; apple_suite_report.owner=2;
    cpu_state_t *s=(cpu_state_t *)(stack+4096);
    s->spsr=0x3c0; s->elr=0x400100; s->sp_el0=AEGIS_USER_STACK_TOP-1024;
    uint64_t handler=1;
    s->x[8]=134; s->x[0]=22; s->x[1]=(uintptr_t)&handler; s->x[3]=8;
    if (!strcmp(name,"signal-child")) s->x[0]=17;
    if (!strcmp(name,"signal-other")) s->x[0]=9;
    if (!strcmp(name,"signal-handler")) handler=0x400000;
    if (!strcmp(name,"signal-size")) s->x[3]=16;
    if (!strncmp(name,"tty-",4)) {
        s->x[8]=29; s->x[0]=3;
        pending[2].fds[3]=!strcmp(name,"tty-hardware")?16:8;
        s->x[1]=0x5410;
        if (!strcmp(name,"tty-raw")) s->x[1]=0x5404;
        if (!strcmp(name,"tty-claim")) s->x[1]=0x540e;
        if (!strcmp(name,"tty-other")) s->x[1]=0x5412;
    }
    if (!strcmp(name,"hardware-input")) { s->x[8]=63; s->x[0]=0; }
    apple_suite_before_sync(s,0x15ULL<<26); return 0;
}
'''
cases = {"signal-ignore":0,"signal-child":0,"signal-other":80,
         "signal-handler":80,"signal-size":80,"tty-raw":0,"tty-claim":0,
         "tty-foreground":0,"tty-other":79,"tty-hardware":79,"hardware-input":79}
run_cases("#define APPLE_INTERACTIVE_CHECKPOINT 1\n"+prefix+body+setup+main,cases)
print(f"PASS: {len(cases)} actual interactive signal/software-terminal scope cases")
