#!/usr/bin/env python3
"""Execute actual ordered bootstrap guard; reuse the main-entry guard mocks."""
import subprocess
import tempfile
from pathlib import Path
from apple_memory_handoff_test import ROOT, function
from apple_vigil_state_test import prefix, run_cases

run_cases()

source = (ROOT / "kernel/arch/arm64/apple/kernel_vigil.c").read_text()
begin = source.index("volatile uint64_t apple_bootstrap_report[6]")
end = source.index("\n#endif", begin)
bootstrap = source[begin:end]
prefix = prefix.replace("assert(reason<=15);", "assert(reason<=17);")
begin = prefix.index("static int user_ptr_readable")
end = prefix.index("static _Noreturn void stop", begin)
prefix = prefix[:begin] + r'''
static int user_ptr_readable(uint64_t p,uint64_t n) { return p && n<=255; }
static int copy_from_user(void *out,const void *p,uint64_t n) {
    if (!p) return -1;
    memcpy(out,p,n); return 0;
}
''' + prefix[end:]
# These globals belong to the shared observer, not the continuation.
prefix = prefix.replace("static int marker,readable=1;", "")
prefix = prefix.replace('static const char good[]="[PROF] 1 ms vigil-enter\\n";', "")
prefix = prefix.replace("static const char *message=good;", "")
main = r'''
static cpu_state_t s;
static void call(uint64_t nr,uint64_t a,uint64_t b,uint64_t c,uint64_t result) {
    s.x[8]=nr; s.x[0]=a; s.x[1]=b; s.x[2]=c;
    apple_vigil_report.nr=nr;
    bootstrap_before(&s); s.x[0]=result; bootstrap_result(&s);
}
static void write_line(const char *text) {
    call(64,1,(uintptr_t)text,strlen(text),strlen(text));
}
int main(int argc,char **argv) {
    assert(argc==2);
    const char *n=argv[1];
    /* Reference otherwise-unused shared-observer mock globals. */
    (void)stack; (void)init; (void)sched_current; (void)vmm_pte_of_user_raw;
    (void)bootstrap_call;
    if(!strcmp(n,"fork")) { s.x[8]=220; bootstrap_before(&s); assert(0); }
    if(!strcmp(n,"exec")) { s.x[8]=221; bootstrap_before(&s); assert(0); }
    if(!strcmp(n,"input")) { s.x[8]=63; s.x[0]=0; bootstrap_before(&s); assert(0); }
    if(!strcmp(n,"bad-host")) {
        call(161,(uintptr_t)"wrong!",6,0,0); assert(0);
    }
    call(161,(uintptr_t)"lorica",6,0,!strcmp(n,"host-denied")?(uint64_t)-1:0);
    assert(apple_bootstrap_report[3]==1);
    const char *path=!strcmp(n,"device-open")?"/dev/console":"/proc/cmdline";
    call(56,(uint64_t)-100,(uintptr_t)path,
         !strcmp(n,"write-open")?1:0,!strcmp(n,"stdin-fd")?0:3);
    static const char line[]="aegis.appleprobe=14\n";
    call(63,!strcmp(n,"wrong-fd")?0:3,(uintptr_t)line,
         !strcmp(n,"long-read")?256:255,!strcmp(n,"empty-read")?0:sizeof(line)-1);
    call(57,3,0,0,0);
    if(!strcmp(n,"unexpected")) { s.x[8]=198; bootstrap_before(&s); assert(0); }
    if(!strcmp(n,"desktop")) call(48,(uint64_t)-100,(uintptr_t)"/bin/bastion",1,0);
    call(48,(uint64_t)-100,(uintptr_t)"/bin/bastion",1,(uint64_t)-2);
    call(113,1,0,0,0);
    write_line(!strcmp(n,"timestamp")?"[oops ms] vigil: ":"[123 ms] vigil: ");
    write_line(!strcmp(n,"message")?"other":"starting");
    write_line("\n");
    call(113,1,0,0,0);
    write_line("[124 ms] vigil: ");
    write_line(!strcmp(n,"mode")?"boot mode: graphical":"boot mode: text");
    write_line("\n");
    assert(0);
}
'''
cases = {"valid":70, "fork":86, "exec":86, "input":86, "bad-host":86,
         "host-denied":87, "device-open":86, "write-open":86, "stdin-fd":87,
         "wrong-fd":86, "long-read":86, "empty-read":87, "unexpected":86,
         "desktop":87, "timestamp":86, "message":86, "mode":86}
with tempfile.TemporaryDirectory(prefix="aegis-bootstrap-state-") as directory:
    path = Path(directory) / "check.c"
    binary = path.with_suffix("")
    path.write_text(prefix + bootstrap + main)
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT), str(path), "-o", str(binary)], check=True)
    for name, expected in cases.items():
        result = subprocess.run([str(binary), name], timeout=5)
        assert result.returncode == expected, (name, result.returncode, expected)
print(f"PASS: {len(cases)} actual ordered bootstrap/path/fd/output/refusal cases")
