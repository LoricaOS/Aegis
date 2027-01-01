#!/usr/bin/env python3
"""Check exec/spawn argument storage, partial copies, limits and cleanup."""
from c_source import ROOT, enclosing_block, kernel_function, run_host_c

header = (ROOT / "kernel/syscall/sys_impl.h").read_text()
code = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define USER_ADDR_MAX (UINT64_MAX >> 1)
static int pages, fail, calls;
static void *kva_alloc_pages(unsigned n) {
    if (++calls == fail) return NULL;
    pages += n;
    void *p = malloc(n * 4096);
    assert(p);
    memset(p, 0xa5, n * 4096);
    return p;
}
static void kva_free_pages(void *p, unsigned n) {
    assert(p && pages >= (int)n);
    pages -= n;
    free(p);
}
static int user_ptr_readable(uint64_t p, uint64_t len) {
    assert(len && len <= 4096 - (p & 4095));
    return p != 0;
}
static const char *fault, *next;
static int copy_from_user(char *d, const char *s, unsigned n) {
    assert(n == 1);
    if (s == fault) return 1;
    if (next) { assert(s == next); next++; }
    *d = *s;
    return 0;
}
static int copy_from_user_checked(uint64_t *v, uintptr_t p) {
    if (!p) return 0;
    memcpy(v, (void *)p, sizeof(*v));
    return 1;
}
'''
code += header[header.index("#define EXECVE_MAX_ARGV"):
               header.index("\n", header.index("#define EXECVE_ARGBUF_PAGES"))] + "\n"
code += kernel_function("kernel/mm/uaccess.h", "copy_string_chunk")
code += kernel_function("kernel/syscall/uaccess_check.c", "copy_user_string")
for name in ("alloc_exec_args", "free_exec_args", "copy_user_argv", "load_exec_args"):
    code += kernel_function("kernel/syscall/sys_exec.c", name)
code += r'''
#define SYS_ERR(e) (-(e))
static int scripts(int depth) {
    const char *images[] = {
        "#!/b one\n", "#! /ccc\n", "#!/dd  two words \r\n", "#! /e last\n", "#!/f\n"
    };
    char path[256] = "/first";
    char *argv[] = {"drop", "tail", "", NULL};
    int shebang_depth = 0, argc, envc, ret = 0;
    execve_argbuf_t *abuf = alloc_exec_args();
    assert(load_exec_args(abuf, (uintptr_t)argv, 0, &argc, &envc) == 0);
reload_binary:
    if (shebang_depth < depth) {
        const uint8_t *elf_data = (const uint8_t *)images[shebang_depth];
        uint64_t elf_size = strlen(images[shebang_depth]);
'''
code += enclosing_block(kernel_function("kernel/syscall/sys_exec.c", "sys_execve"),
                        "exec_script_t *script =")
code += r'''
    }
    char *want[] = {"/e", "last", "/dd", "two words", "/ccc", "/b", "one", "/first",
                    "tail", ""};
    assert(argc == (int)(sizeof(want) / sizeof(*want)) && !abuf->argv_ptrs[argc]);
    for (int i = 0; i < argc; ++i) {
        assert(!strcmp(abuf->argv_ptrs[i], want[i]));
        assert(abuf->str_ptrs[i] == strlen(want[i]) + 1);
    }
done:
    free_exec_args(abuf);
    assert(!pages);
    return ret;
}
static char text[EXECVE_ARGV_STRBYTES + 1];
static void check(unsigned n, int env, int error) {
    calls = 0;
    memset(text, 'a', n);
    text[n] = 0;
    char *one[] = {text, NULL}, *empty[] = {NULL};
    execve_argbuf_t *a = alloc_exec_args();
    assert(a && pages == EXECVE_ARGBUF_PAGES);
    int argc, envc;
    next = text;
    assert(load_exec_args(a, (uintptr_t)(env ? empty : one),
                          env ? (uintptr_t)one : 0, &argc, &envc) == error);
    if (!error) {
        assert(next == text + n + 1);
        assert(argc == !env && envc == env);
        assert(a->argv_ptrs[argc] == NULL && a->env_ptrs[envc] == NULL);
        assert((env ? a->env_str_ptrs : a->str_ptrs)[0] == n + 1);
        assert(!strcmp((env ? a->env_ptrs : a->argv_ptrs)[0], text));
        assert(calls == 1 + (n >= 4095));
    }
    next = NULL;
    free_exec_args(a);
    assert(!pages);
}
int main(void) {
    assert(scripts(4) == 0);
    assert(scripts(5) == -ENOEXEC);
    for (int env = 0; env < 2; ++env) {
        unsigned limit = env ? EXECVE_ENV_STRBYTES : EXECVE_ARGV_STRBYTES;
        check(0, env, 0);
        check(4094, env, 0);
        check(4095, env, 0);
        check(limit - 2, env, 0);
        check(limit - 1, env, -EFAULT);
        fail = 2;
        check(4096, env, -ENOMEM);
        fail = 0;
        fault = text + 4095;
        check(4096, env, -EFAULT);
        fault = NULL;
    }
    /* Fill the initial buffer exactly, spill at the next empty argument,
     * then grow the environment independently. */
    memset(text, 'x', 4094); text[4094] = 0;
    char *many[] = {text, "", "after", NULL};
    for (int trial = 0; trial < 2; ++trial) {
        int argc, envc;
        fail = trial ? 0 : 3;
        calls = 0;
        execve_argbuf_t *a = alloc_exec_args();
        int rc = load_exec_args(a, (uintptr_t)many, (uintptr_t)many, &argc, &envc);
        assert(rc == (trial ? 0 : -ENOMEM));
        assert(argc == 3 && !strcmp(a->argv_ptrs[0], text));
        assert(!a->argv_ptrs[1][0] && !strcmp(a->argv_ptrs[2], "after"));
        if (trial) assert(envc == 3 && !strcmp(a->env_ptrs[2], "after"));
        free_exec_args(a);
        assert(!pages);
    }
}
'''
run_host_c(code)
print("exec argument boundaries, single-pass copies, nested scripts and failure cleanup: ok")
