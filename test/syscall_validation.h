/* Syscall validation regressions. */
static int validation_mprotect(void)
{
    long p = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (p <= 0) return 1;
    *(volatile unsigned *)p = 0x1234;
    const long bad[] = { 8, 9, 0x10, (long)0x100000000UL };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        if (sys3(SYS_mprotect, p, 4096, bad[i]) != -22) return 2;
    if (sys3(SYS_mprotect, p, 4096, 1) != 0) return 3;
    unsigned char b[8];
    if (sys3(SYS_getrandom, p, sizeof(b), 0) != -14) return 4;
    if (*(volatile unsigned *)p != 0x1234) return 5;
    if (sys3(SYS_mprotect, p, 4096, 0) != 0) return 6;
    if (sys3(SYS_getrandom, p, sizeof(b), 0) != -14) return 7;
    if (sys3(SYS_mprotect, p, 4096, PROT_RW) != 0) return 8;
    if (sys3(SYS_getrandom, p, sizeof(b), 0) != (long)sizeof(b)) return 9;
    return sys3(SYS_munmap, p, 4096, 0) ? 10 : 0;
}

static int validation_copies(void)
{
    long p = sys6(SYS_mmap, 0, 8192, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (p <= 0) return 1;
    char *buf = (char *)p;
    const char path[] = "/bin/vigil";
    for (unsigned i = 0; i < sizeof(path); i++) buf[i] = path[i];
    char exe[256];
    long n = k_readlink("/proc/self/exe", exe, sizeof(exe));
    if (n <= 0) return 2;
    if (sys3(SYS_getrandom, p, 0, 0) != 0) return 3;
    if (sys3(SYS_getrandom, p, 16, 0) != 16) return 4;
    for (unsigned i = 0; i < sizeof(path); i++) buf[i] = path[i];

    if (sys3(SYS_mprotect, p, 4096, 1) != 0) return 5;
    if (sys3(SYS_getrandom, p, 16, 0) != -14) return 6;
    if (k_readlink("/proc/self/exe", buf, 16) != -14) return 7;
    long fd = sys6(SYS_openat, AT_FDCWD, p, 0, 0, 0, 0);
    if (fd < 0 || sys3(SYS_close, fd, 0, 0) != 0) return 8;

    /* A path whose second page is not readable must fail. */
    buf[4095] = '/';
    if (sys3(SYS_mprotect, p + 4096, 4096, 4 /* PROT_EXEC */) != 0) return 9;
    if (sys6(SYS_openat, AT_FDCWD, p + 4095, 0, 0, 0, 0) != -14) return 10;
#ifndef __aarch64__
    if (sys3(2 /* open */, p + 4095, 0, 0) != -14) return 11;
#endif
    if (k_readlink(buf + 4095, exe, sizeof(exe)) != -14) return 12;

    if (sys3(SYS_mprotect, p, 4096, PROT_RW) != 0) return 13;
    if (k_readlink("/proc/self/exe", buf, 256) != n) return 14;
    return sys3(SYS_munmap, p, 8192, 0) ? 15 : 0;
}

static int validation_mremap(void)
{
    /* Guard pages keep this mapping from merging with its neighbours. */
    long r = sys6(SYS_mmap, 0, 20480, 0, MAP_ANON_PRIV, -1, 0);
    if (r <= 0) return 1;
    long p = r + 4096;
    int result = 0;
    if (sys3(SYS_mprotect, p, 12288, PROT_RW) != 0) result = 6;
    else {
        *(volatile unsigned *)p = 77;
        if (sys6(SYS_mremap, p, 12288, 4096, 0, 0, 0) != p) result = 2;
        else if (*(volatile unsigned *)p != 77) result = 3;
        else if (sys3(SYS_getrandom, p + 4096, 8, 0) != -14) result = 4;
    }
    if (sys3(SYS_munmap, r, 20480, 0) && !result) result = 5;
    return result;
}

static int validation_sigaltstack(void)
{
    long p = sys6(SYS_mmap, 0, 8192, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (p <= 0) return 1;
    struct kstack ss = { (void *)p, 0, 8192 }, old = { 0, 0, 0 };
    if (sys3(SYS_sigaltstack, (long)&ss, 0, 0) != 0) return 2;
    if (sys3(SYS_mprotect, p + 4096, 4096, 0) != 0) return 3;
    if (sys3(SYS_sigaltstack, (long)&ss, 0, 0) != -14) return 4;
    ss.ss_size = ~0UL - 4095UL;
    if (sys3(SYS_sigaltstack, (long)&ss, 0, 0) != -14) return 5;
    if (sys3(SYS_sigaltstack, 0, (long)&old, 0) != 0) return 6;
    if (old.ss_sp != (void *)p || old.ss_size != 8192) return 7;
    ss.ss_size = 4096;
    if (sys3(SYS_sigaltstack, (long)&ss, 0, 0) != 0) return 8;
    ss.ss_flags = 2; /* SS_DISABLE */
    if (sys3(SYS_sigaltstack, (long)&ss, 0, 0) != 0) return 9;
    return sys3(SYS_munmap, p, 8192, 0) ? 10 : 0;
}

static int validation_spawn(void)
{
    const char *argv[] = { "/bin/exectest", "F", 0 };
    int count = 0, ok = 1, st = -1;
    for (; count < AEGIS_MAX_CHILDREN_PER_PROC; count++) {
        long child = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (child == 0) sys3(SYS_exit, 0, 0, 0);
        if (child < 0) { ok = 0; break; }
    }
    long extra = sys6(SYS_spawn, (long)argv[0], (long)argv, 0, -1, 0, 0);
    if (extra != -11) ok = 0;
    if (sys3(SYS_wait4, -1, (long)&st, 0) <= 0) ok = 0;
    if (ok) {
        long replacement = sys6(SYS_spawn, (long)argv[0], (long)argv, 0, -1, 0, 0);
        if (replacement <= 0) ok = 0;
        else if (sys3(SYS_wait4, replacement, (long)&st, 0) != replacement ||
                 st != (42 << 8)) ok = 0;
    }
    while (sys3(SYS_wait4, -1, (long)&st, 0) > 0) { }
    return ok ? 0 : 1;
}

static int validation_paths(void)
{
    const char *bad[] = { "/dev/pts/", "/dev/pts/4294967296",
                          "/dev/pts/99999999999999999999" };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        long fd = sys6(SYS_openat, AT_FDCWD, (long)bad[i], 0, 0, 0, 0);
        if (fd != -2) return 1;
    }
    const char *file = "/validation-open";
    long fd = sys6(SYS_openat, AT_FDCWD, (long)file, 0x40 | 2, 0644, 0, 0);
    if (fd < 0) return 2;
    sys3(SYS_close, fd, 0, 0);
    fd = sys6(SYS_openat, -1, (long)file, 0, 0, 0, 0);
    if (fd < 0) return 3;
    sys3(SYS_close, fd, 0, 0);
    long dir = sys6(SYS_openat, AT_FDCWD, (long)"/", 0, 0, 0, 0);
    if (dir < 0) return 4;
    fd = sys6(SYS_openat, dir, (long)"validation-open", 0, 0, 0, 0);
    sys3(SYS_close, dir, 0, 0);
    if (fd < 0) return 5;
    sys3(SYS_close, fd, 0, 0);
    return k_unlink(file) ? 6 : 0;
}

static int validation_fchown(void)
{
    const char *file = "/validation-fchown";
    long fd = sys6(SYS_openat, AT_FDCWD, (long)file, 0x40 | 2, 0644, 0, 0);
    if (fd < 0) return 1;
    cap_slot_t caps[CAP_TABLE_SIZE];
    int result = 0, setuid = 0, install = 0;
    if (sys3(SYS_cap_query, 0, (long)caps, sizeof(caps)) != CAP_TABLE_SIZE)
        result = 2;
    else {
        for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) {
            if (caps[i].kind == CAP_KIND_SETUID && (caps[i].rights & CAP_RIGHTS_WRITE))
                setuid = 1;
            if (caps[i].kind == CAP_KIND_INSTALL && (caps[i].rights & CAP_RIGHTS_WRITE))
                install = 1;
        }
    }
#ifdef __aarch64__
    const long fchown_nr = 55;
    const unsigned uid_off = 24, gid_off = 28;
#else
    const long fchown_nr = 93;
    const unsigned uid_off = 28, gid_off = 32;
#endif
    unsigned char st[256] = {0};
    if (!result && sys3(SYS_fstat, fd, (long)st, 0) != 0) result = 3;
    if (!result) {
        unsigned uid = *(unsigned *)(st + uid_off);
        unsigned gid = *(unsigned *)(st + gid_off);
        if (!setuid) {
            if (sys3(fchown_nr, fd, uid, -1) != -1) result = 4;
        } else {
            if (!install && sys3(fchown_nr, fd, uid + 1, -1) != -1) result = 5;
            if (sys3(fchown_nr, fd, -1, -1) != 0) result = 6;
            if (sys3(SYS_fstat, fd, (long)st, 0) != 0 ||
                *(unsigned *)(st + uid_off) != uid ||
                *(unsigned *)(st + gid_off) != gid) result = 7;
            if (sys3(fchown_nr, fd, -1, gid + 1) != 0) result = 8;
            if (sys3(SYS_fstat, fd, (long)st, 0) != 0 ||
                *(unsigned *)(st + uid_off) != uid ||
                *(unsigned *)(st + gid_off) != gid + 1) result = 9;
        }
    }
    sys3(SYS_close, fd, 0, 0);
    if (k_unlink(file) && !result) result = 10;
    return result;
}
