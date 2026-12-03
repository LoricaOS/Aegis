/* RAM-fed software-terminal and real-shell checks. No hardware stdin read,
 * account configuration, service startup or authenticated session. */
#include <stdint.h>
#include "../kernel/tty/tty.h"

static long call(long n, long a, long b, long c, long d)
{
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = 0, x5 __asm__("x5") = 0;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3),
                     "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
}
static void result(unsigned index, unsigned code)
{
    char line[] = "[S]0:0\n";
    line[3] = "0123456789abcdef"[index];
    line[5] += code;
    call(64, 1, (long)line, 7, 0);
}
static int write_all(long fd, const char *data, unsigned size)
{
    unsigned done = 0;
    while (done < size) {
        long n = call(64, fd, (long)(data + done), size - done, 0);
        if (n == -4) continue;
        if (n <= 0 || (unsigned long)n > size - done) return 0;
        done += n;
    }
    return 1;
}
static int read_exact(long fd, char *data, unsigned size)
{
    unsigned done = 0;
    while (done < size) {
        long n = call(63, fd, (long)(data + done), size - done, 0);
        if (n == -4) continue;
        if (n <= 0 || (unsigned long)n > size - done) return 0;
        done += n;
    }
    return 1;
}
static void close_fd(long fd)
{
    if (fd >= 0) call(57, fd, 0, 0, 0);
}
static int pty_case(void)
{
    static const char slave_path[] = "/dev/pts/0";
    long leaked = call(56, -100, (long)slave_path, 2, 0);
    if (leaked >= 0) { close_fd(leaked); return 0; }
    for (unsigned cycle = 0; cycle < 3; cycle++) {
        long master = call(56, -100, (long)"/dev/ptmx", 2, 0), slave = -1;
        int good = master >= 3, number = -1, unlock = 0;
        if (!good) return 0;
        good &= call(29, master, 0x80045430, (long)&number, 0) == 0 && number == 0;
        leaked = call(56, -100, (long)slave_path, 2, 0);
        if (leaked >= 0) { close_fd(leaked); good = 0; }
        good &= call(29, master, 0x40045431, (long)&unlock, 0) == 0;
        slave = call(56, -100, (long)slave_path, 2, 0);
        if (slave < 3) { close_fd(master); return 0; }
        k_termios_t term;
        if (call(29, slave, TCGETS, (long)&term, 0)) good = 0;
        else {
            term.c_iflag = term.c_oflag = term.c_lflag = 0;
            term.c_cc[K_VMIN] = 1; term.c_cc[K_VTIME] = 0;
            good &= call(29, slave, TCSETS, (long)&term, 0) == 0;
            char buffer[3] = {0};
            good &= write_all(master, "pty", 3) && read_exact(slave, buffer, 3);
            for (unsigned i = 0; i < 3; i++) good &= buffer[i] == "pty"[i];
            good &= write_all(slave, "TTY", 3) && read_exact(master, buffer, 3);
            for (unsigned i = 0; i < 3; i++) good &= buffer[i] == "TTY"[i];
        }
        close_fd(slave); close_fd(master);
        leaked = call(56, -100, (long)slave_path, 2, 0);
        if (leaked >= 0) { close_fd(leaked); good = 0; }
        if (!good) return 0;
    }
    return 1;
}
static __attribute__((noreturn)) void leave(int status)
{
    call(93, status, 0, 0, 0);
    for (;;) __asm__ volatile("wfe");
}
static int shell_case(void)
{
    int pipefd[2], input[2];
    if (call(59, (long)pipefd, 0, 0, 0)) return 0;
    if (call(59, (long)input, 0, 0, 0)) {
        close_fd(pipefd[0]); close_fd(pipefd[1]); return 0;
    }
    long pid = call(220, 17, 0, 0, 0);
    if (!pid) {
        if (call(24, input[0], 0, 0, 0) < 0 ||
            call(24, pipefd[1], 1, 0, 0) < 0 ||
            call(24, pipefd[1], 2, 0, 0) < 0) leave(125);
        close_fd(pipefd[0]); close_fd(pipefd[1]);
        close_fd(input[0]); close_fd(input[1]);
        static const char script[] =
            "echo SHELL_BEGIN; /bin/uname -m; /bin/cat /etc/lorica-version; "
            "echo PIPE_OK | /bin/cat; echo FILE_OK > /run/aegis-shell-file; "
            "/bin/cat /run/aegis-shell-file; echo SHELL_END";
        const char *args[] = {"/bin/stsh", "-c", script, 0};
        const char *env[] = {"PATH=/bin", "HOME=/home/live", "USER=probe", 0};
        call(221, (long)args[0], (long)args, (long)env, 0);
        leave(127);
    }
    close_fd(input[0]); close_fd(input[1]);
    close_fd(pipefd[1]);
    if (pid < 0) { close_fd(pipefd[0]); return 0; }
    char output[1024], buffer[256];
    unsigned used = 0;
    int good = 1;
    for (;;) {
        long n = call(63, pipefd[0], (long)buffer, sizeof(buffer), 0);
        if (n == -4) continue;
        if (n < 0) { good = 0; break; }
        if (!n) break;
        if ((unsigned long)n > sizeof(buffer)) { good = 0; break; }
        for (long i = 0; i < n; i++) {
            if (used < sizeof(output)) output[used++] = buffer[i];
            else good = 0; /* keep draining, never strand a writer */
        }
    }
    close_fd(pipefd[0]);
    int status = -1;
    good &= call(260, pid, (long)&status, 0, 0) == pid && status == 0;
    static const char expected[] =
        "SHELL_BEGIN\naarch64\n1.7.0\nPIPE_OK\nFILE_OK\nSHELL_END\n";
    good &= used == sizeof(expected) - 1;
    for (unsigned i = 0; i < used && i < sizeof(expected) - 1; i++)
        good &= output[i] == expected[i];
    return good;
}
#ifdef APPLE_INTERACTIVE_CHECKPOINT
static char transcript[16384];
static unsigned captured, scanned;
static long terminal;

static uint64_t now_ns(void)
{
    struct { uint64_t seconds, nanos; } time;
    if (call(113, 1, (long)&time, 0, 0)) leave(98);
    return time.seconds * 1000000000ULL + time.nanos;
}
static void pause_driver(void)
{
    struct { uint64_t seconds, nanos; } delay = {0, 2000000};
    call(101, (long)&delay, 0, 0, 0);
}
static int receive_until(const char *needle)
{
    uint64_t deadline = now_ns() + 3000000000ULL;
    for (;;) {
        for (unsigned i = scanned; i < captured; i++) {
            unsigned j = 0;
            while (needle[j] && i + j < captured && transcript[i+j] == needle[j]) j++;
            if (!needle[j]) { scanned = i + j; return 1; }
        }
        if (captured == sizeof(transcript) || now_ns() >= deadline) return 0;
        long n = call(63, terminal, (long)(transcript + captured),
                      sizeof(transcript) - captured > 256 ? 256 : sizeof(transcript) - captured, 0);
        if (n > 0) captured += n;
        else if (n == -11 || n == -4) pause_driver();
        else return 0;
    }
}
static int send_line(const char *text, unsigned length, const char *output)
{
    scanned = captured;
    return write_all(terminal, text, length) && receive_until(output) && receive_until("$ ");
}
static int interactive_case(void)
{
    terminal = call(56, -100, (long)"/dev/ptmx", 2, 0);
    if (terminal < 3) return 0;
    int unlock = 0;
    if (call(29, terminal, 0x40045431, (long)&unlock, 0) ||
        call(25, terminal, 4, 0x800, 0)) { close_fd(terminal); return 0; }
    long slave = call(56, -100, (long)"/dev/pts/0", 2, 0);
    if (slave < 3) { close_fd(terminal); return 0; }
    k_termios_t original;
    if (call(29, slave, TCGETS, (long)&original, 0)) {
        close_fd(slave); close_fd(terminal); return 0;
    }
    long pid = call(220, 17, 0, 0, 0);
    if (!pid) {
        close_fd(terminal);
        long self = call(172, 0, 0, 0, 0);
        if (call(157, 0, 0, 0, 0) != self ||
            call(29, slave, TIOCSCTTY, 0, 0)) leave(125);
        for (unsigned fd = 0; fd < 3; fd++)
            if (call(24, slave, fd, 0, 0) < 0) leave(125);
        close_fd(slave);
        const char *args[] = {"/bin/stsh", 0};
        const char *env[] = {"PATH=/bin", "HOME=/home/live", "USER=probe", "TERM=xterm", 0};
        call(221, (long)args[0], (long)args, (long)env, 0);
        leave(127);
    }
    if (pid < 0) { close_fd(slave); close_fd(terminal); return 0; }
    int good = receive_until("[STSH] ready") && receive_until("$ ");
    static const char edit[] = "echo EDIT_OX\177K\n";
    if (good) good = send_line(edit, sizeof(edit)-1, "\r\nEDIT_OK\r\n");
    static const char pipeline[] = "echo PTY_PIPE | /bin/cat\n";
    if (good) good = send_line(pipeline, sizeof(pipeline)-1, "\r\nPTY_PIPE\r\n");
    /* A foreground cat must own the terminal before it consumes our input.
     * Observe the ordinary read-only ioctl, not an assumed scheduling delay. */
    if (good) {
        static const char command[] = "/bin/cat\n";
        good = write_all(terminal, command, sizeof(command)-1);
        uint64_t deadline = now_ns() + 3000000000ULL;
        int foreground = pid;
        while (good && foreground == pid && now_ns() < deadline) {
            good = call(29, slave, TIOCGPGRP, (long)&foreground, 0) == 0;
            if (foreground == pid) pause_driver();
        }
        good &= foreground > 0 && foreground != pid;
        scanned = captured;
        if (good) good = write_all(terminal, "CAT_INPUT\n", 10) &&
                         receive_until("\nCAT_INPUT\r\n");
        /* Canonical EOF ends cat; the resumed editor then handles raw Ctrl-D. */
        if (good) good = write_all(terminal, "\004", 1) && receive_until("$ ");
        foreground = 0;
        if (good) good = call(29, slave, TIOCGPGRP, (long)&foreground, 0) == 0 &&
                         foreground == pid;
    }
    if (good) good = write_all(terminal, "\004", 1);
    int status = -1;
    if (good) {
        uint64_t deadline = now_ns() + 3000000000ULL;
        long reaped;
        do {
            reaped = call(260, pid, (long)&status, 1, 0);
            if (!reaped) pause_driver();
        } while (!reaped && now_ns() < deadline);
        good = reaped == pid && status == 0;
    }
    k_termios_t restored;
    if (good) {
        good = call(29, slave, TCGETS, (long)&restored, 0) == 0;
        if (good) {
            const unsigned char *a = (const void *)&original, *b = (const void *)&restored;
            for (unsigned i = 0; i < sizeof(original); i++) good &= a[i] == b[i];
        }
    }
    if (!good) {
        for (unsigned i = 0; i < captured; i += 1024) {
            struct { const char *base; uint64_t size; } vector = {
                transcript + i, captured - i > 1024 ? 1024 : captured - i
            };
            call(66, 1, (long)&vector, 1, 0);
        }
    }
    close_fd(slave); close_fd(terminal);
    return good;
}
#endif
void apple_shell_cases(void)
{
    result(10, pty_case() ? 0 : 3);
    result(11, shell_case() ? 0 : 6);
#ifdef APPLE_INTERACTIVE_CHECKPOINT
    result(12, interactive_case() ? 0 : 8);
#endif
}
