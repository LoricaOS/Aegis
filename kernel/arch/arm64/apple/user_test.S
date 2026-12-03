/* No libc, file descriptors, entropy, capabilities or trusted result buffer.
 * Actual SVC results are checked here and independently at the kernel boundary. */
.text
.global _start
_start:
    orr x0, x0, x1
.irp reg,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
    orr x0, x0, x\reg
.endr
    cbnz x0, user_fail
    mov x1, sp
    tst x1, #15
    b.ne user_fail
#ifdef APPLE_INIT_CHECKPOINT
    /* Shared init ABI, not a private fixed-SP entry: argc/argv/envp and
     * every required static-ELF auxv key/value must be consumable at EL0. */
    ldr x0, [sp]
    cmp x0, #1
    b.ne user_fail
    ldr x1, [sp, #8]
    ldrb w0, [x1]
    cmp w0, #'-'
    b.ne user_fail
    ldrb w0, [x1, #5]
    cbnz w0, user_fail
    ldr x0, [sp, #16]
    ldr x1, [sp, #24]
    orr x0, x0, x1
    cbnz x0, user_fail
    add x1, sp, #32
.macro aux key, value
    ldp x2, x3, [x1], #16
    cmp x2, #\key
    b.ne user_fail
    ldr x4, =\value
    cmp x3, x4
    b.ne user_fail
.endm
    aux 3, 0x400040
    aux 4, 56
    aux 5, 1
    aux 6, 4096
    aux 7, 0
    adr x5, _start
    ldp x2, x3, [x1], #16
    cmp x2, #9
    b.ne user_fail
    cmp x3, x5
    b.ne user_fail
    aux 11, 0
    aux 12, 0
    aux 13, 0
    aux 14, 0
    aux 23, 0
    ldp x2, x3, [x1], #16
    cmp x2, #25
    b.ne user_fail
    mov x4, sp
    cmp x3, x4
    b.lo user_fail
    ldp x5, x6, [x3]           /* actual AT_RANDOM bytes, never exported */
    ldp x2, x3, [x1]
    orr x2, x2, x3
    cbnz x2, user_fail
#endif
    sub sp, sp, #512
    mov x19, sp
    mov x8, #172
.global user_svc_pid
user_svc_pid:
    svc #0
    cmp x0, #1
    b.ne user_fail
    mov x8, #174
.global user_svc_uid
user_svc_uid:
    svc #0
    cbnz x0, user_fail
    mov x0, x19
    mov x8, #160
.global user_svc_uname
user_svc_uname:
    svc #0
    cbnz x0, user_fail
    ldrb w0, [x19]
    cmp w0, #'A'
    b.ne user_fail
    ldrb w0, [x19, #4]
    cmp w0, #'s'
    b.ne user_fail
    ldrb w0, [x19, #260]
    cmp w0, #'a'
    b.ne user_fail
    ldr x0, =0xffffffff80200000
    mov x8, #160
.global user_svc_badptr
user_svc_badptr:
    svc #0
    cmn x0, #14
    b.ne user_fail
    mov x0, #2
    mov x1, #1
    mov x2, #0
    mov x8, #198
.global user_svc_socket
user_svc_socket:
    svc #0
    cmn x0, #1
    b.ne user_fail
    ldr x16, =0xffffffff80200000
.global user_kernel_read
user_kernel_read:
    ldr x0, [x16]               /* must fault: mapped privileged kernel text */
    adr x16, _start
.global user_text_write
user_text_write:
    str wzr, [x16]             /* must fault: user RX is not writable */
    add x16, sp, #496
    mov w0, #0x03c0
    movk w0, #0xd65f, lsl #16  /* RET, but the user stack is NX */
    str w0, [x16]
    blr x16
.global user_nx_resume
user_nx_resume:
    mov x0, #0x5a
.global user_done
user_done:
    brk #0x5a                  /* diagnostic terminal event, not a syscall */
.global user_fail
user_fail:
    brk #0x5b
    b user_fail
