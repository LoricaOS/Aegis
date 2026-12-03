/* No SVC or voluntary yield in this window. Exercise integer/FP/TLS state
 * across genuine EL0 timer preemption. x0=expected FP, x1=actual, x2=end,
 * x3=TLS/identity seed. Caller uses no FP; all state is checked explicitly. */
.text
.global apple_runtime_spin
.type apple_runtime_spin, %function
apple_runtime_spin:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    msr tpidr_el0, x22
    eor x23, x22, #0x5555555555555555
    eor x24, x22, #0xaaaaaaaaaaaaaaaa
    ldp q0, q1, [x19, #0]
    ldp q2, q3, [x19, #32]
    ldp q4, q5, [x19, #64]
    ldp q6, q7, [x19, #96]
    ldp q8, q9, [x19, #128]
    ldp q10, q11, [x19, #160]
    ldp q12, q13, [x19, #192]
    ldp q14, q15, [x19, #224]
    ldp q16, q17, [x19, #256]
    ldp q18, q19, [x19, #288]
    ldp q20, q21, [x19, #320]
    ldp q22, q23, [x19, #352]
    ldp q24, q25, [x19, #384]
    ldp q26, q27, [x19, #416]
    ldp q28, q29, [x19, #448]
    ldp q30, q31, [x19, #480]
    ldr w9, [x19, #512]
    msr fpsr, x9
    ldr w9, [x19, #516]
    msr fpcr, x9
1:
    isb
    mrs x9, cntpct_el0
    cmp x9, x21
    b.lo 1b
    stp q0, q1, [x20, #0]
    stp q2, q3, [x20, #32]
    stp q4, q5, [x20, #64]
    stp q6, q7, [x20, #96]
    stp q8, q9, [x20, #128]
    stp q10, q11, [x20, #160]
    stp q12, q13, [x20, #192]
    stp q14, q15, [x20, #224]
    stp q16, q17, [x20, #256]
    stp q18, q19, [x20, #288]
    stp q20, q21, [x20, #320]
    stp q22, q23, [x20, #352]
    stp q24, q25, [x20, #384]
    stp q26, q27, [x20, #416]
    stp q28, q29, [x20, #448]
    stp q30, q31, [x20, #480]
    mrs x9, fpsr
    str w9, [x20, #512]
    mrs x9, fpcr
    str w9, [x20, #516]
    mrs x9, tpidr_el0
    cmp x9, x22
    cset w0, ne
    eor x9, x22, #0x5555555555555555
    cmp x9, x23
    cset w9, ne
    orr w0, w0, w9
    eor x9, x22, #0xaaaaaaaaaaaaaaaa
    cmp x9, x24
    cset w9, ne
    orr w0, w0, w9
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.size apple_runtime_spin, . - apple_runtime_spin
.section .note.GNU-stack,"",%progbits
