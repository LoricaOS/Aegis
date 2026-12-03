.section .text
.global apple_runtime_idle, apple_runtime_idle_begin, apple_runtime_idle_end
.type apple_runtime_idle, %function
apple_runtime_idle:
    msr daifset, #15
apple_runtime_idle_begin:
    msr daifclr, #1
    wfi
    msr daifset, #1
    b apple_runtime_idle_begin
apple_runtime_idle_end:
.size apple_runtime_idle, . - apple_runtime_idle
.section .note.GNU-stack,"",%progbits
