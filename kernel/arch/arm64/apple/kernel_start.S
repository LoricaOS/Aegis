/* Executed only through the native bridge's higher-half mapping. x0 points
 * to its image-owned handoff. No bootloader stack is retained. */
.section .text
.global apple_kernel_start
.type apple_kernel_start, %function
apple_kernel_start:
    msr daifset, #15
    msr spsel, #1
    ldr x1, =apple_kernel_stack_top
    mov sp, x1
#ifdef APPLE_ICACHE_CHECKPOINT
    /* Bridge completed NC stores and owned-span DC CIVAC before C=1.
     * At this point code is the high RO/X WB mapping and SP is owned.
     * Invalidate this PE's stale instruction lines before enabling fetch
     * caching. No data-cache set/way operation or firmware-memory access. */
    dsb sy
    ic iallu
    dsb sy
    isb
    mrs x1, sctlr_el1
    orr x1, x1, #0x1000
    msr sctlr_el1, x1
    isb
#endif
    mov x29, xzr
    mov x30, xzr
    b apple_kernel_entry
.size apple_kernel_start, . - apple_kernel_start

.section .bss
.balign 16
apple_kernel_stack:
    .skip 32768
.global apple_kernel_stack_top
apple_kernel_stack_top:
