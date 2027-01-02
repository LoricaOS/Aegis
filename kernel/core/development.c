/* Compiled only by the separate x86-64 development target. This is a
 * local startup interlock, before mounting a root or starting userspace. */
#include "development.h"
#ifdef AEGIS_DEVELOPMENT
#include "arch.h"
#include "fb.h"
#include "kbd.h"
#include "kbd_layout.h"
#include "printk.h"

/* Retained by linker.ld and objcopy. Image builders can distinguish the
 * two targets without matching a translated message or a debug symbol. */
__attribute__((section(".aegis.boot"), used))
static const char development_build[] = "AEGIS:DEVELOPMENT:1";

enum prompt { STARTING, DISPLAYED, LISTENING, CANCEL, CONTINUE, FINISHED };
static volatile enum prompt prompt;

int
development_key(struct development_keys *device, uint16_t key, int down)
{
    if (prompt == FINISHED)
        return 0;
    if (key == 1 && down && (prompt == DISPLAYED || prompt == LISTENING))
        prompt = CANCEL;
    unsigned bit = key == 28 ? 1 : key == KBD_KPENTER ? 2 : 0;
    if (down) {
        if (prompt == LISTENING && !(device->held & bit) && down == 1)
            device->armed |= bit;
        device->held |= bit;
    } else {
        if (prompt == LISTENING && (device->armed & bit))
            prompt = CONTINUE;
        device->armed &= ~bit;
        device->held &= ~bit;
    }
    return 1;
}

void
development_confirm(void)
{
    unsigned long flags = arch_irq_save();
    int quiet = printk_get_quiet();
    printk_set_quiet(1);
    if (!fb_development_warning(0)) {
        printk("[DEVELOPMENT] Local warning unavailable. Restarting.\n");
        arch_reset();
    }
    prompt = DISPLAYED;
    printk("[DEVELOPMENT] Aegis Development Mode. One boot only.\n");
    /* Drain firmware leftovers and observe keys already repeating on a
     * newly initialised controller. This interval can never accept a key
     * or start the system. A held key must be released and pressed anew. */
    uint64_t start = arch_get_ticks();
    while (prompt == DISPLAYED && arch_get_ticks() - start < 110)
        arch_wait_for_irq();
    if (prompt != CANCEL && fb_development_warning(1)) {
        prompt = LISTENING;
        printk("[DEVELOPMENT] Waiting for local Enter or Esc\n");
        while (prompt == LISTENING)
            arch_wait_for_irq();
    }
    if (prompt != CONTINUE) {
        printk("[DEVELOPMENT] Cancelled. Restarting.\n");
        arch_reset();
    }
    /* Character streams (including serial) can never confirm the prompt.
     * Do not let pending input answer the next prompt either. */
    char c;
    while (kbd_poll(&c)) {}
    prompt = FINISHED;
    fb_boot_splash();
    printk_set_quiet(quiet);
    printk("[DEVELOPMENT] Confirmed for this boot\n");
    arch_irq_restore(flags);
}
#endif
