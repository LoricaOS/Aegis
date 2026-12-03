#ifndef AEGIS_APPLE_PROBE_CONSOLE_H
#define AEGIS_APPLE_PROBE_CONSOLE_H

#include "../fdt.h"

/* Only the diagnostic's validated simplefb may be passed here. */
void probe_console_init(const struct fdt_bootfb *fb);
/* probe_console_set_char_sink — route panel text to a real console driver
 * (fb_putchar) once one owns the screen, so only one renderer writes the
 * framebuffer. NULL restores the panel renderer. */
void probe_console_set_char_sink(void (*fn)(char));
void probe_console_fault(void);
void probe_console_reset(void);
void probe_puts(const char *text);
/* probe_console_serial_puts — the printk() serial sink on this build. Records
 * the transcript without drawing once a console owns the screen, because
 * printk() already draws to the framebuffer through its own sink; drawing here
 * too would emit every byte twice. */
void probe_console_serial_puts(const char *text);
void probe_hex(uint64_t value);
void probe_field(const char *name, uint64_t value);
void probe_console_draw_qr(const uint8_t *matrix, unsigned modules);
#ifdef APPLE_RUNTIME_CHECKPOINT
void probe_console_draw_timing_qr(const uint8_t *matrix, unsigned modules);
#endif
void probe_console_rebase(uint64_t mapped_base); /* same validated surface */

#endif
