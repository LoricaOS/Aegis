/* hda_stub.c — compiled only when CONFIG_AUDIO_HDA is off (see Makefile).
 *
 * The /dev/audio path (dev_table.c), audio syscalls and /proc HDA dump
 * reference the HDA public API. Match the real driver's no-device behavior. */
#include <stdint.h>
#include "hda.h"
#include "../include/aegis_errno.h"

int      hda_present(void)                              { return 0; }
int      hda_audio_write(const void *buf, uint32_t len) { (void)buf; return len ? -ENODEV : 0; }
void     hda_audio_close(void)                          { }
int      hda_audio_stop(void)                           { return -ENODEV; }
uint64_t hda_play_position_ms(void)                     { return 0; }
int      hda_set_volume(int pct)                        { (void)pct; return -ENODEV; }
int      hda_dump(char *buf, int bufsz)                 { (void)buf; (void)bufsz; return 0; }
