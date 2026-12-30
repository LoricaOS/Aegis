/* hda.h — Intel High Definition Audio (HDA) controller driver */
#ifndef HDA_H
#define HDA_H

#include <stdint.h>

/* Probe for an HDA controller (PCI class 04:03) and configure the codec's
 * DAC→output-pin path. Silent (no printk) if no controller is present.
 * Called from kernel_main after the storage/NIC probes.
 *
 * This is Aegis's first audio output path. The controller half (CORB/immediate
 * verbs, stream + BDL DMA) is HDA-spec-standard and portable to real hardware;
 * the codec half is written spec-correctly (widget-graph walk, amp unmute, pin
 * control, EAPD) to maximise that portability, but real codecs carry per-board
 * quirks (EAPD/GPIO, complex widget topologies) that only bare metal exercises.
 *
 * Playback model: hda_init configures the codec path and allocates DMA buffers
 * but stays silent. /dev/audio writes feed a streaming ring. After the last
 * close, hda_poll stops playback when the buffered tail has drained. */
void hda_init(void);

/* Called once after scheduler setup. Only wired analog pairs need a task. */
void hda_start_jack_monitor(void);

/* 1 if an HDA codec output path is configured and /dev/audio can play. */
int  hda_present(void);

/* Append PCM (48 kHz, signed 16-bit, stereo) to the playback buffer.
 * Returns bytes accepted or a negative errno when no bytes were accepted. */
int  hda_audio_write(const void *buf, uint32_t len);

/* End the write session and drain any remaining samples. */
void hda_audio_close(void);

/* Discard the buffered tail. Returns 0 even if idle, -ENODEV if absent. */
int  hda_audio_stop(void);

/* Milliseconds actually played on the current /dev/audio stream (LPIB-derived
 * = what's being heard, the A/V master clock). 0 when idle or no HDA. */
uint64_t hda_play_position_ms(void);

/* Timer-tick hook: advance playback, wake writers and stop after draining. */
void hda_poll(void);

/* Set output volume, 0..100%. Returns 0 or a negative errno. */
int  hda_set_volume(int pct);

/* Format the codec widget graph (pins, config-defaults, connections) into buf
 * for /proc/hda. Returns the length written. */
int  hda_dump(char *buf, int bufsz);

#endif /* HDA_H */
