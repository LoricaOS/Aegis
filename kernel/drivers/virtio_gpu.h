/* virtio_gpu.h — virtio 1.0 GPU (2D scanout) on the shared virtio core
 *
 * First step of the GPU/OpenCL program: a working virtio-gpu 2D pipeline
 * (GET_DISPLAY_INFO → RESOURCE_CREATE_2D → ATTACH_BACKING → SET_SCANOUT →
 * TRANSFER_TO_HOST_2D → RESOURCE_FLUSH). 3D/virgl and a compute path build on
 * this later.
 */
#ifndef VIRTIO_GPU_H
#define VIRTIO_GPU_H

#include <stdint.h>

enum { FB_CURSOR_HIDE, FB_CURSOR_MOVE, FB_CURSOR_UPDATE };
struct fb_cursor_image {
    uint32_t hot_x, hot_y;
    uint32_t pixels[20][16]; /* native ARGB, transparent outside the sprite */
};

/* Optional cursor queue. UPDATE supplies a sprite, MOVE reuses it.
 * Positions are the tip of the pointer in scanout coordinates. */
int virtio_gpu_cursor(uint32_t op, uint32_t x, uint32_t y,
                      const struct fb_cursor_image *image);

enum { FB_MAX_RECTS = 16 };
struct fb_rect { uint32_t x, y, w, h; };
/* Returns the number of scanout bytes submitted, zero on failure.
 * A NULL list requests the original full-screen 515 operation.
 * On success, full (if supplied) reports the actual update type. */
uint64_t virtio_gpu_present(const struct fb_rect *rects, unsigned count, int *full);

/* Probe for a virtio-gpu and prepare a guest-backed framebuffer. With
 * defer_scanout, wait for the compositor's first frame before selecting
 * scanout 0. Otherwise present the boot test pattern. Silent if no device. */
void virtio_gpu_init(int defer_scanout);

/* 1 if a virtio-gpu was brought up and its backing framebuffer is live.
 * sys_fb_map uses this to publish the GPU backing to a compositor. */
int virtio_gpu_active(void);

/* Return the linear BGRX framebuffer backing + geometry, or NULL/0 if inactive.
 * The buffer is virtually contiguous in KVA (physically scattered pages bound to
 * the GPU resource via ATTACH_BACKING). */
uint8_t *virtio_gpu_framebuffer(uint32_t *w, uint32_t *h, uint32_t *pitch);

#endif /* VIRTIO_GPU_H */
