#include "rootfs_layout.h"
.section .rodata.rootfs_blob, "a"
.balign 4096
.global apple_rootfs_blob
.hidden apple_rootfs_blob
apple_rootfs_blob:
.incbin APPLE_ROOTFS_BINARY_PATH
.global apple_rootfs_blob_end
.hidden apple_rootfs_blob_end
apple_rootfs_blob_end:
