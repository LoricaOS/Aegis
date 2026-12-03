.section .rodata
.balign 8
.global apple_user_elf
.global apple_user_elf_end
apple_user_elf:
#ifdef APPLE_SWEEP_CHECKPOINT
.incbin "build/applesweep/user.elf"
#elif defined(APPLE_VIGIL_CHECKPOINT)
.incbin "build/applevigil/user.elf"
#elif defined(APPLE_ROOTFS_CHECKPOINT)
.incbin "build/applerootfs/user.elf"
#elif defined(APPLE_INIT_CHECKPOINT)
.incbin "build/appleinit/user.elf"
#else
.incbin "build/appleuser/user.elf"
#endif
apple_user_elf_end:
