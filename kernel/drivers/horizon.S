/* Immutable artwork. No new dependencies for kernel or self-hosted builds.
 * tools/render-horizon.py generates the files. Keep the development artwork
 * out of the normal image, even without linker garbage collection. */
#ifdef __APPLE__  /* native framebuffer tests */
.section __TEXT,__const
#define SYMBOL(n) _hz_##n
#else
.section .rodata.horizon,"a",%progbits
#define SYMBOL(n) hz_##n
#endif
.macro artwork sym, file
.balign 4
.globl \sym
\sym:
.incbin "\file"
.endm

artwork SYMBOL(night), "assets/horizon/compiled/night.bin"
artwork SYMBOL(dawn), "assets/horizon/compiled/dawn.bin"
artwork SYMBOL(panic), "assets/horizon/compiled/panic.bin"
artwork SYMBOL(init), "assets/horizon/compiled/init.bin"
artwork SYMBOL(mark), "assets/horizon/compiled/mark.bin"
artwork SYMBOL(sans), "assets/horizon/compiled/sans.bin"
artwork SYMBOL(mono), "assets/horizon/compiled/mono.bin"
#ifdef AEGIS_DEVELOPMENT
artwork SYMBOL(dev), "assets/horizon/compiled/dev.bin"
#endif
#ifndef __APPLE__
.section .note.GNU-stack,"",%progbits
#endif
