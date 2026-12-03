#include "suite_layout.h"
.section .rodata
.balign 16
.global apple_suite_blob_start, apple_suite_blob_end
apple_suite_blob_start:
.incbin APPLE_SUITE_ELF_PATH
apple_suite_blob_end:
.section .note.GNU-stack,"",%progbits
