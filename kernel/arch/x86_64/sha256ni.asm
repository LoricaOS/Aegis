; One SHA-256 block for the encrypted root driver. RDI is the eight
; chaining words, RSI the message, RDX the same constants used by C.
; Like aesni.asm, keep the operation resident, preserve every borrowed
; register and use no VEX instructions (so upper lanes are unchanged).
bits 64
section .rodata align=16
big_endian: db 3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12

section .text
global x86_sha256_block
x86_sha256_block:
    sub     rsp, 128
%assign r 0
%rep 8
    movdqu  [rsp + 16*r], xmm%+r
%assign r r+1
%endrep

    ; SHA256RNDS2 consumes ABEF and CDGH, high to low.
    movq    xmm1, [rdi + 16]
    movhps  xmm1, [rdi]
    pshufd  xmm1, xmm1, 0xb1
    movq    xmm2, [rdi + 24]
    movhps  xmm2, [rdi + 8]
    pshufd  xmm2, xmm2, 0xb1

    ; The four message registers form a rolling 16-word schedule.
%assign i 0
%rep 16
%assign a 3+(i&3)
%assign b 3+((i+1)&3)
%assign c 3+((i+2)&3)
%assign d 3+((i+3)&3)
%if i < 4
    movdqu      xmm%+a, [rsi + 16*i]
    pshufb      xmm%+a, [rel big_endian]
%else
    sha256msg1  xmm%+a, xmm%+b
    movdqa      xmm7, xmm%+d
    palignr     xmm7, xmm%+c, 4
    paddd       xmm%+a, xmm7
    sha256msg2  xmm%+a, xmm%+d
%endif
    movdqu      xmm0, [rdx + 16*i]
    paddd       xmm0, xmm%+a
    sha256rnds2 xmm2, xmm1, xmm0
    pshufd      xmm0, xmm0, 0x0e
    sha256rnds2 xmm1, xmm2, xmm0
%assign i i+1
%endrep

    pshufd      xmm1, xmm1, 0xb1
    pshufd      xmm2, xmm2, 0xb1
    movdqa      xmm0, xmm1
    punpckhqdq  xmm0, xmm2
    punpcklqdq  xmm1, xmm2
    movdqu      xmm2, [rdi]
    movdqu      xmm3, [rdi + 16]
    paddd       xmm0, xmm2
    paddd       xmm1, xmm3
    movdqu      [rdi], xmm0
    movdqu      [rdi + 16], xmm1

%assign r 0
%rep 8
    movdqu  xmm%+r, [rsp + 16*r]
%assign r r+1
%endrep
    add     rsp, 128
    ret
