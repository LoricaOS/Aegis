; AES-256 block operation for the disk driver. RDI points at the 16-byte
; block, RSI at the existing 15 round keys, EDX is nonzero for encryption.
; Neither pointer requires alignment. The caller has masked interrupts.
;
; Use only legacy (non-VEX) instructions to preserve the upper YMM halves.
; Save both borrowed registers, make no calls, and return with user state
; intact. No FPU ownership changes or arithmetic on the x87 stack.
bits 64
section .text
global x86_aes256_block
x86_aes256_block:
    sub     rsp, 32
    movdqu  [rsp], xmm0
    movdqu  [rsp + 16], xmm1
    movdqu  xmm0, [rdi]
    test    edx, edx
    jz      .decrypt

    movdqu  xmm1, [rsi]
    pxor    xmm0, xmm1
%assign i 1
%rep 13
    movdqu  xmm1, [rsi + 16*i]
    aesenc  xmm0, xmm1
%assign i i+1
%endrep
    movdqu  xmm1, [rsi + 224]
    aesenclast xmm0, xmm1
    jmp     .done

.decrypt:
    movdqu  xmm1, [rsi + 224]
    pxor    xmm0, xmm1
    ; AESDEC takes inverse-mixed intermediate keys. Keep the encryption
    ; schedule immutable so parallel readers and writers can share it.
%assign i 13
%rep 13
    movdqu  xmm1, [rsi + 16*i]
    aesimc  xmm1, xmm1
    aesdec  xmm0, xmm1
%assign i i-1
%endrep
    movdqu  xmm1, [rsi]
    aesdeclast xmm0, xmm1
.done:
    movdqu  [rdi], xmm0
    movdqu  xmm0, [rsp]
    movdqu  xmm1, [rsp + 16]
    add     rsp, 32
    ret
