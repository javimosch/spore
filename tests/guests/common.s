# Test guests are entered like a Linux kernel: 32-bit, at 1 MiB, esi = zero page
.code32
.text
.global _start
.macro outb_ port, value
    movw $\port, %dx
    movb $\value, %al
    outb %al, %dx
.endm
.macro expect_in port, value
    movw $\port, %dx
    inb %dx, %al
    cmpb $\value, %al
    jne fail
.endm
.macro puts label
    movl $\label, %esi
    call print
.endm
_start:
    jmp main
print:                          # polled, like early console output
1:  lodsb
    testb %al, %al
    jz 3f
    movb %al, %bl
    movw $0x3FD, %dx
2:  inb %dx, %al
    testb $0x20, %al
    jz 2b
    movb %bl, %al
    movw $0x3F8, %dx
    outb %al, %dx
    jmp 1b
3:  ret
pass:
    puts msg_pass
reboot:
    outb_ 0x64, 0xFE
    cli
    hlt
fail:
    puts msg_fail
    jmp reboot
# a descriptor table, the PIC at vectors 0x20.., only IRQ 6 (the network card) unmasked
irq_setup:
    movl $handler, %eax
    movl $(idt + 0x26 * 8), %edi
    movw %ax, (%edi)
    movw $0x10, 2(%edi)
    movw $0x8E00, 4(%edi)
    shrl $16, %eax
    movw %ax, 6(%edi)
    lidt idtr
    outb_ 0x20, 0x11
    outb_ 0xA0, 0x11
    outb_ 0x21, 0x20
    outb_ 0xA1, 0x28
    outb_ 0x21, 0x04
    outb_ 0xA1, 0x02
    outb_ 0x21, 0x01
    outb_ 0xA1, 0x01
    outb_ 0x21, 0xBF
    outb_ 0xA1, 0xFF
    ret
.data
msg_pass: .asciz "PASS\n"
msg_fail: .asciz "FAIL\n"
msg_send: .asciz "SEND\n"
idtr: .word 256 * 8 - 1
      .long idt
.bss
.align 8
idt: .space 256 * 8
.align 16
      .space 4096
stack_top:
.text
