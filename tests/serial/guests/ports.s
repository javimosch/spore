.include "common.s"
main:
    movl $stack_top, %esp
    outb_ 0x80, 0x01
    expect_in 0x70, 0xFF                # an absent device reads as all ones
    movw $0xCFC, %dx
    inl %dx, %eax
    cmpl $0xFFFFFFFF, %eax
    jne fail
    expect_in 0x64, 0x00
    outb_ 0x64, 0xAD                    # another keyboard command: ignored
    jmp pass
.text
handler: iret
