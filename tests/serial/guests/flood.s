.include "common.s"
main:
    movl $stack_top, %esp
    movw $0x3F8, %dx
    movb $0x41, %al
1:  outb %al, %dx
    jmp 1b
.text
handler: iret
