.include "common.s"
main:
    movl $stack_top, %esp
    call irq_setup
    outb_ 0x3F9, 0x02
1:  cli                                 # check with interrupts off, then
    cmpl $40, count                     # "sti; hlt" cannot miss the last one
    jae 4f
    sti
    hlt
    jmp 1b
4:
    outb_ 0x3F9, 0x00
    outb_ 0x3F8, 0x0A
    jmp pass
handler:
    pushl %eax
    pushl %edx
    movw $0x3FA, %dx
    inb %dx, %al
    andb $0x0F, %al
    cmpb $0x02, %al
    jne 2f
    cmpl $40, count                     # exactly forty, however many arrive
    jae 2f
    incl count
    movw $0x3F8, %dx
    movb $'.', %al
    outb %al, %dx
2:  movw $0x20, %dx
    movb $0x20, %al
    outb %al, %dx
    popl %edx
    popl %eax
    iret
.data
count: .long 0
.text
