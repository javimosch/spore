.include "common.s"
main:
    movl $stack_top, %esp
    call irq_setup
    outb_ 0x3F9, 0x01
    puts msg_send
1:  cli
    cmpl $1000, count
    jae 4f
    sti
    hlt
    jmp 1b
4:
    cmpl $0, wrong
    jne fail
    jmp pass
handler:                                # takes ONE byte, so each needs a new edge
    pushl %eax
    pushl %edx
    movw $0x3FD, %dx
    inb %dx, %al
    testb $1, %al
    jz 3f
    movw $0x3F8, %dx
    inb %dx, %al
    movl count, %edx
    cmpb %dl, %al                       # byte number n carries n mod 256
    je 2f
    movl $1, wrong
2:  incl count
3:  movw $0x20, %dx
    movb $0x20, %al
    outb %al, %dx
    popl %edx
    popl %eax
    iret
.data
count: .long 0
wrong: .long 0
.text
