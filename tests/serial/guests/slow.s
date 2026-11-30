.include "common.s"
main:
    movl $stack_top, %esp
    puts msg_send
    xorl %edi, %edi
1:  movl $2000, %ecx                    # read much slower than the host writes
2:  pause
    loop 2b
    movw $0x3FD, %dx
    inb %dx, %al
    testb $1, %al
    jz 1b
    movw $0x3F8, %dx
    inb %dx, %al
    movl %edi, %edx
    cmpb %dl, %al
    jne fail
    incl %edi
    cmpl $3000, %edi
    jb 1b
    jmp pass
.text
handler: iret
