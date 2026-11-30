.include "common.s"
main:
    movl $stack_top, %esp
1:  cli
    hlt
    jmp 1b
.text
handler: iret
