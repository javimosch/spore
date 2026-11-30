.include "common.s"
main:
    movl $stack_top, %esp
    movl $1, 0x40000000
    jmp pass
.text
handler: iret
