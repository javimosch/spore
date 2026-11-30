.include "common.s"
main:
    movl $stack_top, %esp
    jmp reboot
.text
handler: iret
