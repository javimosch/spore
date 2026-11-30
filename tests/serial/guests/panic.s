.include "common.s"
main:
    movl $stack_top, %esp
    puts msg
    jmp reboot
msg: .asciz "Kernel panic - not syncing: test\n"
handler: iret
