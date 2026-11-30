.include "common.s"
main:
    movl $stack_top, %esp
    puts msg
    jmp pass
msg: .asciz "[    1.0] BUG: unable to handle page fault\n"
.text
handler: iret
