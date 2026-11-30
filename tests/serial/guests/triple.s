.include "common.s"
main:
    movl $stack_top, %esp
    lidt none
    int3
none: .word 0
      .long 0
.text
handler: iret
