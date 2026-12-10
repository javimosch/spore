.include "common.s"
# The test sends the bytes 0..7 in one piece. After the identity read and one
# data read, spore holds a copy of the rest. Clearing the receive FIFO must
# then lose no input, taken from that copy or not.
.macro take value
1:  movw $0x3FD, %dx
    inb %dx, %al
    testb $1, %al
    jz 1b
    movw $0x3F8, %dx
    inb %dx, %al
    cmpb $\value, %al
    jne fail
.endm
main:
    movl $stack_top, %esp
    puts msg_send
    movw $0x3FD, %dx
2:  inb %dx, %al
    testb $1, %al
    jz 2b
    movw $0x3FA, %dx
    inb %dx, %al
    take 0
    take 1
    outb_ 0x3FA, 0x03
    take 2
    take 3
    take 4
    take 5
    take 6
    take 7
    jmp pass
.text
handler: iret
