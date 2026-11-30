.include "common.s"
main:
    movl $stack_top, %esp
    expect_in 0x3FA, 0x01
    outb_ 0x3F9, 0x02                   # enable "send done": pending at once
    expect_in 0x3FA, 0x02
    expect_in 0x3FA, 0x01               # reading that cause cleared it
    outb_ 0x3F8, 0x0A                   # sending raises it again
    expect_in 0x3FA, 0x02
    outb_ 0x3FC, 0x10                   # loopback: receive and send pending
    outb_ 0x3F9, 0x03
    outb_ 0x3F8, 0x55
    expect_in 0x3FA, 0x04               # receive comes first
    expect_in 0x3F8, 0x55
    expect_in 0x3FA, 0x02
    expect_in 0x3FA, 0x01
    outb_ 0x3F9, 0x00
    outb_ 0x3FC, 0x00
    jmp pass
.text
handler: iret
