# One guest, many tests: it carries out a list of 16-byte operations
# (op, a, b, c) that the host passes as the "initramfs".
.include "common.s"
.equ DEV, 0xd0001000
.equ TXAVAIL, 0x206000
main:
    movl $stack_top, %esp
    movl 0x218(%esi), %ebp          # the program
    call irq_setup
next:
    movl 0(%ebp), %eax
    movl 4(%ebp), %ebx              # a
    movl 8(%ebp), %ecx              # b
    movl 12(%ebp), %edi             # c
    addl $16, %ebp
    cmpl $0, %eax
    je pass
    cmpl $1, %eax
    je op_write32
    cmpl $2, %eax
    je op_reg_write
    cmpl $3, %eax
    je op_reg_read
    cmpl $4, %eax
    je op_dump
    cmpl $5, %eax
    je op_wait16
    cmpl $6, %eax
    je op_fill
    cmpl $7, %eax
    je op_irq_wait
    cmpl $8, %eax
    je op_hang
    cmpl $9, %eax
    je op_flood
    jmp fail
op_write32:                         # [a] = b
    movl %ecx, (%ebx)
    jmp next
op_reg_write:                       # register a, width b, value c
    cmpl $1, %ecx
    je 1f
    cmpl $2, %ecx
    je 2f
    movl %edi, DEV(%ebx)
    jmp next
1:  movl %edi, %eax
    movb %al, DEV(%ebx)
    jmp next
2:  movl %edi, %eax
    movw %ax, DEV(%ebx)
    jmp next
op_reg_read:                        # print register a, width b
    cmpl $1, %ecx
    je 1f
    cmpl $2, %ecx
    je 2f
    movl DEV(%ebx), %eax
    jmp 3f
1:  movzbl DEV(%ebx), %eax
    jmp 3f
2:  movzwl DEV(%ebx), %eax
3:  call hex32
    call newline
    jmp next
op_dump:                            # print b bytes from a
    testl %ecx, %ecx
    jz 2f
1:  movb (%ebx), %al
    call hex8
    incl %ebx
    decl %ecx
    jnz 1b
2:  call newline
    jmp next
op_wait16:                          # until the 16-bit value at a equals b
    movl $200000000, %edi
1:  cmpw %cx, (%ebx)
    je next
    pause
    decl %edi
    jnz 1b
    puts msg_timeout
    jmp next
op_fill:                            # c bytes from a: value b, b+1, b+2...
1:  movb %cl, (%ebx)
    incb %cl
    incl %ebx
    decl %edi
    jnz 1b
    jmp next
op_flood:                           # offer the same transmit buffer a more times
1:  movzwl TXAVAIL + 2, %eax
    incl %eax
    movw %ax, TXAVAIL + 2
    movl $1, DEV + 0x50
    decl %ebx
    jnz 1b
    jmp next
op_irq_wait:                        # until the card has interrupted a times
1:  cli
    cmpl %ebx, count
    jae 2f
    sti
    hlt
    jmp 1b
2:  jmp next
op_hang:
    cli
    hlt
    jmp op_hang
handler:                            # as the Linux driver: read, acknowledge
    pushl %eax
    pushl %edx
    movl DEV + 0x60, %eax
    movl %eax, DEV + 0x64
    incl count
    movw $0x20, %dx
    movb $0x20, %al
    outb %al, %dx
    popl %edx
    popl %eax
    iret
# al = byte to print as two hex digits
putc:
    pushl %edx
    pushl %eax
    movw $0x3FD, %dx
1:  inb %dx, %al
    testb $0x20, %al
    jz 1b
    popl %eax
    movw $0x3F8, %dx
    outb %al, %dx
    popl %edx
    ret
newline:
    movb $10, %al
    jmp putc
hex8:
    pushl %eax
    shrb $4, %al
    call digit
    popl %eax
digit:
    pushl %eax
    andb $15, %al
    addb $'0', %al
    cmpb $'9', %al
    jbe 1f
    addb $39, %al
1:  call putc
    popl %eax
    ret
hex32:
    pushl %ecx
    movl $4, %ecx
1:  roll $8, %eax
    call hex8
    decl %ecx
    jnz 1b
    popl %ecx
    ret
.data
count: .long 0
msg_timeout: .asciz "TIMEOUT\n"
.text
