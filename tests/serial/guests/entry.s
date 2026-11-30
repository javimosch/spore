.include "common.s"
main:
    movl $stack_top, %esp
    testl %ebp, %ebp
    jnz fail
    testl %edi, %edi
    jnz fail
    testl %ebx, %ebx
    jnz fail
    cmpl $0x53726448, 0x202(%esi)       # the zero page holds the setup header
    jne fail
    movw %cs, %ax
    cmpw $0x10, %ax
    jne fail
    movw %ds, %ax
    cmpw $0x18, %ax
    jne fail
    movw %ss, %ax
    cmpw $0x18, %ax
    jne fail
    movl %cr0, %eax
    testl $0x80000000, %eax
    jnz fail
    pushfl
    popl %eax
    testl $0x200, %eax
    jnz fail
    movw $0x18, %ax                     # the table in memory must back the selectors
    movw %ax, %ds
    movw %ax, %es
    ljmp $0x10, $1f
1:  cmpb $0xFF, 0x210(%esi)
    jne fail
    movl 0x228(%esi), %edi              # command line "abc"
    cmpl $0x00636261, (%edi)
    jne fail
    cmpb $2, 0x1e8(%esi)                # two memory map entries
    jne fail
    movl 0x218(%esi), %edi              # the initramfs, where the page says
    cmpl $0x21214452, (%edi)
    jne fail
    cmpl $4096, 0x21c(%esi)
    jne fail
    jmp pass
.text
handler: iret
