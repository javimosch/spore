/* kvm-smp's bridge (system calls, constants, the thread stop primitive) plus
 * the constants for interrupts and the guest descriptor table. No new code. */
#include "smp.h"

static long long kx_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("IRQ_LINE", KVM_IRQ_LINE) C("irq.size", sizeof(struct kvm_irq_level))
    C("irq.irq", offsetof(struct kvm_irq_level, irq))
    C("irq.level", offsetof(struct kvm_irq_level, level))
    C("sregs.gdt.base", offsetof(struct kvm_sregs, gdt) + offsetof(struct kvm_dtable, base))
    C("sregs.gdt.limit", offsetof(struct kvm_sregs, gdt) + offsetof(struct kvm_dtable, limit))
    C("regs.rsi", offsetof(struct kvm_regs, rsi))
#undef C
    abort();
}
