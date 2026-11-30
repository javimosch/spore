/* Milestone 1's bridge (system calls, deadline) plus the extra kernel constants
 * and structure offsets this spike needs. Still no VM or device logic in C. */
#include "core.h"

static long long kl_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("CREATE_IRQCHIP", KVM_CREATE_IRQCHIP) C("CREATE_PIT2", KVM_CREATE_PIT2)
    C("PIT_SPEAKER_DUMMY", KVM_PIT_SPEAKER_DUMMY) C("pit.size", sizeof(struct kvm_pit_config))
    C("pit.flags", offsetof(struct kvm_pit_config, flags))
    C("SET_IDENTITY_MAP_ADDR", KVM_SET_IDENTITY_MAP_ADDR)
    C("GET_SUPPORTED_CPUID", KVM_GET_SUPPORTED_CPUID) C("SET_CPUID2", KVM_SET_CPUID2)
    C("cpuid.head", sizeof(struct kvm_cpuid2)) C("cpuid.entry", sizeof(struct kvm_cpuid_entry2))
    C("cpuid.nent", offsetof(struct kvm_cpuid2, nent))
    C("IO_IN", KVM_EXIT_IO_IN)
    C("sregs.cs", offsetof(struct kvm_sregs, cs)) C("sregs.ds", offsetof(struct kvm_sregs, ds))
    C("sregs.es", offsetof(struct kvm_sregs, es)) C("sregs.fs", offsetof(struct kvm_sregs, fs))
    C("sregs.gs", offsetof(struct kvm_sregs, gs)) C("sregs.ss", offsetof(struct kvm_sregs, ss))
    C("sregs.cr0", offsetof(struct kvm_sregs, cr0))
    C("seg.base", offsetof(struct kvm_segment, base)) C("seg.limit", offsetof(struct kvm_segment, limit))
    C("seg.selector", offsetof(struct kvm_segment, selector)) C("seg.type", offsetof(struct kvm_segment, type))
    C("seg.present", offsetof(struct kvm_segment, present)) C("seg.dpl", offsetof(struct kvm_segment, dpl))
    C("seg.db", offsetof(struct kvm_segment, db)) C("seg.s", offsetof(struct kvm_segment, s))
    C("seg.l", offsetof(struct kvm_segment, l)) C("seg.g", offsetof(struct kvm_segment, g))
    C("seg.unusable", offsetof(struct kvm_segment, unusable))
    C("regs.rax", offsetof(struct kvm_regs, rax)) C("regs.rbx", offsetof(struct kvm_regs, rbx))
#undef C
    abort();
}
