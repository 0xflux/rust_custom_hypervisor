use core::{arch::naked_asm, sync::atomic::Ordering::SeqCst};

use crate::processor::{vmx_vmread, vmx_vmwrite};

use super::{VMCS_FIELDS, VMX_FIRST_EXIT_REASON, VMX_NOT_RECORDED, VMX_READ_FAILED};

const EXIT_REASON_EXCEPTION_NMI: u32 = 0;
const EXIT_REASON_EXTERNAL_INTERRUPT: u32 = 1;
const EXIT_REASON_TRIPLE_FAULT: u32 = 2;
const EXIT_REASON_INIT: u32 = 3;
const EXIT_REASON_SIPI: u32 = 4;
const EXIT_REASON_IO_SMI: u32 = 5;
const EXIT_REASON_OTHER_SMI: u32 = 6;
const EXIT_REASON_PENDING_VIRT_INTR: u32 = 7;
const EXIT_REASON_PENDING_VIRT_NMI: u32 = 8;
const EXIT_REASON_TASK_SWITCH: u32 = 9;
const EXIT_REASON_CPUID: u32 = 10;
const EXIT_REASON_GETSEC: u32 = 11;
pub(super) const EXIT_REASON_HLT: u32 = 12;
const EXIT_REASON_INVD: u32 = 13;
const EXIT_REASON_INVLPG: u32 = 14;
const EXIT_REASON_RDPMC: u32 = 15;
const EXIT_REASON_RDTSC: u32 = 16;
const EXIT_REASON_RSM: u32 = 17;
const EXIT_REASON_VMCALL: u32 = 18;
const EXIT_REASON_VMCLEAR: u32 = 19;
const EXIT_REASON_VMLAUNCH: u32 = 20;
const EXIT_REASON_VMPTRLD: u32 = 21;
const EXIT_REASON_VMPTRST: u32 = 22;
const EXIT_REASON_VMREAD: u32 = 23;
const EXIT_REASON_VMRESUME: u32 = 24;
const EXIT_REASON_VMWRITE: u32 = 25;
const EXIT_REASON_VMXOFF: u32 = 26;
const EXIT_REASON_VMXON: u32 = 27;
const EXIT_REASON_CR_ACCESS: u32 = 28;
const EXIT_REASON_DR_ACCESS: u32 = 29;
const EXIT_REASON_IO_INSTRUCTION: u32 = 30;
const EXIT_REASON_MSR_READ: u32 = 31;
const EXIT_REASON_MSR_WRITE: u32 = 32;
const EXIT_REASON_INVALID_GUEST_STATE: u32 = 33;
const EXIT_REASON_MSR_LOADING: u32 = 34;
const EXIT_REASON_MWAIT_INSTRUCTION: u32 = 36;
const EXIT_REASON_MONITOR_TRAP_FLAG: u32 = 37;
const EXIT_REASON_MONITOR_INSTRUCTION: u32 = 39;
const EXIT_REASON_PAUSE_INSTRUCTION: u32 = 40;
const EXIT_REASON_MCE_DURING_VMENTRY: u32 = 41;
const EXIT_REASON_TPR_BELOW_THRESHOLD: u32 = 43;
const EXIT_REASON_APIC_ACCESS: u32 = 44;
const EXIT_REASON_ACCESS_GDTR_OR_IDTR: u32 = 46;
const EXIT_REASON_ACCESS_LDTR_OR_TR: u32 = 47;
const EXIT_REASON_EPT_VIOLATION: u32 = 48;
const EXIT_REASON_EPT_MISCONFIG: u32 = 49;
const EXIT_REASON_INVEPT: u32 = 50;
const EXIT_REASON_RDTSCP: u32 = 51;
const EXIT_REASON_VMX_PREEMPTION_TIMER_EXPIRED: u32 = 52;
const EXIT_REASON_INVVPID: u32 = 53;
const EXIT_REASON_WBINVD: u32 = 54;
const EXIT_REASON_XSETBV: u32 = 55;
const EXIT_REASON_APIC_WRITE: u32 = 56;
const EXIT_REASON_RDRAND: u32 = 57;
const EXIT_REASON_INVPCID: u32 = 58;
const EXIT_REASON_RDSEED: u32 = 61;
const EXIT_REASON_PML_FULL: u32 = 62;
const EXIT_REASON_XSAVES: u32 = 63;
const EXIT_REASON_XRSTORS: u32 = 64;
const EXIT_REASON_PCOMMIT: u32 = 65;
// VM_EXIT_REASON is 32 bits. This bit distinguishes a shutdown from VMfail flags.
pub(super) const VM_EXIT_RETURN: u64 = 1 << 32;

#[repr(C)]
struct GuestRegisters {
    rax: u64,
    rcx: u64,
    rdx: u64,
    rbx: u64,
    rsp: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
}

#[derive(PartialEq, Eq)]
enum ExitAction {
    #[allow(dead_code)]
    Resume,
    Shutdown,
}

#[unsafe(naked)]
pub(super) extern "C" fn save_state(
    _entry: &crate::memory::VirtualMachineState,
    _host_stack_top: u64,
) -> wdk_sys::NTSTATUS {
    naked_asm!(
        // RAX is the return slot. If we gucci VM entry returns STATUS_SUCCESS
        "xor eax, eax",
        "push rax", "push rcx", "push rdx", "push rbx",
        "push rbp", "push rsi", "push rdi", "push r8",
        "push r9", "push r10", "push r11", "push r12",
        "push r13", "push r14", "push r15",
        // shadow space
        "sub rsp, 0x20",
        "mov r8, rsp",
        "call {virtualize}",
        // FAILURE!
        "mov [rsp + 0x90], rax",
        "jmp {restore}",
        virtualize = sym super::virtualise_current_system,
        restore = sym restore_state,
    );
}

#[unsafe(naked)]
pub(super) extern "C" fn restore_state() {
    naked_asm!(
        "add rsp, 0x20",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "pop rbx",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "ret",
    );
}

#[unsafe(naked)]
pub(super) extern "C" fn asm_vmexit_handler() {
    naked_asm!(
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push r11",
        "push r10",
        "push r9",
        "push r8",
        "push rdi",
        "push rsi",
        "push rbp",
        "push 0",
        "push rbx",
        "push rdx",
        "push rcx",
        "push rax",

        // HOST_RSP is 16-byte aligned
        "mov rcx, rsp",
        "sub rsp, 0x20",
        "call {dispatch}",
        "add rsp, 0x20",
        "test rax, rax",
        "jnz 2f",

        "pop rax",
        "pop rcx",
        "pop rdx",
        "pop rbx",
        "add rsp, 8", // VMRESUME loads guest RSP from the VMCS
        "pop rbp",
        "pop rsi",
        "pop rdi",
        "pop r8",
        "pop r9",
        "pop r10",
        "pop r11",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "vmresume",
        // If VMRESUME fails return the flags instead of falling off the stub
        "pushfq",
        "pop rax",
        "jmp 3f",

        "2:",
        "add rsp, {guest_frame_size}",
        "3:",
        "mov rsp, [rsp]",
        "jmp {restore_host}",
        dispatch = sym main_vmexit_handler,
        guest_frame_size = const core::mem::size_of::<GuestRegisters>(),
        restore_host = sym restore_host_frame,
    );
}

#[unsafe(naked)]
extern "C" fn restore_host_frame() {
    naked_asm!(
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rdi", "pop rsi", "pop rbp", "pop rbx",
        "popfq", "ret",
    );
}

extern "C" fn main_vmexit_handler(regs: &mut GuestRegisters) -> u64 {
    let reason = vmx_vmread(VMCS_FIELDS::VM_EXIT_REASON as u64).unwrap_or(VMX_READ_FAILED);
    let _ = VMX_FIRST_EXIT_REASON.compare_exchange(VMX_NOT_RECORDED, reason, SeqCst, SeqCst);
    let shutdown = VM_EXIT_RETURN | u64::from(reason as u32);

    if reason & (1 << 31) != 0 {
        // Late VM-entry failures are not ordinary guest exits
        return shutdown;
    }
    let Some(guest_rsp) = vmx_vmread(VMCS_FIELDS::GUEST_RSP as u64) else {
        return VM_EXIT_RETURN | u64::from(u32::MAX);
    };
    regs.rsp = guest_rsp;

    match dispatch_exit(reason as u16, regs) {
        ExitAction::Resume => {
            if regs.rsp != guest_rsp
                && vmx_vmwrite(VMCS_FIELDS::GUEST_RSP as u64, regs.rsp).is_err()
            {
                return VM_EXIT_RETURN | u64::from(u32::MAX);
            }
            0
        }
        ExitAction::Shutdown => shutdown,
    }
}

fn dispatch_exit(reason: u16, _regs: &mut GuestRegisters) -> ExitAction {
    match u32::from(reason) {
        EXIT_REASON_HLT => ExitAction::Shutdown,
        _ => ExitAction::Shutdown,
    }
}
