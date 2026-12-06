use core::arch::naked_asm;

use wdk::println;

use crate::processor::vm_resume;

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
const EXIT_REASON_HLT: u32 = 12;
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

#[unsafe(naked)]
pub extern "C" fn asm_vmexit_handler() {
    naked_asm!(
        "PUSH R15",
        "PUSH R14",
        "PUSH R13",
        "PUSH R12",
        "PUSH R11",
        "PUSH R10",
        "PUSH R9",
        "PUSH R8",
        "PUSH RDI",
        "PUSH RSI",
        "PUSH RBP",
        "PUSH RBP",
        "PUSH RBX",
        "PUSH RDX",
        "PUSH RCX",
        "PUSH RAX",

        // get the first exit before calling Rust or tryin VMRESUME
        "mov eax, {exit_reason_field}",
        "vmread rdx, rax",
        "ja 2f",
        "mov rdx, {read_failed}",
        "2:",
        "mov rax, {not_recorded}",
        "lock cmpxchg [rip + {first_exit_reason}], rdx",

        "MOV RCX, RSP",
        "SUB RSP, 0x28",

        "CALL	{handler}",
        "ADD RSP, 0x28",

        "POP RAX",
        "POP RCX",
        "POP RDX",
        "POP RBX",
        // rsp
        "POP RBP",
        "POP RBP",
        "POP RSI",
        "POP RDI",
        "POP R8",
        "POP R9",
        "POP R10",
        "POP R11",
        "POP R12",
        "POP R13",
        "POP R14",
        "POP R15",

        //  to avoid error in future functions
        "SUB RSP, 0x100",

        "JMP {resume_instruction}",
        handler = sym main_vm_exit_handler,
        resume_instruction = sym vm_resume_instruction,
        exit_reason_field = const VMCS_FIELDS::VM_EXIT_REASON as u32,
        first_exit_reason = sym VMX_FIRST_EXIT_REASON,
        not_recorded = const VMX_NOT_RECORDED as i64,
        read_failed = const VMX_READ_FAILED as i64,
    )
}

extern "C" fn main_vm_exit_handler() {
    println!("In main vmexit handler");
}

extern "C" fn vm_resume_instruction() {
    println!("In vm_resume_instruction");
    // this is VmResumeInstruction
    vm_resume();
}
