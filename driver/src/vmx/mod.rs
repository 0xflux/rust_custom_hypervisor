use core::{
    arch::{asm, naked_asm},
    ffi::c_void,
    ptr::null_mut,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

use alloc::{boxed::Box, vec::Vec};
use anyhow::{Result, ensure};
use bitfield::bitfield;
use wdk::{nt_success, paged_code, println};
use wdk_sys::{
    BOOLEAN, FALSE, KAFFINITY, NTSTATUS, PAGE_SIZE, PUCHAR, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_REQUEST_ABORTED, STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL, TRUE, UCHAR, ULONG, ULONG32, ULONG64, USHORT,
    ntddk::{
        KeLowerIrql, KeQueryActiveProcessors, KeRevertToUserAffinityThreadEx,
        KeSetSystemAffinityThreadEx, KfRaiseIrql, MmAllocateNonCachedMemory,
    },
};

use crate::{
    globals::GLOBALS,
    memory::{
        AllocationType, VirtualMachineState, VmxRegionTypeForAllocation, allocate_vmx_region,
        virtual_to_physical_address,
    },
    processor::{
        __readcr0, __readcr3, __readcr4, clear_vmcs_state, enable_vmx_operation, is_vmx_supported,
        load_vmcs, print_cpu_id, read_msr, vmx_vmread, vmx_vmwrite,
    },
    vmx::{
        SegRegs::{CS, DS, ES, FS, GS, LDTR, SS, TR},
        VMCS_FIELDS::{
            CPU_BASED_VM_EXEC_CONTROL, CR3_TARGET_COUNT, CR3_TARGET_VALUE0, CR3_TARGET_VALUE1,
            CR3_TARGET_VALUE2, CR3_TARGET_VALUE3, GUEST_ACTIVITY_STATE, GUEST_CR0, GUEST_CR3,
            GUEST_CR4, GUEST_DR7, GUEST_ES_AR_BYTES, GUEST_ES_BASE, GUEST_ES_LIMIT,
            GUEST_ES_SELECTOR, GUEST_FS_BASE, GUEST_GDTR_BASE, GUEST_GDTR_LIMIT, GUEST_GS_BASE,
            GUEST_IA32_DEBUGCTL, GUEST_IA32_DEBUGCTL_HIGH, GUEST_IDTR_BASE, GUEST_IDTR_LIMIT,
            GUEST_INTERRUPTIBILITY_INFO, GUEST_RFLAGS, GUEST_RIP, GUEST_RSP, GUEST_SYSENTER_CS,
            GUEST_SYSENTER_EIP, GUEST_SYSENTER_ESP, HOST_CR0, HOST_CR3, HOST_CR4, HOST_CS_SELECTOR,
            HOST_DS_SELECTOR, HOST_ES_SELECTOR, HOST_FS_BASE, HOST_FS_SELECTOR, HOST_GDTR_BASE,
            HOST_GS_BASE, HOST_GS_SELECTOR, HOST_IA32_SYSENTER_CS, HOST_IA32_SYSENTER_EIP,
            HOST_IA32_SYSENTER_ESP, HOST_IDTR_BASE, HOST_RIP, HOST_SS_SELECTOR, HOST_TR_BASE,
            HOST_TR_SELECTOR, PAGE_FAULT_ERROR_CODE_MASK, PAGE_FAULT_ERROR_CODE_MATCH,
            PIN_BASED_VM_EXEC_CONTROL, SECONDARY_VM_EXEC_CONTROL, TSC_OFFSET, TSC_OFFSET_HIGH,
            VM_ENTRY_CONTROLS, VM_ENTRY_INTR_INFO_FIELD, VM_ENTRY_MSR_LOAD_COUNT, VM_EXIT_CONTROLS,
            VM_EXIT_MSR_LOAD_COUNT, VM_EXIT_MSR_STORE_COUNT, VMCS_LINK_POINTER,
        },
        vmexit::{asm_vmexit_handler, restore_state, save_state},
    },
};

mod vmexit;

const VMX_NOT_RECORDED: u64 = u64::MAX;
const VMX_READ_FAILED: u64 = u64::MAX - 1;
#[unsafe(no_mangle)]
static VMX_LAUNCH_RFLAGS: AtomicU64 = AtomicU64::new(VMX_NOT_RECORDED);
#[unsafe(no_mangle)]
static VMX_LAUNCH_ERROR: AtomicU64 = AtomicU64::new(VMX_NOT_RECORDED);
#[unsafe(no_mangle)]
static VMX_FIRST_EXIT_REASON: AtomicU64 = AtomicU64::new(VMX_NOT_RECORDED);

pub const VMM_STACK_SIZE: u64 = 0x8000;

const MSR_IA32_DEBUGCTL: u32 = 0x1D9;

//
// Primary processor-based VM execution controls
//
const CPU_BASED_VIRTUAL_INTR_PENDING: u32 = 0x00000004;
const CPU_BASED_USE_TSC_OFFSETING: u32 = 0x00000008;
const CPU_BASED_HLT_EXITING: u32 = 0x00000080;
const CPU_BASED_INVLPG_EXITING: u32 = 0x00000200;
const CPU_BASED_MWAIT_EXITING: u32 = 0x00000400;
const CPU_BASED_RDPMC_EXITING: u32 = 0x00000800;
const CPU_BASED_RDTSC_EXITING: u32 = 0x00001000;
const CPU_BASED_CR3_LOAD_EXITING: u32 = 0x00008000;
const CPU_BASED_CR3_STORE_EXITING: u32 = 0x00010000;
const CPU_BASED_CR8_LOAD_EXITING: u32 = 0x00080000;
const CPU_BASED_CR8_STORE_EXITING: u32 = 0x00100000;
const CPU_BASED_TPR_SHADOW: u32 = 0x00200000;
const CPU_BASED_VIRTUAL_NMI_PENDING: u32 = 0x00400000;
const CPU_BASED_MOV_DR_EXITING: u32 = 0x00800000;
const CPU_BASED_UNCOND_IO_EXITING: u32 = 0x01000000;
const CPU_BASED_ACTIVATE_IO_BITMAP: u32 = 0x02000000;
const CPU_BASED_MONITOR_TRAP_FLAG: u32 = 0x08000000;
const CPU_BASED_ACTIVATE_MSR_BITMAP: u32 = 0x10000000;
const CPU_BASED_MONITOR_EXITING: u32 = 0x20000000;
const CPU_BASED_PAUSE_EXITING: u32 = 0x40000000;
const CPU_BASED_ACTIVATE_SECONDARY_CONTROLS: u32 = 0x80000000;

//
// Secondary processor-based VM execution controls
//
const CPU_BASED_CTL2_ENABLE_EPT: u32 = 0x2;
const CPU_BASED_CTL2_RDTSCP: u32 = 0x8;
const CPU_BASED_CTL2_ENABLE_VPID: u32 = 0x20;
const CPU_BASED_CTL2_UNRESTRICTED_GUEST: u32 = 0x80;
const CPU_BASED_CTL2_ENABLE_INVPCID: u32 = 1 << 12;
const CPU_BASED_CTL2_ENABLE_XSAVES: u32 = 1 << 20;
const CPU_BASED_CTL2_ENABLE_USER_WAIT_PAUSE: u32 = 1 << 26;
const CPU_BASED_CTL2_ENABLE_VMFUNC: u32 = 0x2000;

//
// VM-entry Control Bits
// The VM-entry controls constitute a 32-bit vector that governs the basic operation of VM entries
//
const VM_ENTRY_IA32E_MODE: u32 = 0x00000200;
const VM_ENTRY_SMM: u32 = 0x00000400;
const VM_ENTRY_DEACT_DUAL_MONITOR: u32 = 0x00000800;
const VM_ENTRY_LOAD_GUEST_PAT: u32 = 0x00004000;

//
// VM-exit Control Bits
//
const VM_EXIT_IA32E_MODE: u32 = 0x00000200;
const VM_EXIT_ACK_INTR_ON_EXIT: u32 = 0x00008000;
const VM_EXIT_SAVE_GUEST_PAT: u32 = 0x00040000;
const VM_EXIT_LOAD_HOST_PAT: u32 = 0x00080000;

//
// PIN-Based Execution Control
//
const PIN_BASED_VM_EXECUTION_CONTROLS_EXTERNAL_INTERRUPT: u32 = 0x00000001;
const PIN_BASED_VM_EXECUTION_CONTROLS_NMI_EXITING: u32 = 0x00000008;
const PIN_BASED_VM_EXECUTION_CONTROLS_VIRTUAL_NMI: u32 = 0x00000020;
const PIN_BASED_VM_EXECUTION_CONTROLS_ACTIVE_VMX_TIMER: u32 = 0x00000040;
const PIN_BASED_VM_EXECUTION_CONTROLS_PROCESS_POSTED_INTERRUPTS: u32 = 0x00000080;

bitfield! {
    #[repr(transparent)]
    #[derive(Clone, Copy, Default)]
    pub struct SegmentAttributes(pub u16);
    impl Debug;
    USHORT;

    pub segment_type, set_segment_type: 3, 0;
    pub s,            set_s:            4;
    pub dpl,          set_dpl:          6, 5;
    pub p,            set_p:            7;
    pub avl,          set_avl:          8;
    pub l,            set_l:            9;
    pub db,           set_db:          10;
    pub g,            set_g:           11;
    pub gap,          set_gap:         15, 12;
}

#[repr(C)]
#[derive(Default, Debug, Copy, Clone)]
struct SegmetnSelector {
    sel: USHORT,
    attributes: SegmentAttributes,
    limit: ULONG32,
    base: ULONG64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct SegmentDescriptor {
    limit0: USHORT,
    base0: USHORT,
    base1: UCHAR,
    attr0: UCHAR,
    limit1attr1: UCHAR,
    base2: UCHAR,
}

#[unsafe(naked)]
extern "C" fn get_gdt_base() -> u64 {
    naked_asm!(
        // we can use the shadow space for this..
        "sgdt [rsp + 8]",
        // + 10 decimal not hex..
        "mov rax, qword ptr [rsp + 10]",
        "ret",
    )
}

#[unsafe(naked)]
extern "C" fn get_cs() -> u64 {
    naked_asm!("mov rax, cs", "ret")
}

#[unsafe(naked)]
extern "C" fn get_ds() -> u64 {
    naked_asm!("mov rax, ds", "ret")
}

#[unsafe(naked)]
extern "C" fn get_es() -> u64 {
    naked_asm!("mov rax, es", "ret")
}

#[unsafe(naked)]
extern "C" fn get_ss() -> u64 {
    naked_asm!("mov rax, ss", "ret")
}

#[unsafe(naked)]
extern "C" fn get_fs() -> u64 {
    naked_asm!("mov rax, fs", "ret")
}

#[unsafe(naked)]
extern "C" fn get_gs() -> u64 {
    naked_asm!("mov rax, gs", "ret")
}

#[unsafe(naked)]
extern "C" fn get_ldtr() -> u64 {
    naked_asm!("sldt rax", "ret")
}

#[unsafe(naked)]
extern "C" fn get_tr() -> u64 {
    naked_asm!("str rax", "ret")
}

#[unsafe(naked)]
extern "C" fn get_idt_base() -> u64 {
    naked_asm!(
        // we can use the shadow space for this..
        "sidt [rsp + 8]",
        // + 10 decimal not hex..
        "mov rax, qword ptr [rsp + 10]",
        "ret",
    )
}

#[unsafe(naked)]
extern "C" fn get_gdt_limit() -> u64 {
    naked_asm!(
        // we can use the shadow space for this..
        "sgdt [rsp + 8]",
        "mov ax, word ptr [rsp + 8]",
        "ret",
    )
}

#[unsafe(naked)]
extern "C" fn get_idt_limit() -> u64 {
    naked_asm!(
        // we can use the shadow space for this..
        "sidt [rsp + 8]",
        "mov ax, word ptr [rsp + 8]",
        "ret",
    )
}

#[unsafe(naked)]
extern "C" fn get_rflags() -> u64 {
    naked_asm!("pushfq", "pop rax", "ret");
}

const MSR_IA32_SYSENTER_CS: u32 = 0x174;
const MSR_IA32_SYSENTER_ESP: u32 = 0x175;
const MSR_IA32_SYSENTER_EIP: u32 = 0x176;

const MSR_FS_BASE: u64 = 0xC0000100;
const MSR_GS_BASE: u64 = 0xC0000101;
const MSR_SHADOW_GS_BASE: u64 = 0xC0000102; // SwapGS GS shadow

const MSR_IA32_VMX_BASIC: u32 = 0x480;
const MSR_IA32_VMX_PINBASED_CTLS: u32 = 0x481;
const MSR_IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
const MSR_IA32_VMX_EXIT_CTLS: u32 = 0x483;
const MSR_IA32_VMX_ENTRY_CTLS: u32 = 0x484;
const MSR_IA32_VMX_MISC: u32 = 0x485;
const MSR_IA32_VMX_CR0_FIXED0: u32 = 0x486;
const MSR_IA32_VMX_CR0_FIXED1: u32 = 0x487;
const MSR_IA32_VMX_CR4_FIXED0: u32 = 0x488;
const MSR_IA32_VMX_CR4_FIXED1: u32 = 0x489;
const MSR_IA32_VMX_VMCS_ENUM: u32 = 0x48A;
const MSR_IA32_VMX_PROCBASED_CTLS2: u32 = 0x48B;
const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x48C;
const MSR_IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x48D;
const MSR_IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x48E;
const MSR_IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x48F;
const MSR_IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x490;
const MSR_IA32_VMX_VMFUNC: u32 = 0x491;

#[repr(C)]
#[allow(non_camel_case_types)]
enum VMCS_FIELDS {
    GUEST_ES_SELECTOR = 0x00000800,
    GUEST_CS_SELECTOR = 0x00000802,
    GUEST_SS_SELECTOR = 0x00000804,
    GUEST_DS_SELECTOR = 0x00000806,
    GUEST_FS_SELECTOR = 0x00000808,
    GUEST_GS_SELECTOR = 0x0000080a,
    GUEST_LDTR_SELECTOR = 0x0000080c,
    GUEST_TR_SELECTOR = 0x0000080e,
    HOST_ES_SELECTOR = 0x00000c00,
    HOST_CS_SELECTOR = 0x00000c02,
    HOST_SS_SELECTOR = 0x00000c04,
    HOST_DS_SELECTOR = 0x00000c06,
    HOST_FS_SELECTOR = 0x00000c08,
    HOST_GS_SELECTOR = 0x00000c0a,
    HOST_TR_SELECTOR = 0x00000c0c,
    IO_BITMAP_A = 0x00002000,
    IO_BITMAP_A_HIGH = 0x00002001,
    IO_BITMAP_B = 0x00002002,
    IO_BITMAP_B_HIGH = 0x00002003,
    MSR_BITMAP = 0x00002004,
    MSR_BITMAP_HIGH = 0x00002005,
    VM_EXIT_MSR_STORE_ADDR = 0x00002006,
    VM_EXIT_MSR_STORE_ADDR_HIGH = 0x00002007,
    VM_EXIT_MSR_LOAD_ADDR = 0x00002008,
    VM_EXIT_MSR_LOAD_ADDR_HIGH = 0x00002009,
    VM_ENTRY_MSR_LOAD_ADDR = 0x0000200a,
    VM_ENTRY_MSR_LOAD_ADDR_HIGH = 0x0000200b,
    TSC_OFFSET = 0x00002010,
    TSC_OFFSET_HIGH = 0x00002011,
    VIRTUAL_APIC_PAGE_ADDR = 0x00002012,
    VIRTUAL_APIC_PAGE_ADDR_HIGH = 0x00002013,
    VMFUNC_CONTROLS = 0x00002018,
    VMFUNC_CONTROLS_HIGH = 0x00002019,
    EPT_POINTER = 0x0000201A,
    EPT_POINTER_HIGH = 0x0000201B,
    EPTP_LIST = 0x00002024,
    EPTP_LIST_HIGH = 0x00002025,
    GUEST_PHYSICAL_ADDRESS = 0x2400,
    GUEST_PHYSICAL_ADDRESS_HIGH = 0x2401,
    VMCS_LINK_POINTER = 0x00002800,
    VMCS_LINK_POINTER_HIGH = 0x00002801,
    GUEST_IA32_DEBUGCTL = 0x00002802,
    GUEST_IA32_DEBUGCTL_HIGH = 0x00002803,
    PIN_BASED_VM_EXEC_CONTROL = 0x00004000,
    CPU_BASED_VM_EXEC_CONTROL = 0x00004002,
    EXCEPTION_BITMAP = 0x00004004,
    PAGE_FAULT_ERROR_CODE_MASK = 0x00004006,
    PAGE_FAULT_ERROR_CODE_MATCH = 0x00004008,
    CR3_TARGET_COUNT = 0x0000400a,
    VM_EXIT_CONTROLS = 0x0000400c,
    VM_EXIT_MSR_STORE_COUNT = 0x0000400e,
    VM_EXIT_MSR_LOAD_COUNT = 0x00004010,
    VM_ENTRY_CONTROLS = 0x00004012,
    VM_ENTRY_MSR_LOAD_COUNT = 0x00004014,
    VM_ENTRY_INTR_INFO_FIELD = 0x00004016,
    VM_ENTRY_EXCEPTION_ERROR_CODE = 0x00004018,
    VM_ENTRY_INSTRUCTION_LEN = 0x0000401a,
    TPR_THRESHOLD = 0x0000401c,
    SECONDARY_VM_EXEC_CONTROL = 0x0000401e,
    VM_INSTRUCTION_ERROR = 0x00004400,
    VM_EXIT_REASON = 0x00004402,
    VM_EXIT_INTR_INFO = 0x00004404,
    VM_EXIT_INTR_ERROR_CODE = 0x00004406,
    IDT_VECTORING_INFO_FIELD = 0x00004408,
    IDT_VECTORING_ERROR_CODE = 0x0000440a,
    VM_EXIT_INSTRUCTION_LEN = 0x0000440c,
    VMX_INSTRUCTION_INFO = 0x0000440e,
    GUEST_ES_LIMIT = 0x00004800,
    GUEST_CS_LIMIT = 0x00004802,
    GUEST_SS_LIMIT = 0x00004804,
    GUEST_DS_LIMIT = 0x00004806,
    GUEST_FS_LIMIT = 0x00004808,
    GUEST_GS_LIMIT = 0x0000480a,
    GUEST_LDTR_LIMIT = 0x0000480c,
    GUEST_TR_LIMIT = 0x0000480e,
    GUEST_GDTR_LIMIT = 0x00004810,
    GUEST_IDTR_LIMIT = 0x00004812,
    GUEST_ES_AR_BYTES = 0x00004814,
    GUEST_CS_AR_BYTES = 0x00004816,
    GUEST_SS_AR_BYTES = 0x00004818,
    GUEST_DS_AR_BYTES = 0x0000481a,
    GUEST_FS_AR_BYTES = 0x0000481c,
    GUEST_GS_AR_BYTES = 0x0000481e,
    GUEST_LDTR_AR_BYTES = 0x00004820,
    GUEST_TR_AR_BYTES = 0x00004822,
    GUEST_INTERRUPTIBILITY_INFO = 0x00004824,
    GUEST_ACTIVITY_STATE = 0x00004826,
    GUEST_SM_BASE = 0x00004828,
    GUEST_SYSENTER_CS = 0x0000482A,
    HOST_IA32_SYSENTER_CS = 0x00004c00,
    CR0_GUEST_HOST_MASK = 0x00006000,
    CR4_GUEST_HOST_MASK = 0x00006002,
    CR0_READ_SHADOW = 0x00006004,
    CR4_READ_SHADOW = 0x00006006,
    CR3_TARGET_VALUE0 = 0x00006008,
    CR3_TARGET_VALUE1 = 0x0000600a,
    CR3_TARGET_VALUE2 = 0x0000600c,
    CR3_TARGET_VALUE3 = 0x0000600e,
    EXIT_QUALIFICATION = 0x00006400,
    GUEST_LINEAR_ADDRESS = 0x0000640a,
    GUEST_CR0 = 0x00006800,
    GUEST_CR3 = 0x00006802,
    GUEST_CR4 = 0x00006804,
    GUEST_ES_BASE = 0x00006806,
    GUEST_CS_BASE = 0x00006808,
    GUEST_SS_BASE = 0x0000680a,
    GUEST_DS_BASE = 0x0000680c,
    GUEST_FS_BASE = 0x0000680e,
    GUEST_GS_BASE = 0x00006810,
    GUEST_LDTR_BASE = 0x00006812,
    GUEST_TR_BASE = 0x00006814,
    GUEST_GDTR_BASE = 0x00006816,
    GUEST_IDTR_BASE = 0x00006818,
    GUEST_DR7 = 0x0000681a,
    GUEST_RSP = 0x0000681c,
    GUEST_RIP = 0x0000681e,
    GUEST_RFLAGS = 0x00006820,
    GUEST_PENDING_DBG_EXCEPTIONS = 0x00006822,
    GUEST_SYSENTER_ESP = 0x00006824,
    GUEST_SYSENTER_EIP = 0x00006826,
    HOST_CR0 = 0x00006c00,
    HOST_CR3 = 0x00006c02,
    HOST_CR4 = 0x00006c04,
    HOST_FS_BASE = 0x00006c06,
    HOST_GS_BASE = 0x00006c08,
    HOST_TR_BASE = 0x00006c0a,
    HOST_GDTR_BASE = 0x00006c0c,
    HOST_IDTR_BASE = 0x00006c0e,
    HOST_IA32_SYSENTER_ESP = 0x00006c10,
    HOST_IA32_SYSENTER_EIP = 0x00006c12,
    HOST_RSP = 0x00006c14,
    HOST_RIP = 0x00006c16,
}

#[repr(u32)]
enum SegRegs {
    ES = 0,
    CS,
    SS,
    DS,
    FS,
    GS,
    LDTR,
    TR,
}

/*
typedef union _MSR
{
    struct
    {
        ULONG Low;
        ULONG High;
    };

    ULONG64 Content;
} MSR, *PMSR;
*/
bitfield! {
    #[repr(transparent)]
    #[derive(Clone, Copy, Default)]
    pub struct Msr(pub u64);
    impl Debug;
    u64;

    pub u32, low, set_low: 31, 0;
    pub u32, high, set_high: 63, 32;
}

fn set_up_vmcs(guest_stack: u64, host_stack_top: u64, msr_bitmap: u64) -> Result<()> {
    //
    // configure host Segment Registers
    //

    let mut segment_selector = SegmetnSelector::default();

    // The purpose of & 0xF8 is that Intel mentioned that the three less significant bits must be cleared;
    // otherwise, it leads to an error as the VMLAUNCH is executed with an Invalid Host State error.
    vmx_vmwrite(HOST_ES_SELECTOR as _, get_es() & 0xF8)?;
    vmx_vmwrite(HOST_CS_SELECTOR as _, get_cs() & 0xF8)?;
    vmx_vmwrite(HOST_SS_SELECTOR as _, get_ss() & 0xF8)?;
    vmx_vmwrite(HOST_DS_SELECTOR as _, get_ds() & 0xF8)?;
    vmx_vmwrite(HOST_FS_SELECTOR as _, get_fs() & 0xF8)?;
    vmx_vmwrite(HOST_GS_SELECTOR as _, get_gs() & 0xF8)?;
    vmx_vmwrite(HOST_TR_SELECTOR as _, get_tr() & 0xF8)?;

    //
    // Setting the link pointer to the required value for 4KB VMCS
    //
    vmx_vmwrite(VMCS_LINK_POINTER as _, !0)?;

    vmx_vmwrite(
        GUEST_IA32_DEBUGCTL as _,
        read_msr(MSR_IA32_DEBUGCTL as _) & 0xFFFFFFFF,
    )?;
    vmx_vmwrite(
        GUEST_IA32_DEBUGCTL_HIGH as _,
        read_msr(MSR_IA32_DEBUGCTL as _) >> 32,
    )?;

    //
    // not req for this
    //
    vmx_vmwrite(TSC_OFFSET as _, 0)?;
    vmx_vmwrite(TSC_OFFSET_HIGH as _, 0)?;
    vmx_vmwrite(PAGE_FAULT_ERROR_CODE_MASK as _, 0)?;
    vmx_vmwrite(PAGE_FAULT_ERROR_CODE_MATCH as _, 0)?;
    vmx_vmwrite(VM_EXIT_MSR_STORE_COUNT as _, 0)?;
    vmx_vmwrite(VM_EXIT_MSR_LOAD_COUNT as _, 0)?;
    vmx_vmwrite(VM_ENTRY_MSR_LOAD_COUNT as _, 0)?;
    vmx_vmwrite(VM_ENTRY_INTR_INFO_FIELD as _, 0)?;

    //
    // Initialise the guest segment state from the current GDT
    //
    let gdt_base = get_gdt_base() as PUCHAR;
    fill_guest_selector_data(gdt_base, ES as _, get_es() as _)?;
    fill_guest_selector_data(gdt_base, CS as _, get_cs() as _)?;
    fill_guest_selector_data(gdt_base, SS as _, get_ss() as _)?;
    fill_guest_selector_data(gdt_base, DS as _, get_ds() as _)?;
    fill_guest_selector_data(gdt_base, FS as _, get_fs() as _)?;
    fill_guest_selector_data(gdt_base, GS as _, get_gs() as _)?;
    fill_guest_selector_data(gdt_base, LDTR as _, get_ldtr() as _)?;
    fill_guest_selector_data(gdt_base, TR as _, get_tr() as _)?;

    vmx_vmwrite(GUEST_FS_BASE as _, read_msr(MSR_FS_BASE as _))?;
    vmx_vmwrite(GUEST_GS_BASE as _, read_msr(MSR_GS_BASE as _))?;

    vmx_vmwrite(GUEST_INTERRUPTIBILITY_INFO as _, 0)?;
    vmx_vmwrite(GUEST_ACTIVITY_STATE as _, 0)?;

    vmx_vmwrite(
        CPU_BASED_VM_EXEC_CONTROL as _,
        adjust_controls(
            CPU_BASED_ACTIVATE_MSR_BITMAP | CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
            MSR_IA32_VMX_PROCBASED_CTLS,
        )
        .into(),
    )?;
    vmx_vmwrite(
        SECONDARY_VM_EXEC_CONTROL as _,
        adjust_controls(
            CPU_BASED_CTL2_RDTSCP
                | CPU_BASED_CTL2_ENABLE_INVPCID
                | CPU_BASED_CTL2_ENABLE_XSAVES
                | CPU_BASED_CTL2_ENABLE_USER_WAIT_PAUSE,
            MSR_IA32_VMX_PROCBASED_CTLS2,
        )
        .into(),
    )?;
    vmx_vmwrite(VMCS_FIELDS::MSR_BITMAP as _, msr_bitmap)?;

    vmx_vmwrite(
        PIN_BASED_VM_EXEC_CONTROL as _,
        adjust_controls(0, MSR_IA32_VMX_PINBASED_CTLS).into(),
    )?;
    vmx_vmwrite(
        VM_EXIT_CONTROLS as _,
        adjust_controls(VM_EXIT_IA32E_MODE, MSR_IA32_VMX_EXIT_CTLS).into(),
    )?;
    vmx_vmwrite(
        VM_ENTRY_CONTROLS as _,
        adjust_controls(VM_ENTRY_IA32E_MODE, MSR_IA32_VMX_ENTRY_CTLS).into(),
    )?;

    vmx_vmwrite(VMCS_FIELDS::CR0_GUEST_HOST_MASK as _, 0)?;
    vmx_vmwrite(VMCS_FIELDS::CR4_GUEST_HOST_MASK as _, 0)?;
    vmx_vmwrite(VMCS_FIELDS::CR0_READ_SHADOW as _, 0)?;
    vmx_vmwrite(VMCS_FIELDS::CR4_READ_SHADOW as _, 0)?;
    vmx_vmwrite(CR3_TARGET_COUNT as _, 0)?;
    vmx_vmwrite(CR3_TARGET_VALUE0 as _, 0)?;
    vmx_vmwrite(CR3_TARGET_VALUE1 as _, 0)?;
    vmx_vmwrite(CR3_TARGET_VALUE2 as _, 0)?;
    vmx_vmwrite(CR3_TARGET_VALUE3 as _, 0)?;

    // The next step is setting Control Registers and Debug Registers for the guest and the host
    vmx_vmwrite(GUEST_CR0 as _, __readcr0())?;
    vmx_vmwrite(GUEST_CR3 as _, __readcr3())?;
    vmx_vmwrite(GUEST_CR4 as _, __readcr4())?;

    vmx_vmwrite(GUEST_DR7 as _, 0x400)?;

    vmx_vmwrite(HOST_CR0 as _, __readcr0())?;
    vmx_vmwrite(HOST_CR3 as _, __readcr3())?;
    vmx_vmwrite(HOST_CR4 as _, __readcr4())?;

    // The next part is setting up IDT and GDT’s Base and Limit for our guest. Generally, it’s
    // not a good idea to use the same IDT (and GDT) for the guest and host, but in order to keep
    // our hypervisor simple, we’ll configure them to the same value.
    vmx_vmwrite(GUEST_GDTR_BASE as _, get_gdt_base())?;
    vmx_vmwrite(GUEST_IDTR_BASE as _, get_idt_base())?;
    vmx_vmwrite(GUEST_GDTR_LIMIT as _, get_gdt_limit())?;
    vmx_vmwrite(GUEST_IDTR_LIMIT as _, get_idt_limit())?;

    vmx_vmwrite(GUEST_RFLAGS as _, get_rflags())?;

    // Note: SYSTENTER shouldn't be needed on x64 windows, but for 32-bit processes?
    vmx_vmwrite(GUEST_SYSENTER_CS as _, read_msr(MSR_IA32_SYSENTER_CS as _))?;
    vmx_vmwrite(
        GUEST_SYSENTER_EIP as _,
        read_msr(MSR_IA32_SYSENTER_EIP as _),
    )?;
    vmx_vmwrite(
        GUEST_SYSENTER_ESP as _,
        read_msr(MSR_IA32_SYSENTER_ESP as _),
    )?;
    vmx_vmwrite(
        HOST_IA32_SYSENTER_CS as _,
        read_msr(MSR_IA32_SYSENTER_CS as _),
    )?;
    vmx_vmwrite(
        HOST_IA32_SYSENTER_EIP as _,
        read_msr(MSR_IA32_SYSENTER_EIP as _),
    )?;
    vmx_vmwrite(
        HOST_IA32_SYSENTER_ESP as _,
        read_msr(MSR_IA32_SYSENTER_ESP as _),
    )?;

    get_segment_descriptor(&mut segment_selector, get_tr() as _, get_gdt_base() as _);
    vmx_vmwrite(HOST_TR_BASE as _, segment_selector.base)?;
    vmx_vmwrite(HOST_FS_BASE as _, read_msr(MSR_FS_BASE as _))?;
    vmx_vmwrite(HOST_GS_BASE as _, read_msr(MSR_GS_BASE as _))?;
    vmx_vmwrite(HOST_GDTR_BASE as _, get_gdt_base())?;
    vmx_vmwrite(HOST_IDTR_BASE as _, get_idt_base())?;

    vmx_vmwrite(
        HOST_IA32_SYSENTER_CS as _,
        read_msr(MSR_IA32_SYSENTER_CS as _),
    )?;
    vmx_vmwrite(
        HOST_IA32_SYSENTER_EIP as _,
        read_msr(MSR_IA32_SYSENTER_EIP as _),
    )?;
    vmx_vmwrite(
        HOST_IA32_SYSENTER_ESP as _,
        read_msr(MSR_IA32_SYSENTER_ESP as _),
    )?;

    //
    // Configure RIP and RSP for VMLAUNCH and VMRESUME/VMXOFF
    // RIP and RSP for guest when VMLAUNCH is executed need to point to what we set up here
    // RIP and RSP for host when VMRESUME/VMXOFF, RIP=our handler, RSP=the stack we created
    //

    vmx_vmwrite(GUEST_RSP as _, guest_stack)?;
    vmx_vmwrite(GUEST_RIP as _, restore_state as *const () as u64)?;
    vmx_vmwrite(VMCS_FIELDS::HOST_RSP as _, host_stack_top)?;
    vmx_vmwrite(HOST_RIP as _, asm_vmexit_handler as *const () as u64)?;
    Ok(())
}

fn adjust_controls(mut ctl: u32, msr: u32) -> u32 {
    let mut msr_value = Msr(0);

    msr_value.0 = read_msr(msr as _);
    ctl &= msr_value.high(); /* bit == 0 in high word ==> must be zero */
    ctl |= msr_value.low(); /* bit == 1 in low word  ==> must be one  */
    return ctl;
}

fn fill_guest_selector_data(gdt_base: PUCHAR, seg_reg: u32, selector: u16) -> Result<()> {
    let mut segment_selector = SegmetnSelector::default();
    let access_rights: ULONG = if selector & !0x3 == 0 {
        0x10000
    } else {
        ensure!(
            get_segment_descriptor(&mut segment_selector, selector, gdt_base) != FALSE as BOOLEAN,
            "could not read guest segment descriptor for selector {selector:#06x}"
        );
        let [low, high] = segment_selector.attributes.0.to_le_bytes();
        ULONG::from(low) | (ULONG::from(high & 0x0f) << 12)
    };

    vmx_vmwrite(GUEST_ES_SELECTOR as u64 + seg_reg as u64 * 2, selector as _)?;
    vmx_vmwrite(
        GUEST_ES_LIMIT as u64 + seg_reg as u64 * 2,
        segment_selector.limit as _,
    )?;
    vmx_vmwrite(
        GUEST_ES_AR_BYTES as u64 + seg_reg as u64 * 2,
        access_rights as _,
    )?;
    vmx_vmwrite(
        GUEST_ES_BASE as u64 + seg_reg as u64 * 2,
        segment_selector.base as _,
    )?;

    Ok(())
}

fn get_segment_descriptor(
    segment_selector: &mut SegmetnSelector,
    selector: USHORT,
    gdt_base: PUCHAR,
) -> BOOLEAN {
    unsafe {
        if selector & 4 != 0 {
            return FALSE as _;
        }

        let p_seg_desc = gdt_base
            .cast_const()
            .add((selector & !0x7) as usize)
            .cast::<SegmentDescriptor>();
        segment_selector.sel = selector;
        segment_selector.base = u64::from((*p_seg_desc).base0)
            | (u64::from((*p_seg_desc).base1) << 16)
            | (u64::from((*p_seg_desc).base2) << 24);
        segment_selector.limit =
            u32::from((*p_seg_desc).limit0) | (u32::from((*p_seg_desc).limit1attr1 & 0x0f) << 16);
        segment_selector.attributes.0 =
            u16::from((*p_seg_desc).attr0) | (u16::from((*p_seg_desc).limit1attr1 & 0xf0) << 4);

        if matches!((*p_seg_desc).attr0 & 0x1f, 0x2 | 0x9 | 0xb) {
            // A 64-bit LDT or TSS descriptor stores base bits 63:32
            // in the first four bytes of thye seconmd 8-byte slot
            let base_high = p_seg_desc.add(1).cast::<u32>().read_unaligned();
            segment_selector.base |= u64::from(base_high) << 32;
        }

        if segment_selector.attributes.g() {
            // 4096-bit granularity is enabled for this segment, scale the limit
            segment_selector.limit = (segment_selector.limit << 12) + 0xfff;
        }

        TRUE as _
    }
}

// VMXON and VMXOFF must run on the processor that owns the VMX regions
struct ProcessorAffinity(KAFFINITY);

impl Drop for ProcessorAffinity {
    fn drop(&mut self) {
        unsafe { KeRevertToUserAffinityThreadEx(self.0) };
    }
}

fn vmx_fixed_bits_valid() -> bool {
    let fixed = |value, low: u32, high: u32| (value | read_msr(low as _)) & read_msr(high as _);
    let cr0 = __readcr0();
    let cr4 = __readcr4() | (1 << 13); // CR4.VMXE set by `enable_vmx_operation``
    fixed(cr0, MSR_IA32_VMX_CR0_FIXED0, MSR_IA32_VMX_CR0_FIXED1) == cr0
        && fixed(cr4, MSR_IA32_VMX_CR4_FIXED0, MSR_IA32_VMX_CR4_FIXED1) == cr4
}

pub fn start_vmx() -> NTSTATUS {
    paged_code!();

    print_cpu_id();

    if is_vmx_supported() != 1 {
        println!("[-] VMX not supported");
        return STATUS_NOT_SUPPORTED;
    }

    let active_processors = unsafe { KeQueryActiveProcessors() };
    if active_processors == 0 {
        println!("[-] Invalid processor count, got 0.");
        return STATUS_UNSUCCESSFUL;
    }
    println!("[i] Processor count: {}", active_processors.count_ones());

    // Keep VMX regions indexed by processor ID, as in InitiateVmx
    let processor_slots = KAFFINITY::BITS - active_processors.leading_zeros();
    let mut processor_regions = Vec::new();
    if processor_regions
        .try_reserve_exact(processor_slots as usize)
        .is_err()
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    processor_regions.resize_with(processor_slots as usize, VirtualMachineState::default);

    let mut status = STATUS_SUCCESS;
    for (i, vm_state) in processor_regions.iter_mut().enumerate() {
        let affinity_mask = 1u64 << i;
        if active_processors & affinity_mask == 0 {
            continue;
        }
        let _affinity = ProcessorAffinity(unsafe { KeSetSystemAffinityThreadEx(affinity_mask) });

        println!("==============================================================");
        println!("[i] Current thread is executing in {i}th logical processor.");

        status = vm_state.allocate_vmm_stack(i);
        if !nt_success(status) {
            break;
        }

        if !vmx_fixed_bits_valid() {
            status = STATUS_NOT_SUPPORTED;
            break;
        }
        enable_vmx_operation();
        println!("[+] VMX Operation enabled.");

        status = allocate_vmx_region(vm_state, VmxRegionTypeForAllocation::VmxOn);
        if !nt_success(status) {
            break;
        }
        status = allocate_vmx_region(vm_state, VmxRegionTypeForAllocation::Vmcs);
        if !nt_success(status) {
            break;
        }

        println!(
            "[i] VMCS Region is allocated at (virtual) {:p}, (physical) {:p}",
            vm_state.get_virtual_address_vmcs_region(),
            vm_state.get_physical_address_vmcs_region() as *const c_void,
        );
        println!(
            "[i] VMXON Region is allocated at (virtual) {:p}, (physical) {:p}",
            vm_state.get_virtual_address_vmxon_region(),
            vm_state.get_physical_address_vmxon_region() as *const c_void,
        );
    }

    // Keep the regions alive through VMXOFF, including on partial startup.
    GLOBALS
        .guest_state
        .store(Box::into_raw(Box::new(processor_regions)), SeqCst);
    if !nt_success(status) {
        stop_vmx();
        return status;
    }
    for i in 0..processor_slots {
        if active_processors & (1u64 << i) != 0 {
            status = launch_vm(i);
            if !nt_success(status) {
                break;
            }
        }
    }
    status
}

pub fn stop_vmx() {
    println!("[i] Stopping VMX..");

    let state = GLOBALS.guest_state.swap(null_mut(), SeqCst);
    if state.is_null() {
        return;
    }
    let processor_regions = unsafe { Box::from_raw(state) };
    for (i, entry) in processor_regions.iter().enumerate() {
        if entry.get_virtual_address_vmxon_region().is_null() {
            continue;
        }
        let _affinity = ProcessorAffinity(unsafe { KeSetSystemAffinityThreadEx(1u64 << i) });
        unsafe { asm!("vmxoff") };
    }
}

// TODO thread safety mut access for guest_state[i]?
fn launch_vm(processor_id: u32) -> NTSTATUS {
    println!("================================================");
    println!("Launching VM!");

    paged_code!();

    let state = GLOBALS.guest_state.load(SeqCst);
    if state.is_null() {
        println!("[-] Failed to get guest state");
        return STATUS_INVALID_PARAMETER;
    }

    let Some(entry) = unsafe { &mut *state }.get_mut(processor_id as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    if entry.get_virtual_address_vmxon_region().is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(vmm_stack_va) = entry.get_vmm_stack_address() else {
        println!("[-] Missing VMM stack for logical processor {processor_id}");
        return STATUS_INVALID_PARAMETER;
    };
    let host_stack_top = vmm_stack_va as u64 + VMM_STACK_SIZE - 16;

    //
    // Allocate memory for the MSR bitmap
    //
    let p_bitmap = unsafe { MmAllocateNonCachedMemory(PAGE_SIZE as _) };
    if p_bitmap.is_null() {
        println!("[-] Failed to allocate msr bitmap");
        return STATUS_INVALID_PARAMETER;
    }

    // Zero init the memory. The rust wdk does not have RtlZeroMemory :'(
    unsafe { core::ptr::write_bytes(p_bitmap, 0u8, PAGE_SIZE as _) };
    entry.set_msr_bitmap(
        p_bitmap as _,
        AllocationType::NonCachedMemory(PAGE_SIZE as u64),
    );

    let physical_msr = virtual_to_physical_address(p_bitmap);
    if physical_msr.is_null() {
        println!("[-] Failed to find physical address of msr bitmap");
        return STATUS_INVALID_PARAMETER;
    }
    entry.set_msr_physical(physical_msr as _);

    run_on_processor(processor_id, || save_state(entry, host_stack_top))
}

fn run_on_processor(processor_id: u32, routine: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
    let Some(affinity_mask) = 1u64.checked_shl(processor_id) else {
        return STATUS_INVALID_PARAMETER;
    };
    let _affinity = ProcessorAffinity(unsafe { KeSetSystemAffinityThreadEx(affinity_mask) });
    let old_irql = unsafe { KfRaiseIrql(wdk_sys::DISPATCH_LEVEL as _) };
    let status = routine();
    unsafe { KeLowerIrql(old_irql) };
    status
}

extern "C" fn virtualise_current_system(
    entry: &VirtualMachineState,
    host_stack_top: u64,
    guest_stack: u64,
) -> NTSTATUS {
    //
    // Clear the VMCS state and load VMCS (set the current VMCS)
    //
    if let Err(e) = clear_vmcs_state(entry) {
        println!("[-] Launch vm error: {e:?}");
        return STATUS_UNSUCCESSFUL;
    }
    if let Err(e) = load_vmcs(entry) {
        println!("[-] Load vmcs error: {e:?}");
        return STATUS_UNSUCCESSFUL;
    }

    println!("[i] Setting up VMCS.");
    if let Err(e) = set_up_vmcs(guest_stack, host_stack_top, entry.get_msr_physical()) {
        println!("[-] Failed to set up VMCS: {e:?}");
        return STATUS_REQUEST_ABORTED;
    }

    VMX_LAUNCH_RFLAGS.store(VMX_NOT_RECORDED, SeqCst);
    VMX_LAUNCH_ERROR.store(VMX_NOT_RECORDED, SeqCst);
    VMX_FIRST_EXIT_REASON.store(VMX_NOT_RECORDED, SeqCst);

    // Success continues at restore_state on the guest stack
    let rflags: u64;
    unsafe { asm!("vmlaunch", "pushfq", "pop {}", out(reg) rflags) };
    let error = if rflags & 0x40 != 0 {
        vmx_vmread(VMCS_FIELDS::VM_INSTRUCTION_ERROR as u64).unwrap_or(VMX_READ_FAILED)
    } else {
        VMX_NOT_RECORDED
    };
    VMX_LAUNCH_RFLAGS.store(rflags, SeqCst);
    VMX_LAUNCH_ERROR.store(error, SeqCst);
    println!("[-] VM entry instruction failed: flags={rflags:#x}, error={error:#x}");
    STATUS_REQUEST_ABORTED
}
