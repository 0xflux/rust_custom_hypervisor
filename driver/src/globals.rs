use core::{
    ptr::null_mut,
    sync::atomic::{AtomicPtr, Ordering::SeqCst},
};

use alloc::{boxed::Box, vec::Vec};

use crate::{ept::EptTables, memory::VirtualMachineState};

pub static GLOBALS: Globals = Globals {
    guest_state: AtomicPtr::new(null_mut()),
    ept_tables: AtomicPtr::new(null_mut()),
};

#[derive(Default)]
pub struct Globals {
    pub guest_state: AtomicPtr<Vec<VirtualMachineState>>,
    pub ept_tables: AtomicPtr<EptTables>,
}

impl Globals {
    /// For each dynamically allocated bit of data, ensure we free it
    pub fn free_all(&self) {
        //
        // EPT Tables
        //
        {
            let ptr = self.ept_tables.load(SeqCst);
            if !ptr.is_null() {
                drop(unsafe { Box::from_raw(ptr) });
                self.ept_tables.store(null_mut(), SeqCst);
            }
        }
    }
}
