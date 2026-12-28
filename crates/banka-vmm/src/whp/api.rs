use std::ffi::c_void;
use std::io;
use std::sync::OnceLock;

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
use windows_sys::Win32::System::Hypervisor::*;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::HRESULT;

use crate::mem::GuestMemory;

type P = WHV_PARTITION_HANDLE;

macro_rules! functions {
    (
        required { $($field:ident: $name:ident($($arg:ty),*);)* }
        optional { $($opt:ident: $opt_name:ident($($opt_arg:ty),*);)* }
    ) => {
        pub struct Api {
            $($field: unsafe extern "system" fn($($arg),*) -> HRESULT,)*
            $($opt: Option<unsafe extern "system" fn($($opt_arg),*) -> HRESULT>,)*
        }

        impl Api {
            fn from(dll: HMODULE) -> Option<Self> {
                Some(Self {
                    $($field: functions!(@load dll, $name($($arg),*))?,)*
                    $($opt: functions!(@load dll, $opt_name($($opt_arg),*)),)*
                })
            }
        }
    };
    (@load $dll:ident, $name:ident($($arg:ty),*)) => {{
        // SAFETY: the name ends with a zero.
        let f = unsafe { GetProcAddress($dll, concat!(stringify!($name), "\0").as_ptr()) };
        // SAFETY: this is the signature that the documentation gives.
        f.map(|f| unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn($($arg),*) -> HRESULT,
            >(f)
        })
    }};
}

functions! {
    required {
        get_capability: WHvGetCapability(WHV_CAPABILITY_CODE, *mut c_void, u32, *mut u32);
        create_partition: WHvCreatePartition(*mut P);
        delete_partition: WHvDeletePartition(P);
        set_property: WHvSetPartitionProperty(P, WHV_PARTITION_PROPERTY_CODE, *const c_void, u32);
        setup_partition: WHvSetupPartition(P);
        map_memory: WHvMapGpaRange(P, *const c_void, u64, u64, WHV_MAP_GPA_RANGE_FLAGS);
        register_doorbell: WHvRegisterPartitionDoorbellEvent(P, *const WHV_DOORBELL_MATCH_DATA, HANDLE);
        request_interrupt: WHvRequestInterrupt(P, *const WHV_INTERRUPT_CONTROL, u32);
        create_cpu: WHvCreateVirtualProcessor(P, u32, u32);
        run_cpu: WHvRunVirtualProcessor(P, u32, *mut c_void, u32);
        get_registers: WHvGetVirtualProcessorRegisters(P, u32, *const WHV_REGISTER_NAME, u32, *mut WHV_REGISTER_VALUE);
        set_registers: WHvSetVirtualProcessorRegisters(P, u32, *const WHV_REGISTER_NAME, u32, *const WHV_REGISTER_VALUE);
        translate: WHvTranslateGva(P, u32, u64, WHV_TRANSLATE_GVA_FLAGS, *mut WHV_TRANSLATE_GVA_RESULT, *mut u64);
    }
    optional {
        advise_memory: WHvAdviseGpaRange(P, *const WHV_MEMORY_RANGE_ENTRY, u32, WHV_ADVISE_GPA_RANGE_CODE, *const c_void, u32);
    }
}

/// Values of registers and what comes with an exit. The hypervisor's interface wants them to be
/// aligned like this, which the types of `windows-sys` are not.
#[derive(Clone, Copy, Default)]
#[repr(C, align(16))]
pub struct Aligned<T>(pub T);

fn check(hr: HRESULT) -> io::Result<()> {
    if hr >= 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(hr)) }
}

impl Api {
    pub fn get() -> Result<&'static Self> {
        static API: OnceLock<Option<Option<Api>>> = OnceLock::new();
        let api = API.get_or_init(|| {
            let name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
            // SAFETY: a string that ends with a zero; only the system's own directory is searched.
            let dll =
                unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
            (!dll.is_null()).then(|| Api::from(dll))
        });
        let api = api.as_ref().context(
            "the \"Windows Hypervisor Platform\" is not enabled. Run `Enable-WindowsOptionalFeature -Online \
             -FeatureName HypervisorPlatform` in a PowerShell with administrator rights, then restart \
             Windows",
        )?;
        let api = api.as_ref().context(
            "the hypervisor of this Windows is too old. Virtual machines need Windows 10 version 2004 or \
             later, Windows 11, or Windows Server 2022 or later",
        )?;
        let present: u32 = api.capability(WHvCapabilityCodeHypervisorPresent).unwrap_or(0);
        ensure!(
            present != 0,
            "the hypervisor of Windows is not running. If you have just enabled the Windows Hypervisor \
             Platform, restart. Otherwise enable virtualisation (VT-x, AMD-V or SVM) in the BIOS, and if \
             that is already the case, run `bcdedit /set hypervisorlaunchtype auto` with administrator \
             rights and restart"
        );
        Ok(api)
    }

    pub fn capability<T: Copy + Default>(&self, code: WHV_CAPABILITY_CODE) -> io::Result<T> {
        let (mut v, mut written) = (T::default(), 0);
        // SAFETY: the buffer is as long as we say, and any bits are fine.
        check(unsafe {
            (self.get_capability)(code, (&raw mut v).cast(), size_of::<T>() as u32, &mut written)
        })?;
        Ok(v)
    }
}

#[derive(Clone, Copy)]
pub struct Partition {
    api: &'static Api,
    handle: P,
}

impl Partition {
    pub fn create(api: &'static Api) -> io::Result<Self> {
        let mut handle = 0;
        // SAFETY: valid out pointer.
        check(unsafe { (api.create_partition)(&mut handle) })?;
        Ok(Self { api, handle })
    }

    pub fn delete(self) {
        // SAFETY: the handle is valid until now.
        unsafe { (self.api.delete_partition)(self.handle) };
    }

    pub fn set<T: Copy>(&self, code: WHV_PARTITION_PROPERTY_CODE, value: &[T]) -> io::Result<()> {
        // SAFETY: valid buffer; the system validates its contents.
        check(unsafe {
            (self.api.set_property)(self.handle, code, value.as_ptr().cast(), size_of_val(value) as u32)
        })
    }

    pub fn setup(&self) -> io::Result<()> {
        // SAFETY: plain call.
        check(unsafe { (self.api.setup_partition)(self.handle) })
    }

    /// # Safety
    /// The memory must belong to the guest alone and stay reserved for as long as it runs.
    pub unsafe fn map(&self, memory: *mut u8, gpa: u64, len: u64) -> io::Result<()> {
        let flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        // SAFETY: guaranteed by the caller.
        check(unsafe { (self.api.map_memory)(self.handle, memory.cast(), gpa, len, flags) })
    }

    /// Allocates and maps all pages of a range at once. Otherwise the guest's first access to each
    /// page is an exit of its own.
    pub fn populate(&self, gpa: u64, len: u64) -> io::Result<()> {
        let Some(advise) = self.api.advise_memory else { return Ok(()) };
        let range = WHV_MEMORY_RANGE_ENTRY { GuestAddress: gpa, SizeInBytes: len };
        let how = WHV_ADVISE_GPA_RANGE_POPULATE { AccessType: WHvMemoryAccessWrite, ..Default::default() };
        // SAFETY: both structures are valid and have the size that we say.
        check(unsafe {
            advise(
                self.handle,
                &range,
                1,
                WHvAdviseGpaRangeCodePopulate,
                (&raw const how).cast(),
                size_of_val(&how) as u32,
            )
        })
    }

    /// # Safety
    /// The event must stay open for as long as the guest runs.
    pub unsafe fn doorbell(&self, gpa: u64, value: u32, event: HANDLE) -> io::Result<()> {
        const MATCH_VALUE_AND_LENGTH: u32 = 3;
        let what = WHV_DOORBELL_MATCH_DATA {
            GuestAddress: gpa,
            Value: value.into(),
            Length: 4,
            _bitfield: MATCH_VALUE_AND_LENGTH,
        };
        // SAFETY: guaranteed by the caller.
        check(unsafe { (self.api.register_doorbell)(self.handle, &what, event) })
    }

    pub fn interrupt(&self, i: &WHV_INTERRUPT_CONTROL) -> io::Result<()> {
        // SAFETY: valid structure of that size.
        check(unsafe { (self.api.request_interrupt)(self.handle, i, size_of_val(i) as u32) })
    }

    pub fn create_cpu(&self, id: u32) -> io::Result<()> {
        // SAFETY: plain call.
        check(unsafe { (self.api.create_cpu)(self.handle, id, 0) })
    }

    pub fn run_cpu(&self, id: u32, exit: &mut Aligned<WHV_RUN_VP_EXIT_CONTEXT>) -> io::Result<()> {
        // SAFETY: valid buffer of that size.
        check(unsafe {
            (self.api.run_cpu)(self.handle, id, (&raw mut exit.0).cast(), size_of_val(&exit.0) as u32)
        })
    }

    pub fn register(&self, id: u32, name: WHV_REGISTER_NAME) -> io::Result<u64> {
        let mut v = Aligned(WHV_REGISTER_VALUE::default());
        // SAFETY: one name and room for one value.
        check(unsafe { (self.api.get_registers)(self.handle, id, &name, 1, &mut v.0) })?;
        // SAFETY: any bits are a valid integer.
        Ok(unsafe { v.0.Reg64 })
    }

    pub fn set_registers<const N: usize>(
        &self,
        id: u32,
        registers: [(WHV_REGISTER_NAME, WHV_REGISTER_VALUE); N],
    ) -> io::Result<()> {
        let (names, values) = (registers.map(|r| r.0), Aligned(registers.map(|r| r.1)));
        // SAFETY: as many names and values as we say.
        check(unsafe {
            (self.api.set_registers)(self.handle, id, names.as_ptr(), N as u32, values.0.as_ptr())
        })
    }

    pub fn fetch(&self, id: u32, mem: &GuestMemory, address: u64, out: &mut [u8]) -> usize {
        let (mut result, mut gpa) = (WHV_TRANSLATE_GVA_RESULT::default(), 0);
        let flags = WHvTranslateGvaFlagValidateExecute | WHvTranslateGvaFlagPrivilegeExempt;
        // SAFETY: valid out pointers.
        let hr = unsafe { (self.api.translate)(self.handle, id, address, flags, &mut result, &mut gpa) };
        if check(hr).is_err() || result.ResultCode != WHvTranslateGvaResultSuccess {
            return 0;
        }
        let n = out.len().min(0x1000 - (gpa & 0xfff) as usize);
        (0..n).take_while(|i| mem.read(gpa + *i as u64).map(|b| out[*i] = b).is_some()).count()
    }
}

pub fn value(v: u64) -> WHV_REGISTER_VALUE {
    WHV_REGISTER_VALUE { Reg64: v }
}
