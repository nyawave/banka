use std::path::Path;
use std::ptr::null;

use windows_sys::Win32::Storage::CloudFilters::*;

pub const BYTE: u8 = b'c';

pub struct Cloud {
    root: Vec<u16>,
    key: CF_CONNECTION_KEY,
}

unsafe extern "system" fn fetch(info: *const CF_CALLBACK_INFO, asked: *const CF_CALLBACK_PARAMETERS) {
    // SAFETY: the system calls this with valid pointers and the parameters of this kind of call.
    unsafe {
        let asked = (*asked).Anonymous.FetchData;
        let data = vec![BYTE; asked.RequiredLength as usize];
        let what = CF_OPERATION_INFO {
            StructSize: size_of::<CF_OPERATION_INFO>() as u32,
            Type: CF_OPERATION_TYPE_TRANSFER_DATA,
            ConnectionKey: (*info).ConnectionKey,
            TransferKey: (*info).TransferKey,
            CorrelationVector: null(),
            SyncStatus: null(),
            RequestKey: 0,
        };
        let mut answer: CF_OPERATION_PARAMETERS = std::mem::zeroed();
        answer.ParamSize = size_of_val(&answer) as u32;
        answer.Anonymous.TransferData.Buffer = data.as_ptr().cast();
        answer.Anonymous.TransferData.Offset = asked.RequiredFileOffset;
        answer.Anonymous.TransferData.Length = asked.RequiredLength;
        let r = CfExecute(&what, &mut answer);
        assert_eq!(r, 0, "{r:#x}");
    }
}

impl Cloud {
    pub fn new(dir: &Path, file: &str, size: i64) -> Result<Self, String> {
        let check = |what: &str, r: i32| if r == 0 { Ok(()) } else { Err(format!("{what}: {r:#x}")) };
        let root = banka_os::wide(dir);
        let name = banka_os::wide(Path::new(file)).len();
        let name: Vec<u16> = file.encode_utf16().chain([0]).take(name).collect();
        let provider: Vec<u16> = "banka test\0".encode_utf16().collect();
        // SAFETY: the structs may be zero, and all strings end with a zero and outlive the calls.
        unsafe {
            let mut about: CF_SYNC_REGISTRATION = std::mem::zeroed();
            about.StructSize = size_of_val(&about) as u32;
            about.ProviderName = provider.as_ptr();
            about.ProviderVersion = provider.as_ptr();
            let mut policy: CF_SYNC_POLICIES = std::mem::zeroed();
            policy.StructSize = size_of_val(&policy) as u32;
            policy.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
            policy.Population.Primary = CF_POPULATION_POLICY_ALWAYS_FULL;
            let flags = CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT;
            check("register", CfRegisterSyncRoot(root.as_ptr(), &about, &policy, flags))?;
            let calls = [
                CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_FETCH_DATA, Callback: Some(fetch) },
                CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_NONE, Callback: None },
            ];
            let mut key = std::mem::zeroed();
            check("connect", CfConnectSyncRoot(root.as_ptr(), calls.as_ptr(), null(), 0, &mut key))?;
            let this = Self { root, key };
            let mut new: CF_PLACEHOLDER_CREATE_INFO = std::mem::zeroed();
            new.RelativeFileName = name.as_ptr();
            new.FsMetadata.FileSize = size;
            let basic = &mut new.FsMetadata.BasicInfo;
            let time = 134_425_748_184_587_490;
            (basic.CreationTime, basic.LastAccessTime) = (time, time);
            (basic.LastWriteTime, basic.ChangeTime) = (time, time);
            basic.FileAttributes = windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
            new.FileIdentity = name.as_ptr().cast();
            new.FileIdentityLength = size_of_val(&name[..]) as u32;
            new.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
            let mut done = 0;
            check("create", CfCreatePlaceholders(this.root.as_ptr(), &mut new, 1, 0, &mut done))?;
            Ok(this)
        }
    }
}

impl Drop for Cloud {
    fn drop(&mut self) {
        // SAFETY: made by `new`.
        unsafe {
            CfDisconnectSyncRoot(self.key);
            CfUnregisterSyncRoot(self.root.as_ptr());
        }
    }
}
