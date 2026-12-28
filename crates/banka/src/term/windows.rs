use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::JoinHandle;
use std::time::Duration;

use banka_proto::Size;
use windows_sys::Win32::Foundation::{HANDLE, SetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::Globalization::CP_UTF8;
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, CONSOLE_READCONSOLE_CONTROL, CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN,
    ENABLE_ECHO_INPUT, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo,
    GetNumberOfConsoleInputEvents, GetStdHandle, INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD,
    LEFT_CTRL_PRESSED, PeekConsoleInputW, RIGHT_CTRL_PRESSED, ReadConsoleInputW, ReadConsoleW,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode, SetConsoleOutputCP,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_2, VK_MENU, VK_SPACE};

const CTRL_Z: u16 = 0x1a;

fn handle(which: u32) -> HANDLE {
    // SAFETY: plain getter.
    unsafe { GetStdHandle(which) }
}

fn mode(h: HANDLE) -> Option<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: valid pointer; the call fails cleanly for anything but a console.
    (unsafe { GetConsoleMode(h, &mut mode) } != 0).then_some(mode)
}

fn set_mode(h: HANDLE, mode: CONSOLE_MODE) -> io::Result<()> {
    // SAFETY: plain call.
    if unsafe { SetConsoleMode(h, mode) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn prepare() {
    for h in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(handle) {
        if let Some(m) = mode(h) {
            let _ = set_mode(h, m | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

pub fn is_available() -> bool {
    let console = mode(handle(STD_INPUT_HANDLE)).is_some() && mode(handle(STD_OUTPUT_HANDLE)).is_some();
    if !console && io::stdin().is_terminal() && io::stdout().is_terminal() {
        crate::ui::warn(
            "this terminal does not support programs for Windows. Use Windows Terminal, or put \
             `winpty` in front of the command",
        );
    }
    console
}

fn size_of_console(which: u32) -> Option<Size> {
    let mut i = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: valid pointer; the call fails cleanly for anything but a console.
    if unsafe { GetConsoleScreenBufferInfo(handle(which), &mut i) } == 0 {
        return None;
    }
    let len = |from: i16, to: i16| u16::try_from(to - from + 1).ok().filter(|n| *n > 0);
    Some(Size {
        rows: len(i.srWindow.Top, i.srWindow.Bottom)?,
        cols: len(i.srWindow.Left, i.srWindow.Right)?,
    })
}

pub fn size() -> Option<Size> {
    size_of_console(STD_OUTPUT_HANDLE)
}

pub fn width() -> usize {
    size_of_console(STD_ERROR_HANDLE).map_or(80, |s| s.cols.into())
}

pub const DEFAULTS: &[(&str, &str)] = &[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")];

pub struct RawMode {
    input: CONSOLE_MODE,
    output: Option<CONSOLE_MODE>,
}

impl RawMode {
    pub fn new() -> io::Result<Self> {
        let this = Self::change(|_| ENABLE_VIRTUAL_TERMINAL_INPUT)?;
        let out = handle(STD_OUTPUT_HANDLE);
        if let Some(m) = this.output {
            let vt = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            set_mode(out, m | vt | DISABLE_NEWLINE_AUTO_RETURN).or_else(|_| set_mode(out, m | vt))?;
        }
        Ok(this)
    }

    pub fn hidden() -> io::Result<Self> {
        Self::change(|m| m & !ENABLE_ECHO_INPUT)
    }

    fn change(f: impl FnOnce(CONSOLE_MODE) -> CONSOLE_MODE) -> io::Result<Self> {
        let h = handle(STD_INPUT_HANDLE);
        let input = mode(h).ok_or_else(io::Error::last_os_error)?;
        set_mode(h, f(input))?;
        Ok(Self { input, output: mode(handle(STD_OUTPUT_HANDLE)) })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = set_mode(handle(STD_INPUT_HANDLE), self.input);
        if let Some(m) = self.output {
            let _ = set_mode(handle(STD_OUTPUT_HANDLE), m);
        }
    }
}

pub struct Utf8(Option<u32>);

impl Utf8 {
    pub fn new() -> Self {
        let console = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].into_iter().any(|h| mode(handle(h)).is_some());
        // SAFETY: plain calls.
        Self(console.then(|| unsafe {
            let old = GetConsoleOutputCP();
            SetConsoleOutputCP(CP_UTF8);
            old
        }))
    }
}

impl Drop for Utf8 {
    fn drop(&mut self) {
        if let Some(old) = self.0 {
            // SAFETY: plain call.
            unsafe { SetConsoleOutputCP(old) };
        }
    }
}

fn stream(which: u32) -> ManuallyDrop<File> {
    // SAFETY: never closed, see above.
    ManuallyDrop::new(unsafe { File::from_raw_handle(handle(which)) })
}

pub fn write(error: bool, data: &[u8]) -> io::Result<()> {
    let h = if error { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE };
    match stream(h).write_all(data) {
        Err(e) if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NO_DATA as i32) => {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        r => r,
    }
}

struct Shared {
    event: OwnedHandle,
    stopped: AtomicBool,
}

pub struct Input {
    stop: Arc<Shared>,
    keys: Keys,
}

pub struct Stop(Arc<Shared>);

pub fn input() -> io::Result<(Input, Stop)> {
    // SAFETY: no pointers; a new handle that is ours.
    let event = unsafe {
        let h = CreateEventW(null(), 1, 0, null());
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(h)
    };
    let shared = Arc::new(Shared { event, stopped: AtomicBool::new(false) });
    Ok((Input { stop: shared.clone(), keys: Keys::default() }, Stop(shared)))
}

impl Input {
    pub fn read(&mut self, buf: &mut [u8]) -> Option<io::Result<usize>> {
        let h = handle(STD_INPUT_HANDLE);
        let result = match mode(h) {
            Some(m) if m & ENABLE_VIRTUAL_TERMINAL_INPUT != 0 => return self.read_keys(h, buf),
            Some(_) => return self.read_lines(h, buf),
            None => stream(STD_INPUT_HANDLE).read(buf),
        };
        if self.stop.stopped.load(Relaxed) && result.is_err() { None } else { Some(result) }
    }

    fn wait(&self, h: HANDLE) -> io::Result<bool> {
        let handles = [self.stop.event.as_raw_handle(), h];
        // SAFETY: valid array of handles.
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
            WAIT_OBJECT_0 => Ok(false),
            n if n == WAIT_OBJECT_0 + 1 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn take(&mut self, buf: &mut [u8]) -> usize {
        let n = self.keys.bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&self.keys.bytes[..n]);
        self.keys.bytes.drain(..n);
        n
    }

    /// Input that the user edits and completes with Enter. The standard library could read it, but
    /// takes the cancellation in [`Stop::join`] for Ctrl-C and goes on.
    fn read_lines(&mut self, h: HANDLE, buf: &mut [u8]) -> Option<io::Result<usize>> {
        while self.keys.bytes.is_empty() {
            match self.wait(h) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => return Some(Err(e)),
            }
            // SAFETY: plain old data, buffers as long as we say, and valid out pointers.
            unsafe {
                // The console finishes a read with the next line even if nobody waits for it any more.
                // So do not begin before there is a key.
                let mut records: [INPUT_RECORD; 256] = std::mem::zeroed();
                let mut n = 0;
                if PeekConsoleInputW(h, records.as_mut_ptr(), records.len() as u32, &mut n) == 0 {
                    return Some(Err(io::Error::last_os_error()));
                }
                let is_key = |r: &INPUT_RECORD| {
                    u32::from(r.EventType) == KEY_EVENT && r.Event.KeyEvent.uChar.UnicodeChar != 0
                };
                if !records[..n as usize].iter().any(is_key) {
                    if n > 0 {
                        ReadConsoleInputW(h, records.as_mut_ptr(), n, &mut n);
                    }
                    continue;
                }
                let control = CONSOLE_READCONSOLE_CONTROL {
                    nLength: size_of::<CONSOLE_READCONSOLE_CONTROL>() as u32,
                    dwCtrlWakeupMask: 1 << CTRL_Z,
                    ..Default::default()
                };
                let mut line = [0u16; 4096];
                let mut n = u32::MAX;
                SetLastError(0);
                if ReadConsoleW(h, line.as_mut_ptr().cast(), line.len() as u32, &mut n, &control) == 0 {
                    let e = io::Error::last_os_error();
                    return if self.stop.stopped.load(Relaxed) { None } else { Some(Err(e)) };
                }
                if n == u32::MAX {
                    if self.stop.stopped.load(Relaxed) {
                        return None;
                    }
                    continue;
                }
                let line = &line[..(n as usize).min(line.len())];
                if line.first() == Some(&CTRL_Z) {
                    return Some(Ok(0));
                }
                for c in line.iter().filter(|c| !matches!(**c, CTRL_Z | 0x0d)) {
                    self.keys.unit(*c);
                }
            }
        }
        Some(Ok(self.take(buf)))
    }

    fn read_keys(&mut self, h: HANDLE, buf: &mut [u8]) -> Option<io::Result<usize>> {
        while self.keys.bytes.is_empty() {
            match self.wait(h) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => return Some(Err(e)),
            }
            // SAFETY: plain old data, buffers as long as we say, and valid out pointers.
            unsafe {
                let mut records: [INPUT_RECORD; 256] = std::mem::zeroed();
                let mut n = 0;
                if GetNumberOfConsoleInputEvents(h, &mut n) == 0 {
                    return Some(Err(io::Error::last_os_error()));
                }
                if n == 0 {
                    continue;
                }
                if ReadConsoleInputW(h, records.as_mut_ptr(), records.len() as u32, &mut n) == 0 {
                    return Some(Err(io::Error::last_os_error()));
                }
                for r in &records[..n as usize] {
                    if u32::from(r.EventType) == KEY_EVENT {
                        self.keys.push(&r.Event.KeyEvent);
                    }
                }
            }
        }
        Some(Ok(self.take(buf)))
    }
}

#[derive(Default)]
struct Keys {
    bytes: Vec<u8>,
    high: Option<u16>,
}

impl Keys {
    fn push(&mut self, e: &KEY_EVENT_RECORD) {
        // SAFETY: both members are plain numbers.
        let c = unsafe { e.uChar.UnicodeChar };
        let down = e.bKeyDown != 0;
        if !down && !(e.wVirtualKeyCode == VK_MENU && c != 0) {
            return;
        }
        let ctrl = e.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0;
        if c == 0 && !(ctrl && matches!(e.wVirtualKeyCode, VK_SPACE | VK_2)) {
            return;
        }
        for _ in 0..if down { e.wRepeatCount.max(1) } else { 1 } {
            self.unit(c);
        }
    }

    fn unit(&mut self, c: u16) {
        let units = [self.high.take().unwrap_or(0), c];
        match c {
            0xd800..0xdc00 => self.high = Some(c),
            _ => {
                let units = if units[0] == 0 { &units[1..] } else { &units[..] };
                self.bytes.extend(String::from_utf16_lossy(units).into_bytes());
            }
        }
    }
}

impl Stop {
    pub fn join(self, thread: JoinHandle<()>) {
        self.0.stopped.store(true, Relaxed);
        // SAFETY: an event of ours.
        unsafe { SetEvent(self.0.event.as_raw_handle()) };
        while !thread.is_finished() {
            // It may be about to start reading, so once may not be enough.
            // SAFETY: a thread that has not been joined.
            unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_become_utf8() {
        let mut keys = Keys::default();
        let key = |vk: u16, c: u16, down: bool, state: u32| {
            // SAFETY: plain old data.
            let mut e: KEY_EVENT_RECORD = unsafe { std::mem::zeroed() };
            (e.wVirtualKeyCode, e.bKeyDown, e.wRepeatCount) = (vk, down.into(), 1);
            (e.uChar.UnicodeChar, e.dwControlKeyState) = (c, state);
            e
        };
        for c in "aя😀\r\x03".encode_utf16() {
            keys.push(&key(0, c, true, 0));
            keys.push(&key(0, c, false, 0));
        }
        keys.push(&key(VK_MENU, 0, true, 0));
        keys.push(&key(VK_MENU, 0xe4, false, 0));
        keys.push(&key(VK_SPACE, 0, true, LEFT_CTRL_PRESSED));
        assert_eq!(keys.bytes, "aя😀\r\x03ä\0".as_bytes());
    }

    #[test]
    fn waiting_input_can_be_stopped() {
        let (mut input, stop) = input().unwrap();
        let thread = std::thread::spawn(move || {
            while let Some(Ok(n)) = input.read(&mut [0; 16]) {
                if n == 0 {
                    return;
                }
            }
        });
        std::thread::sleep(Duration::from_millis(50));
        stop.join(thread);
    }
}
