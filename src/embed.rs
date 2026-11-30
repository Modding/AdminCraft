//! Puts the window of an outside program (Remotedesktop, PuTTY, a VNC viewer) inside an
//! AdminCraft tab, the way mRemoteNG does it: the program's main window becomes a child
//! window of ours and follows the tab's position and size.
//!
//! Windows only. Elsewhere the program keeps its own window and the tab shows its state.
#![allow(unsafe_code)] // Windows window API; named exception in AGENTS.md

/// Physical pixel rectangle inside our window's client area.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PxRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[cfg(windows)]
mod imp {
    use super::PxRect;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus, VK_RETURN};
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    /// Version information larger than this belongs to no PuTTY (it has a few KB).
    const MAX_VERSION_INFO: u32 = 1 << 20;

    /// Whether `exe` is a PuTTYNG (see `super::is_puttyng`), from the internal name in its
    /// version information.
    pub fn puts_itself_in(exe: &std::path::Path) -> bool {
        super::is_puttyng(internal_name(exe).as_deref(), exe)
    }

    /// The internal name in a program's version information.
    fn internal_name(exe: &std::path::Path) -> Option<String> {
        use std::ffi::{OsStr, c_void};
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
        let wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
        let file = wide(exe.as_os_str());
        let mut ignored = 0u32;
        // SAFETY: a NUL-terminated file name and a local out value.
        let len = unsafe { GetFileVersionInfoSizeW(file.as_ptr(), &mut ignored) };
        if len == 0 || len > MAX_VERSION_INFO {
            return None;
        }
        let mut data = vec![0u8; len as usize];
        // SAFETY: the buffer is `len` bytes long, as the call is told.
        if unsafe { GetFileVersionInfoW(file.as_ptr(), 0, len, data.as_mut_ptr().cast()) } == 0 {
            return None;
        }
        // An entry of the version information as a range of `data`: VerQueryValueW points into
        // the buffer it is given; anything outside it is refused.
        let query = |key: &str, unit: usize| -> Option<std::ops::Range<usize>> {
            let key = wide(OsStr::new(key));
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let mut n = 0u32;
            // SAFETY: `data` holds the version information read above; the key is NUL-terminated
            // and the two out values are locals.
            if unsafe { VerQueryValueW(data.as_ptr().cast(), key.as_ptr(), &mut ptr, &mut n) } == 0 || ptr.is_null() {
                return None;
            }
            let start = (ptr as usize).checked_sub(data.as_ptr() as usize)?;
            let end = start.checked_add((n as usize).checked_mul(unit)?)?;
            (end <= data.len()).then_some(start..end)
        };
        // the strings are stored per language and code page
        let pairs = query(r"\VarFileInfo\Translation", 1)?;
        let pairs: Vec<(u16, u16)> =
            data[pairs].as_chunks::<4>().0.iter().take(16).map(|&[a, b, c, d]| (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]))).collect();
        pairs.into_iter().find_map(|(lang, cp)| {
            let text = query(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\InternalName"), 2)?;
            let units: Vec<u16> = data[text].as_chunks::<2>().0.iter().map(|&[a, b]| u16::from_le_bytes([a, b])).take_while(|&u| u != 0).collect();
            Some(String::from_utf16_lossy(&units))
        })
    }

    /// The embedded window shown in the active tab (0 = none).
    static ACTIVE: AtomicIsize = AtomicIsize::new(0);
    static OLD_PROC: AtomicIsize = AtomicIsize::new(0);
    static HOOKED: AtomicIsize = AtomicIsize::new(0);

    pub fn set_active(h: isize) {
        ACTIVE.store(h, Ordering::Relaxed);
    }

    fn is_inside(win: HWND, parent: HWND) -> bool {
        !win.is_null() && (win == parent || unsafe { IsChild(parent, win) } != 0)
    }

    /// Whether `h` is a window that put itself into ours without the child style (PuTTYNG):
    /// it takes the keyboard by being activated, not through SetFocus.
    fn activates_itself(h: HWND) -> bool {
        // SAFETY: reading the style of a window handle.
        unsafe { GetWindowLongPtrW(h, GWL_STYLE) & WS_CHILD as isize == 0 }
    }

    /// Whether the embedded window `h` has the keyboard.
    fn has_keyboard(h: HWND) -> bool {
        // SAFETY: reading the focus and the foreground window.
        unsafe { is_inside(GetFocus(), h) || (activates_itself(h) && GetForegroundWindow() == h) }
    }

    /// Gives the keyboard to the embedded window `h`.
    fn keyboard_to(h: HWND) {
        // SAFETY: focus calls on a window handle; one that is gone makes them fail.
        unsafe {
            if activates_itself(h) {
                SetForegroundWindow(h);
            } else {
                SetFocus(h);
            }
        }
    }

    /// Our window's message handler in front of winit's: a click into an embedded window
    /// gives it the keyboard (like mRemoteNG), a click on AdminCraft itself takes it back.
    unsafe extern "system" fn parent_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        unsafe {
            let old: WNDPROC = std::mem::transmute(OLD_PROC.load(Ordering::Relaxed));
            let active = ACTIVE.load(Ordering::Relaxed) as HWND;
            match msg {
                WM_PARENTNOTIFY if !active.is_null() => {
                    let ev = (wp & 0xFFFF) as u32;
                    if ev == WM_LBUTTONDOWN || ev == WM_RBUTTONDOWN || ev == WM_MBUTTONDOWN {
                        let pt = POINT { x: (lp & 0xFFFF) as i16 as i32, y: ((lp >> 16) & 0xFFFF) as i16 as i32 };
                        let child = ChildWindowFromPointEx(h, pt, CWP_SKIPINVISIBLE);
                        if child == active && !has_keyboard(active) {
                            keyboard_to(active);
                        }
                    }
                }
                WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
                    if GetFocus() != h {
                        SetFocus(h);
                    }
                }
                WM_ACTIVATE if !active.is_null() && (wp & 0xFFFF) as u32 == WA_ACTIVE => {
                    let r = CallWindowProcW(old, h, msg, wp, lp);
                    keyboard_to(active);
                    return r;
                }
                _ => {}
            }
            CallWindowProcW(old, h, msg, wp, lp)
        }
    }

    pub fn install_focus_hook(parent: isize) {
        if HOOKED.swap(parent, Ordering::SeqCst) == parent {
            return;
        }
        unsafe {
            let old = SetWindowLongPtrW(parent as HWND, GWLP_WNDPROC, parent_proc as *const () as isize);
            OLD_PROC.store(old, Ordering::SeqCst);
        }
    }

    /// Picture of part of our window as the screen shows it (embedded windows included).
    pub fn capture(parent: isize, r: PxRect) -> Option<(usize, usize, Vec<u8>)> {
        // checked before any handle is made: no overflow and no huge buffer from a bad rectangle
        let len = super::pixel_buffer_len(r.w, r.h)?;
        // SAFETY: every handle is created here and released before returning; the pixel buffer
        // is as large as the bitmap GetDIBits fills (width * height * 4 bytes, checked above).
        unsafe {
            let mut pt = POINT { x: r.x, y: r.y };
            ClientToScreen(parent as HWND, &mut pt);
            let screen = GetDC(std::ptr::null_mut());
            let mem = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(screen, r.w, r.h);
            let old = SelectObject(mem, bmp as HGDIOBJ);
            BitBlt(mem, 0, 0, r.w, r.h, screen, pt.x, pt.y, SRCCOPY | CAPTUREBLT);
            SelectObject(mem, old);
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = r.w;
            info.bmiHeader.biHeight = -r.h; // top-down
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut buf = vec![0u8; len];
            let lines = GetDIBits(mem, bmp, 0, r.h as u32, buf.as_mut_ptr() as *mut _, &mut info, DIB_RGB_COLORS);
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(mem);
            ReleaseDC(std::ptr::null_mut(), screen);
            if lines == 0 {
                return None;
            }
            for px in buf.as_chunks_mut::<4>().0 {
                px.swap(0, 2); // BGRA -> RGBA
                px[3] = 255;
            }
            Some((r.w as usize, r.h as usize, buf))
        }
    }

    /// Picture of part of our window taken from the window itself, not from the screen: it
    /// shows our window (embedded windows included) even when another window lies on top, and
    /// never what that other window shows.
    pub fn capture_window(parent: isize, r: PxRect) -> Option<(usize, usize, Vec<u8>)> {
        use windows_sys::Win32::Storage::Xps::PrintWindow;
        /// PW_CLIENTONLY | PW_RENDERFULLCONTENT: the client area as the compositor draws it.
        const CLIENT_AS_DRAWN: u32 = 1 | 2;
        // SAFETY: every handle is created here and released before returning; the pixel buffer
        // is as large as the bitmap GetDIBits fills (width * height * 4 bytes, checked below).
        unsafe {
            let mut client: RECT = std::mem::zeroed();
            if GetClientRect(parent as HWND, &mut client) == 0 {
                return None;
            }
            let (cw, ch) = (client.right.saturating_sub(client.left), client.bottom.saturating_sub(client.top));
            // checked first: an empty or huge window gives no picture (and no clamp below 0)
            let len = super::pixel_buffer_len(cw, ch)?;
            // the wanted part, kept inside the window
            let x = r.x.clamp(0, cw);
            let y = r.y.clamp(0, ch);
            let w = r.w.min(cw - x);
            let h = r.h.min(ch - y);
            if w <= 0 || h <= 0 {
                return None;
            }
            let screen = GetDC(std::ptr::null_mut());
            let mem = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(screen, cw, ch);
            let old = SelectObject(mem, bmp as HGDIOBJ);
            let drawn = PrintWindow(parent as HWND, mem, CLIENT_AS_DRAWN);
            SelectObject(mem, old);
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = cw;
            info.bmiHeader.biHeight = -ch; // top-down
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut all = vec![0u8; len];
            let lines = if drawn != 0 { GetDIBits(mem, bmp, 0, ch as u32, all.as_mut_ptr() as *mut _, &mut info, DIB_RGB_COLORS) } else { 0 };
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(mem);
            ReleaseDC(std::ptr::null_mut(), screen);
            if lines == 0 {
                return None;
            }
            let (x, y, w, h, cw) = (x as usize, y as usize, w as usize, h as usize, cw as usize);
            let mut out = Vec::with_capacity(w * h * 4);
            for row in all.chunks_exact(cw * 4).skip(y).take(h) {
                for px in row[x * 4..(x + w) * 4].as_chunks::<4>().0 {
                    out.extend_from_slice(&[px[2], px[1], px[0], 255]); // BGRA -> RGBA
                }
            }
            Some((w, h, out))
        }
    }

    pub struct Embedded {
        pub pid: u32,
        class_hint: &'static [&'static str],
        hwnd: HWND,
        attached: bool,
        visible: bool,
        had_focus: bool,
        last: PxRect,
        /// A window region cuts the window's own frame off (see `super::Frame`).
        clipped: bool,
        /// The program put its window into ours by itself (PuTTYNG with `-hwndparent`): its
        /// style is left as it is, without `WS_CHILD`, as its own focus handling needs it.
        self_placed: bool,
        original_style: isize,
        /// Our window the program's window was put into.
        parent: HWND,
    }

    // HWND is a plain handle; the window lives in another process.
    unsafe impl Send for Embedded {}

    struct Search {
        /// The program started and every process it started in turn (browsers and launchers
        /// often open their window from a child process and end the first one).
        pids: Vec<u32>,
        hints: &'static [&'static str],
        best: HWND,
        best_score: i64,
    }

    fn class_name(h: HWND) -> String {
        let mut buf = [0u16; 128];
        let n = unsafe { GetClassNameW(h, buf.as_mut_ptr(), buf.len() as i32) };
        String::from_utf16_lossy(&buf[..n.max(0) as usize])
    }

    unsafe extern "system" fn enum_cb(h: HWND, lp: LPARAM) -> i32 {
        unsafe {
            let s = &mut *(lp as *mut Search);
            let mut pid = 0u32;
            GetWindowThreadProcessId(h, &mut pid);
            if !s.pids.contains(&pid) || IsWindowVisible(h) == 0 {
                return 1;
            }
            let class = class_name(h);
            if class.starts_with("IME") || class == "MSCTFIME UI" {
                return 1;
            }
            // with a known main window class, dialogs (certificate warning, "connecting...") stay
            // floating; without one, a dialog-based program may still be its own main window
            let dialog = class == "#32770";
            if dialog && !s.hints.is_empty() {
                return 1;
            }
            let mut r: RECT = std::mem::zeroed();
            GetWindowRect(h, &mut r);
            let (w, hgt) = ((r.right - r.left) as i64, (r.bottom - r.top) as i64);
            let area = w.max(0) * hgt.max(0);
            let mut score = area;
            if s.hints.iter().any(|c| class.eq_ignore_ascii_case(c)) {
                score += 1 << 40;
            }
            if score > s.best_score && w >= 300 && hgt >= 200 {
                s.best_score = score;
                s.best = h;
            }
            1
        }
    }

    /// `root` and its descendants, from a snapshot of all processes (at most 256).
    fn process_tree(root: u32) -> Vec<u32> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
        };
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        // SAFETY: the snapshot handle is checked before use and closed once; the entry is a
        // plain struct with its size set as the API requires.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return vec![root];
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    pairs.push((e.th32ProcessID, e.th32ParentProcessID));
                    if Process32NextW(snap, &mut e) == 0 || pairs.len() > 100_000 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        super::descendants(root, &pairs)
    }

    impl Embedded {
        pub fn new(pid: u32, class_hint: &'static [&'static str]) -> Self {
            Embedded {
                pid,
                class_hint,
                hwnd: std::ptr::null_mut(),
                attached: false,
                visible: false,
                had_focus: false,
                last: PxRect::default(),
                clipped: false,
                self_placed: false,
                original_style: 0,
                parent: std::ptr::null_mut(),
            }
        }

        /// Makes `h` a borderless child of `parent`. Also used to take a window back in that
        /// freed itself (see `place`).
        fn take_in(&mut self, h: HWND, parent: HWND) {
            // SAFETY: plain style and parent changes on window handles; a handle that is gone
            // makes the calls fail without effect.
            unsafe {
                // our window must not paint over its children
                let ps = GetWindowLongPtrW(parent, GWL_STYLE);
                SetWindowLongPtrW(parent, GWL_STYLE, ps | WS_CLIPCHILDREN as isize);
                let style = GetWindowLongPtrW(h, GWL_STYLE);
                SetWindowLongPtrW(h, GWL_STYLE, super::child_style(style));
                // clicks inside must reach our window as WM_PARENTNOTIFY (focus on click)
                let ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
                SetWindowLongPtrW(h, GWL_EXSTYLE, ex & !(WS_EX_NOPARENTNOTIFY as isize));
                SetParent(h, parent);
            }
            self.hwnd = h;
            self.parent = parent;
            // where it is now doesn't count: the next place() moves it
            self.last = PxRect::default();
        }

        /// The frame the window shows around its content right now (zero for a borderless one).
        fn frame(&self) -> super::Frame {
            // SAFETY: reading the rectangle and client origin of a window handle into local
            // values; a handle that is gone makes the calls fail, which gives no frame.
            unsafe {
                let mut win: RECT = std::mem::zeroed();
                let mut origin = POINT { x: 0, y: 0 };
                if GetWindowRect(self.hwnd, &mut win) == 0 || ClientToScreen(self.hwnd, &mut origin) == 0 {
                    return super::Frame::default();
                }
                super::Frame::around(origin.x - win.left, origin.y - win.top)
            }
        }

        /// Cuts the frame off with a window region, so only the content shows in the tab, or
        /// removes the region again for a window without a frame. Windows replaces the region
        /// when the window is resized, so this runs on every `place`.
        fn clip(&mut self, frame: super::Frame, tab: PxRect) {
            // SAFETY: region calls on a window handle. A region handed to SetWindowRgn belongs to
            // the system once the call succeeds; one it refused is deleted here.
            unsafe {
                match frame.visible(tab) {
                    Some(v) => {
                        let mut have: RECT = std::mem::zeroed();
                        let kind = GetWindowRgnBox(self.hwnd, &mut have);
                        let same = kind == SIMPLEREGION
                            && (have.left, have.top, have.right, have.bottom) == (v.x, v.y, v.x.saturating_add(v.w), v.y.saturating_add(v.h));
                        if !same {
                            let rgn = CreateRectRgn(v.x, v.y, v.x.saturating_add(v.w), v.y.saturating_add(v.h));
                            if !rgn.is_null() {
                                if SetWindowRgn(self.hwnd, rgn, 1) == 0 {
                                    DeleteObject(rgn);
                                } else {
                                    self.clipped = true;
                                }
                            }
                        }
                    }
                    None if self.clipped => {
                        SetWindowRgn(self.hwnd, std::ptr::null_mut(), 1);
                        self.clipped = false;
                    }
                    None => {}
                }
            }
        }

        /// Remote Desktop (mstsc) sometimes frees its window again after being hidden and shown:
        /// it puts its frame back and leaves our window, and then sits behind AdminCraft. Checks
        /// that and takes it back in.
        fn keep_inside(&mut self) {
            if self.parent.is_null() {
                return;
            }
            if self.self_placed {
                // no child style to check: only whether it still lies in our window
                // SAFETY: reading and setting the parent of a window handle.
                unsafe {
                    if GetAncestor(self.hwnd, GA_PARENT) != self.parent {
                        SetParent(self.hwnd, self.parent);
                        self.last = PxRect::default();
                    }
                }
                return;
            }
            // SAFETY: reading the style and parent of a window handle.
            let (style, parent) = unsafe { (GetWindowLongPtrW(self.hwnd, GWL_STYLE), GetParent(self.hwnd)) };
            if super::embedding_broken(style, parent == self.parent) {
                let (h, p) = (self.hwnd, self.parent);
                self.take_in(h, p);
            }
        }

        pub fn attached(&self) -> bool {
            self.attached && unsafe { IsWindow(self.hwnd) != 0 }
        }

        pub fn handle(&self) -> isize {
            if self.attached() { self.hwnd as isize } else { 0 }
        }

        pub fn lost(&self) -> bool {
            self.attached && unsafe { IsWindow(self.hwnd) == 0 }
        }

        /// Looks for the program's main window and takes it in. `parent` is our HWND.
        pub fn try_attach(&mut self, parent: isize) -> bool {
            if self.attached {
                return true;
            }
            let pids = process_tree(self.pid);
            // only the hinted class counts when a hint is given (mstsc first shows other windows)
            let found = |s: &Search| !s.best.is_null() && (self.class_hint.is_empty() || s.best_score >= (1 << 40));
            // a program that puts its window into ours by itself (PuTTYNG with -hwndparent)
            let mut own = Search { pids: pids.clone(), hints: self.class_hint, best: std::ptr::null_mut(), best_score: 0 };
            // SAFETY: the callback gets a pointer to `own`, which outlives the call.
            unsafe {
                EnumChildWindows(parent as HWND, Some(enum_cb), &mut own as *mut Search as LPARAM);
            }
            if found(&own) {
                self.hwnd = own.best;
                self.parent = parent as HWND;
                self.self_placed = true;
                self.attached = true;
                self.last = PxRect::default();
                // SAFETY: our window must not paint over the program's window.
                unsafe {
                    let ps = GetWindowLongPtrW(self.parent, GWL_STYLE);
                    SetWindowLongPtrW(self.parent, GWL_STYLE, ps | WS_CLIPCHILDREN as isize);
                }
                self.visible = true;
                return true;
            }
            let mut s = Search { pids, hints: self.class_hint, best: std::ptr::null_mut(), best_score: 0 };
            unsafe {
                EnumWindows(Some(enum_cb), &mut s as *mut Search as LPARAM);
            }
            if !found(&s) {
                return false;
            }
            let h = s.best;
            // SAFETY: reading the style of a window handle.
            self.original_style = unsafe { GetWindowLongPtrW(h, GWL_STYLE) };
            self.take_in(h, parent as HWND);
            self.attached = true;
            // it is still showing where the program put it: the next place() moves or hides it
            self.visible = true;
            true
        }

        /// Shows the window at `rect` (physical pixels in our client area) or hides it.
        pub fn place(&mut self, rect: Option<PxRect>) {
            if !self.attached() {
                return;
            }
            if matches!(rect, Some(r) if r.w > 20 && r.h > 20) {
                self.keep_inside();
            }
            unsafe {
                match rect {
                    Some(r) if r.w > 20 && r.h > 20 => {
                        // programs sometimes move or resize themselves (centering dialogs, saved
                        // window sizes): compare with where the window really is
                        let mut cur: RECT = std::mem::zeroed();
                        GetWindowRect(self.hwnd, &mut cur);
                        let mut pts = [POINT { x: cur.left, y: cur.top }, POINT { x: cur.right, y: cur.bottom }];
                        MapWindowPoints(std::ptr::null_mut(), self.parent, pts.as_mut_ptr(), 2);
                        let actual = PxRect { x: pts[0].x, y: pts[0].y, w: pts[1].x - pts[0].x, h: pts[1].y - pts[0].y };
                        // a window that keeps a frame (PuTTY) goes larger by it; the frame lies
                        // outside the tab and is cut off below
                        let mut frame = self.frame();
                        if r != self.last || !self.visible || actual != frame.outer(r) {
                            // the window may put its frame back while being placed: then once
                            // more, with the frame outside the tab
                            for _ in 0..2 {
                                let o = frame.outer(r);
                                SetWindowPos(
                                    self.hwnd,
                                    std::ptr::null_mut(),
                                    o.x,
                                    o.y,
                                    o.w,
                                    o.h,
                                    SWP_NOZORDER | SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                                );
                                let now = self.frame();
                                if now == frame {
                                    break;
                                }
                                frame = now;
                            }
                            self.last = r;
                        }
                        self.clip(frame, r);
                        if !self.visible {
                            ShowWindow(self.hwnd, SW_SHOW);
                            self.visible = true;
                            // it had the keyboard before a menu covered it: give it back
                            if self.had_focus {
                                keyboard_to(self.hwnd);
                                self.had_focus = false;
                            }
                        }
                    }
                    _ => {
                        if self.visible {
                            self.had_focus = has_keyboard(self.hwnd);
                            ShowWindow(self.hwnd, SW_HIDE);
                            self.visible = false;
                        }
                    }
                }
            }
        }

        pub fn focus(&self) {
            if self.attached() {
                keyboard_to(self.hwnd);
            }
        }

        /// Whether *As own window* can give the window back. A program that put itself into our
        /// window (PuTTYNG) still takes itself for embedded and would be a window without a
        /// frame.
        pub fn can_detach(&self) -> bool {
            !self.self_placed
        }

        /// The window class of the embedded window ("PuTTY", "TscShellContainerClass" …).
        pub fn class(&self) -> String {
            if self.attached() { class_name(self.hwnd) } else { String::new() }
        }

        /// Types into the embedded window by posting the characters to it. The keyboard focus
        /// stays where it is, so the person at the computer is not interrupted. Works for
        /// windows that take characters themselves (PuTTY); `false` when a message was refused.
        pub fn type_text(&self, text: &str) -> bool {
            if !self.attached() {
                return false;
            }
            /// Scan code of the Return key, as a real keyboard reports it.
            const RETURN_SCAN: isize = 0x1C << 16;
            let post = |msg: u32, wp: WPARAM, lp: LPARAM| {
                // SAFETY: a plain message with two integers to a window handle; a window that is
                // gone makes the call fail, which is reported.
                unsafe { PostMessageW(self.hwnd, msg, wp, lp) != 0 }
            };
            text.replace("\r\n", "\r").replace('\n', "\r").encode_utf16().all(|unit| {
                if unit == 13 {
                    // Enter as a key press, not as a character: with PuTTY's own line editing
                    // (raw, serial, some Telnet servers) a posted carriage return is only shown as ^M
                    post(WM_KEYDOWN, VK_RETURN as WPARAM, 1 | RETURN_SCAN) && post(WM_KEYUP, VK_RETURN as WPARAM, 1 | RETURN_SCAN | (0b11 << 30))
                } else {
                    post(WM_CHAR, unit as WPARAM, 0)
                }
            })
        }

        /// Gives the window back as a normal window of its own.
        pub fn detach(&mut self) {
            if !self.attached() {
                self.attached = false;
                return;
            }
            unsafe {
                // its own window shows its whole frame again
                if self.clipped {
                    SetWindowRgn(self.hwnd, std::ptr::null_mut(), 1);
                    self.clipped = false;
                }
                SetParent(self.hwnd, std::ptr::null_mut());
                SetWindowLongPtrW(self.hwnd, GWL_STYLE, self.original_style | WS_VISIBLE as isize);
                SetWindowPos(self.hwnd, HWND_TOP, 80, 80, self.last.w.max(800), self.last.h.max(600), SWP_FRAMECHANGED | SWP_SHOWWINDOW);
                ShowWindow(self.hwnd, SW_SHOW);
            }
            self.attached = false;
        }

        pub fn close(&mut self) {
            if self.attached() {
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::PxRect;

    /// Nothing is embedded outside Windows; the program keeps its own window.
    pub struct Embedded;

    pub fn set_active(_h: isize) {}
    pub fn install_focus_hook(_parent: isize) {}
    /// PuTTYNG exists for Windows only, and nothing goes into a tab elsewhere.
    pub fn puts_itself_in(_exe: &std::path::Path) -> bool {
        false
    }
    pub fn capture(_parent: isize, _r: PxRect) -> Option<(usize, usize, Vec<u8>)> {
        None
    }
    pub fn capture_window(_parent: isize, _r: PxRect) -> Option<(usize, usize, Vec<u8>)> {
        None
    }

    impl Embedded {
        pub fn new(_pid: u32, _class_hint: &'static [&'static str]) -> Self {
            Embedded
        }
        pub fn attached(&self) -> bool {
            false
        }
        pub fn handle(&self) -> isize {
            0
        }
        pub fn lost(&self) -> bool {
            false
        }
        pub fn try_attach(&mut self, _parent: isize) -> bool {
            false
        }
        pub fn place(&mut self, _rect: Option<PxRect>) {}
        pub fn focus(&self) {}
        pub fn can_detach(&self) -> bool {
            false
        }
        pub fn class(&self) -> String {
            String::new()
        }
        pub fn type_text(&self, _text: &str) -> bool {
            false
        }
        pub fn detach(&mut self) {}
        pub fn close(&mut self) {}
    }
}

pub use imp::{Embedded, capture, capture_window, install_focus_hook, puts_itself_in, set_active};

/// Can this system put other programs' windows into tabs?
pub const SUPPORTED: bool = cfg!(windows);

/// Where to get PuTTYNG: shown next to PuTTY in the system check and the settings. Nothing of
/// it is shipped with AdminCraft, and AdminCraft downloads nothing by itself.
pub const PUTTYNG_RELEASES: &str = "https://github.com/mRemoteNG/PuTTYNG/releases";

/// PuTTYNG is PuTTY with patches for embedding: with `-hwndparent <window>` it creates its
/// window inside that window, without frame, and never puts a frame back. Told by the internal
/// name of its version information (a renamed file is still recognised), else by the file name.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_puttyng(internal_name: Option<&str>, exe: &std::path::Path) -> bool {
    let named = |s: &str| s.trim().eq_ignore_ascii_case("PuTTYNG");
    internal_name.is_some_and(named) || exe.file_stem().and_then(|s| s.to_str()).is_some_and(named)
}

/// Largest width or height of a picture taken of our window.
const MAX_SIDE: i32 = 16_384;

/// Bytes of a 32-bit picture `w` × `h` pixels, or None for an empty, negative or too large one.
/// Computed in `usize` with checked math, so a bad rectangle can't overflow into a short buffer.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn pixel_buffer_len(w: i32, h: i32) -> Option<usize> {
    if !(1..=MAX_SIDE).contains(&w) || !(1..=MAX_SIDE).contains(&h) {
        return None;
    }
    usize::try_from(w).ok()?.checked_mul(usize::try_from(h).ok()?)?.checked_mul(4)
}

/// `root` and every process below it, from (process, parent) pairs; at most 256, so a broken
/// snapshot can't grow it without end.
/// Window style bits (the values of the Windows API) for the two checks below, so they can be
/// tested on every system.
const WS_CHILD: isize = 0x4000_0000;
const WS_POPUP: isize = 0x8000_0000;
const WS_CAPTION: isize = 0x00C0_0000;
const WS_THICKFRAME: isize = 0x0004_0000;
const WS_SYSMENU: isize = 0x0008_0000;
const WS_MINIMIZEBOX: isize = 0x0002_0000;
const WS_MAXIMIZEBOX: isize = 0x0001_0000;

/// The style of a window put into a tab: no frame, title or buttons, a child of our window.
// only the Windows embedding uses these; elsewhere the tests keep them honest
#[cfg_attr(not(windows), allow(dead_code))]
pub fn child_style(style: isize) -> isize {
    (style & !(WS_CAPTION | WS_THICKFRAME | WS_POPUP | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU)) | WS_CHILD
}

/// Largest frame side taken as real; more is a window that is just going away.
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_FRAME: i32 = 256;

/// The frame a window keeps around its content while it sits in a tab, in pixels on each side.
/// PuTTY puts its title bar and sizing border back after every move and every attempt to take
/// them away, so the window is placed larger by its frame and the frame is cut off
/// (`SetWindowRgn`): only the content shows in the tab.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Frame {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

// only the Windows embedding uses it; elsewhere the tests keep it honest
#[cfg_attr(not(windows), allow(dead_code))]
impl Frame {
    /// From where the content (client area) starts inside the window. A window's border is as
    /// wide on the right and at the bottom as on the left; the top adds the title bar. A
    /// scroll bar lies inside the border and stays visible.
    pub fn around(left: i32, top: i32) -> Frame {
        let ok = |v: i32| (0..=MAX_FRAME).contains(&v);
        if ok(left) && ok(top) { Frame { left, top, right: left, bottom: left } } else { Frame::default() }
    }

    /// Where the window goes so that its content covers `tab` exactly.
    pub fn outer(self, tab: PxRect) -> PxRect {
        PxRect {
            x: tab.x.saturating_sub(self.left),
            y: tab.y.saturating_sub(self.top),
            w: tab.w.saturating_add(self.left).saturating_add(self.right),
            h: tab.h.saturating_add(self.top).saturating_add(self.bottom),
        }
    }

    /// The part of the window left visible, in the window's own coordinates; None for a
    /// window without a frame, which is not clipped.
    pub fn visible(self, tab: PxRect) -> Option<PxRect> {
        (self != Frame::default()).then_some(PxRect { x: self.left, y: self.top, w: tab.w, h: tab.h })
    }
}

/// Whether a window put into a tab freed itself again: it left our window, is no child window
/// any more, or became a pop-up. A frame alone doesn't count: PuTTY puts its frame back after
/// every move while staying our child, and taking it in again (`SetParent`) hid and showed it
/// every second and gave the keyboard to AdminCraft. The frame is cut off instead (`Frame`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn embedding_broken(style: isize, still_our_child: bool) -> bool {
    !still_our_child || style & WS_CHILD == 0 || style & WS_POPUP != 0
}

// only the Windows embedding uses it; elsewhere the tests keep it honest
#[cfg_attr(not(windows), allow(dead_code))]
pub fn descendants(root: u32, pairs: &[(u32, u32)]) -> Vec<u32> {
    let mut tree = vec![root];
    let mut i = 0;
    while i < tree.len() && tree.len() < 256 {
        let parent = tree[i];
        for &(child, pp) in pairs {
            if tree.len() >= 256 {
                break;
            }
            if pp == parent && child != 0 && child != parent && !tree.contains(&child) {
                tree.push(child);
            }
        }
        i += 1;
    }
    tree
}

/// Our window handle as a number (Windows HWND), when there is one: from the running frame, or
/// already at the start (`eframe::CreationContext`), so connections opened then know it.
pub fn parent_handle(window: &impl raw_window_handle::HasWindowHandle) -> Option<isize> {
    use raw_window_handle::RawWindowHandle;
    let h = window.window_handle().ok()?;
    match h.as_raw() {
        RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
        _ => None,
    }
}
