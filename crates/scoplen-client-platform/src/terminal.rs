// SPDX-License-Identifier: Apache-2.0

//! Local terminal modes for interactive SSH. Restore the caller's original modes on exit.

#[cfg(any(windows, target_os = "macos"))]
pub use native::{RawTerminal, size};

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::io;
    use windows_sys::Win32::{Foundation::HANDLE, System::Console::*};

    fn interactive_input_mode(input_mode: u32) -> u32 {
        (input_mode
            & !(ENABLE_LINE_INPUT
                | ENABLE_ECHO_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_MOUSE_INPUT
                | ENABLE_QUICK_EDIT_MODE))
            | ENABLE_VIRTUAL_TERMINAL_INPUT
            | ENABLE_EXTENDED_FLAGS
    }

    /// Restores input and output modes even when the connection fails.
    pub struct RawTerminal {
        input: HANDLE,
        output: HANDLE,
        input_mode: u32,
        output_mode: u32,
    }

    impl RawTerminal {
        /// Enable VT input (including control keys) and VT rendering.
        pub fn enter() -> io::Result<Self> {
            // SAFETY: the standard handles are borrowed. The API writes into live mode words.
            unsafe {
                let input = GetStdHandle(STD_INPUT_HANDLE);
                let output = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut input_mode = 0;
                let mut output_mode = 0;
                if GetConsoleMode(input, &mut input_mode) == 0
                    || GetConsoleMode(output, &mut output_mode) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                let guard = Self { input, output, input_mode, output_mode };
                let raw = interactive_input_mode(input_mode);
                if SetConsoleMode(
                    output,
                    output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT,
                ) == 0
                    || SetConsoleMode(input, raw) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(guard)
            }
        }
    }

    impl Drop for RawTerminal {
        fn drop(&mut self) {
            // SAFETY: both borrowed standard handles and modes were checked on entry.
            unsafe {
                SetConsoleMode(self.input, self.input_mode);
                SetConsoleMode(self.output, self.output_mode);
            }
        }
    }

    /// Width and height of the visible console, in cells.
    pub fn size() -> Option<(u32, u32)> {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: info is writable and only read on success.
        if unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) } == 0 {
            return None;
        }
        let w = info.srWindow;
        Some(((w.Right - w.Left) as u32 + 1, (w.Bottom - w.Top) as u32 + 1))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn interactive_input_does_not_enqueue_mouse_records() {
            let unrelated = 0x8000_0000;
            let mode = interactive_input_mode(
                ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_MOUSE_INPUT
                    | ENABLE_QUICK_EDIT_MODE
                    | unrelated,
            );
            assert_eq!(mode & ENABLE_MOUSE_INPUT, 0);
            assert_eq!(mode & unrelated, unrelated);
            assert_ne!(mode & ENABLE_VIRTUAL_TERMINAL_INPUT, 0);
            assert_ne!(mode & ENABLE_EXTENDED_FLAGS, 0);
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod native {
    use std::{io, mem::MaybeUninit};

    /// Restores the original termios settings on exit.
    pub struct RawTerminal(libc::termios);

    impl RawTerminal {
        /// Pass keystrokes directly to the remote PTY without local echo.
        pub fn enter() -> io::Result<Self> {
            let mut term = MaybeUninit::uninit();
            // SAFETY: tcgetattr initializes the live output on success. Both tcsetattr
            // and cfmakeraw receive initialized structures and retain no pointers.
            unsafe {
                if libc::tcgetattr(libc::STDIN_FILENO, term.as_mut_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let original = term.assume_init();
                let mut raw = original;
                libc::cfmakeraw(&mut raw);
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(original))
            }
        }
    }

    impl Drop for RawTerminal {
        fn drop(&mut self) {
            // SAFETY: this is the initialized termios snapshot from tcgetattr.
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
        }
    }

    /// Width and height of the terminal, in cells.
    pub fn size() -> Option<(u32, u32)> {
        let mut ws = MaybeUninit::<libc::winsize>::uninit();
        // SAFETY: TIOCGWINSZ fills a winsize on success.
        unsafe {
            if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) != 0 {
                return None;
            }
            let ws = ws.assume_init();
            Some((ws.ws_col.into(), ws.ws_row.into()))
        }
    }
}
