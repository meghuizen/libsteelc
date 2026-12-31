//! strsignal message table, byte-for-byte musl's (src/string/strsignal.c,
//! MIT; Linux numbering, SIGSTKFLT arch family). NUL-terminated so the C
//! side returns them as-is.

/// Signals 1..=31 (index 0 = the unknown-signal message).
const NAMES: [&str; 32] = [
    "Unknown signal\0",
    "Hangup\0",
    "Interrupt\0",
    "Quit\0",
    "Illegal instruction\0",
    "Trace/breakpoint trap\0",
    "Aborted\0",
    "Bus error\0",
    "Arithmetic exception\0",
    "Killed\0",
    "User defined signal 1\0",
    "Segmentation fault\0",
    "User defined signal 2\0",
    "Broken pipe\0",
    "Alarm clock\0",
    "Terminated\0",
    "Stack fault\0",
    "Child process status\0",
    "Continued\0",
    "Stopped (signal)\0",
    "Stopped\0",
    "Stopped (tty input)\0",
    "Stopped (tty output)\0",
    "Urgent I/O condition\0",
    "CPU time limit exceeded\0",
    "File size limit exceeded\0",
    "Virtual timer expired\0",
    "Profiling timer expired\0",
    "Window changed\0",
    "I/O possible\0",
    "Power failure\0",
    "Bad system call\0",
];

/// Real-time signal names 32..=64 (musl prints RT32..RT64).
const RT: [&str; 33] = [
    "RT32\0", "RT33\0", "RT34\0", "RT35\0", "RT36\0", "RT37\0", "RT38\0", "RT39\0", "RT40\0",
    "RT41\0", "RT42\0", "RT43\0", "RT44\0", "RT45\0", "RT46\0", "RT47\0", "RT48\0", "RT49\0",
    "RT50\0", "RT51\0", "RT52\0", "RT53\0", "RT54\0", "RT55\0", "RT56\0", "RT57\0", "RT58\0",
    "RT59\0", "RT60\0", "RT61\0", "RT62\0", "RT63\0", "RT64\0",
];

/// strsignal(3): static, NUL-terminated.
pub fn strsignal(sig: i32) -> &'static str {
    match sig {
        1..=31 => NAMES[sig as usize],
        32..=64 => RT[(sig - 32) as usize],
        _ => NAMES[0],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn table() {
        assert_eq!(super::strsignal(9), "Killed\0");
        assert_eq!(super::strsignal(11), "Segmentation fault\0");
        assert_eq!(super::strsignal(64), "RT64\0");
        assert_eq!(super::strsignal(0), "Unknown signal\0");
        assert_eq!(super::strsignal(99), "Unknown signal\0");
        assert_eq!(super::strsignal(-1), "Unknown signal\0");
    }
}
