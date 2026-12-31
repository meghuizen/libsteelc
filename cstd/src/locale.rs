//! The locale model, frozen to musl's: the only locale is C, with UTF-8
//! as the one multibyte encoding — "C.UTF-8", the DEFAULT at startup
//! (musl made UTF-8 the default). setlocale(LC_CTYPE, "C"/"POSIX")
//! selects the byte-based C locale (MB_CUR_MAX 1, bytes map to musl's
//! U+DF80 code units); every other name selects C.UTF-8. There is no
//! locale file parser, no gconv loader, no LOCPATH — that attack
//! surface does not exist (docs/string-design.md).

use core::sync::atomic::{AtomicBool, Ordering};

/// LC_* category numbers (musl ABI).
pub const LC_CTYPE: i32 = 0;
/// LC_ALL (musl ABI).
pub const LC_ALL: i32 = 6;

static CTYPE_UTF8: AtomicBool = AtomicBool::new(true);

/// Is the active LC_CTYPE UTF-8 (vs byte-based C)?
pub fn ctype_utf8() -> bool {
    CTYPE_UTF8.load(Ordering::Relaxed)
}

/// MB_CUR_MAX's value (__ctype_get_mb_cur_max).
pub fn mb_cur_max() -> usize {
    if ctype_utf8() {
        4
    } else {
        1
    }
}

/// setlocale(3) core. `name = None` is the query form. Returns the
/// (static) name of the now-active locale, or None for an invalid
/// category.
pub fn setlocale(category: i32, name: Option<&[u8]>) -> Option<&'static str> {
    if !(0..=LC_ALL).contains(&category) {
        return None;
    }
    if let Some(n) = name {
        if category == LC_CTYPE || category == LC_ALL {
            // "C" and "POSIX" are the byte-based C locale; everything
            // else (including "" and any installed-locale name) is the
            // built-in C.UTF-8, as in musl.
            let bytewise = n == b"C" || n == b"POSIX";
            CTYPE_UTF8.store(!bytewise, Ordering::Relaxed);
        }
        // Other categories accept any name and stay C: nothing to store.
    }
    Some(if ctype_utf8() { "C.UTF-8\0" } else { "C\0" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model() {
        // Default: C.UTF-8 (musl).
        assert!(ctype_utf8());
        assert_eq!(mb_cur_max(), 4);
        assert_eq!(setlocale(LC_CTYPE, Some(b"C")), Some("C\0"));
        assert_eq!(mb_cur_max(), 1);
        assert_eq!(setlocale(LC_ALL, Some(b"en_US.UTF-8")), Some("C.UTF-8\0"));
        assert_eq!(mb_cur_max(), 4);
        assert_eq!(setlocale(LC_ALL, None), Some("C.UTF-8\0"));
        assert_eq!(setlocale(99, Some(b"C")), None);
        assert_eq!(setlocale(LC_ALL, Some(b"")), Some("C.UTF-8\0"));
    }
}
