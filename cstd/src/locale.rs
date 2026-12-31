//! The locale model, frozen to musl's: the only locales are C and
//! C.UTF-8 (musl's builtins), with UTF-8 as the one multibyte encoding
//! and C.UTF-8 the DEFAULT at startup (musl made UTF-8 the default).
//! setlocale(LC_CTYPE, "C"/"POSIX") selects the byte-based C locale
//! (MB_CUR_MAX 1, bytes map to musl's U+DF80 code units); every other
//! name — "", "C.UTF-8", "en_US.UTF-8", anything — selects C.UTF-8,
//! exactly musl's behavior without loadable locale maps.
//!
//! locale_t is a pointer to one of two STATIC immutable tables below:
//! newlocale/duplocale never allocate, freelocale never frees, and a
//! locale_t can never dangle. There is no locale file parser, no gconv
//! loader, no LOCPATH — that attack surface does not exist
//! (docs/string-design.md, SECURITY.md).
//!
//! Documented deviation from musl: musl remembers arbitrary locale
//! NAMES (e.g. "en_US.UTF-8") for the sake of gettext message lookup,
//! allocating a name-holding map per name. We normalize every
//! non-builtin name to "C.UTF-8" — behavior is identical (musl finds no
//! translations either), only the string setlocale/nl_langinfo
//! (_NL_LOCALE_NAME) returns differs.

use core::sync::atomic::{AtomicBool, Ordering};

/// LC_* category numbers (musl ABI).
pub const LC_CTYPE: i32 = 0;
/// LC_NUMERIC (musl ABI).
pub const LC_NUMERIC: i32 = 1;
/// LC_TIME (musl ABI).
pub const LC_TIME: i32 = 2;
/// LC_COLLATE (musl ABI).
pub const LC_COLLATE: i32 = 3;
/// LC_MONETARY (musl ABI).
pub const LC_MONETARY: i32 = 4;
/// LC_MESSAGES (musl ABI).
pub const LC_MESSAGES: i32 = 5;
/// LC_ALL (musl ABI).
pub const LC_ALL: i32 = 6;

/// LC_GLOBAL_LOCALE ((locale_t)-1, musl ABI).
pub const LC_GLOBAL_LOCALE: usize = usize::MAX;

/// One immutable locale table (the pointee of locale_t). Only LC_CTYPE
/// ever differs between locales in this model (musl: cat[LC_CTYPE] is
/// NULL for C, &__c_dot_utf8 for C.UTF-8; all other cats are always C).
#[repr(C)]
pub struct Locale {
    /// Is this locale's LC_CTYPE UTF-8 (vs the byte-based C locale)?
    pub utf8: bool,
}

/// The C locale (musl's __c_locale).
pub static C_LOCALE: Locale = Locale { utf8: false };
/// The C.UTF-8 locale (musl's __c_dot_utf8_locale).
pub static C_UTF8_LOCALE: Locale = Locale { utf8: true };

/// A locale's static table by its one distinguishing bit.
pub fn by_utf8(utf8: bool) -> &'static Locale {
    if utf8 {
        &C_UTF8_LOCALE
    } else {
        &C_LOCALE
    }
}

/// The global locale's LC_CTYPE bit (set by setlocale; musl's
/// libc.global_locale.cat[LC_CTYPE]).
static CTYPE_UTF8: AtomicBool = AtomicBool::new(true);

/// Is the GLOBAL LC_CTYPE UTF-8 (vs byte-based C)? Callers that honor
/// uselocale(3) resolve the thread-local locale first (cabi::locale).
pub fn ctype_utf8() -> bool {
    CTYPE_UTF8.load(Ordering::Relaxed)
}

/// MB_CUR_MAX for a given LC_CTYPE bit (musl: UTF-8 ? 4 : 1).
pub fn mb_cur_max(utf8: bool) -> usize {
    if utf8 {
        4
    } else {
        1
    }
}

/// Is `name` the byte-based C locale? Everything else — including ""
/// after env resolution fell through — is C.UTF-8 (musl's builtin rule;
/// non-builtin names normalize to C.UTF-8, see module docs).
fn bytewise(name: &[u8]) -> bool {
    name == b"C" || name == b"POSIX"
}

/// Resolve a "" locale name through the environment, musl's order:
/// LC_ALL, then the category's own variable, then LANG; empty values
/// fall through; everything unset means "C.UTF-8".
pub fn resolve_default<'a>(category: i32, getenv: impl Fn(&[u8]) -> Option<&'a [u8]>) -> &'a [u8] {
    const ENVVARS: [&[u8]; 6] = [
        b"LC_CTYPE",
        b"LC_NUMERIC",
        b"LC_TIME",
        b"LC_COLLATE",
        b"LC_MONETARY",
        b"LC_MESSAGES",
    ];
    let cat_var: &[u8] = ENVVARS[category.clamp(0, 5) as usize];
    for var in [b"LC_ALL" as &[u8], cat_var, b"LANG"] {
        if let Some(v) = getenv(var) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    b"C.UTF-8"
}

/// setlocale(3) core. `name = None` is the query form; a Some name must
/// already have "" resolved via [`resolve_default`] (cabi does that),
/// except inside an LC_ALL composite where an empty part means the
/// default C.UTF-8. Returns the static name of the now-active locale
/// (for LC_ALL: musl's ';'-serialized composite when categories
/// differ), or None for an invalid category.
pub fn setlocale(category: i32, name: Option<&[u8]>) -> Option<&'static str> {
    if !(0..=LC_ALL).contains(&category) {
        return None;
    }
    if let Some(n) = name {
        if category == LC_ALL && n.contains(&b';') {
            // musl's serialized composite: one part per category.
            let mut cat = 0i32;
            for part in n.split(|&b| b == b';') {
                if cat == LC_CTYPE {
                    CTYPE_UTF8.store(!bytewise(part), Ordering::Relaxed);
                }
                cat += 1;
                if cat > LC_MESSAGES {
                    break;
                }
            }
        } else if category == LC_CTYPE || category == LC_ALL {
            CTYPE_UTF8.store(!bytewise(n), Ordering::Relaxed);
        }
        // Other categories accept any name and stay C: nothing to store.
    }
    // musl serializes LC_ALL as name;name;... and collapses to the
    // single name only when all six categories match. In this model the
    // non-CTYPE categories are always "C", so there are exactly two
    // possible answers per category.
    Some(match (category, ctype_utf8()) {
        (LC_ALL, true) => "C.UTF-8;C;C;C;C;C\0",
        (LC_CTYPE, true) => "C.UTF-8\0",
        _ => "C\0",
    })
}

/// newlocale(3) core: compose a locale from `mask`ed categories of
/// `name` over the unmasked categories of `base` (None = the default
/// locale, whose CTYPE bit the caller resolved from the environment,
/// musl's __get_locale(i, "")). Never fails and never allocates: the
/// result is one of the two statics.
pub fn newlocale(
    mask: i32,
    name: &[u8],
    base: Option<&Locale>,
    default_utf8: bool,
) -> &'static Locale {
    let utf8 = if mask & (1 << LC_CTYPE) != 0 {
        !bytewise(name)
    } else {
        match base {
            Some(b) => b.utf8,
            None => default_utf8,
        }
    };
    by_utf8(utf8)
}

// --- nl_langinfo (musl src/locale/langinfo.c, ported verbatim) ---

/// musl's c_time table: NUL-separated items indexed by the low 16 bits
/// of the LC_TIME nl_item values (ABDAY_1 .. 0x31).
static C_TIME: &[u8] = b"Sun\0Mon\0Tue\0Wed\0Thu\0Fri\0Sat\0\
Sunday\0Monday\0Tuesday\0Wednesday\0Thursday\0Friday\0Saturday\0\
Jan\0Feb\0Mar\0Apr\0May\0Jun\0Jul\0Aug\0Sep\0Oct\0Nov\0Dec\0\
January\0February\0March\0April\0May\0June\0July\0August\0\
September\0October\0November\0December\0\
AM\0PM\0\
%a %b %e %T %Y\0\
%m/%d/%y\0\
%H:%M:%S\0\
%I:%M:%S %p\0\
\0\
\0\
%m/%d/%y\0\
0123456789\0\
%a %b %e %T %Y\0\
%H:%M:%S\0";

/// musl's c_messages table (YESEXPR, NOEXPR, YESSTR, NOSTR).
static C_MESSAGES: &[u8] = b"^[yY]\0^[nN]\0yes\0no\0";
/// musl's c_numeric table (RADIXCHAR, THOUSEP).
static C_NUMERIC: &[u8] = b".\0\0";

/// CODESET's nl_item value (musl langinfo.h).
pub const CODESET: i32 = 14;

/// nl_langinfo_l(3) core: always a NUL-terminated static. `utf8` is the
/// queried locale's LC_CTYPE bit.
pub fn nl_langinfo(item: i32, utf8: bool) -> &'static [u8] {
    let cat = item >> 16;
    let idx = (item & 65535) as usize;

    if item == CODESET {
        return if utf8 { b"UTF-8\0" } else { b"ASCII\0" };
    }
    // _NL_LOCALE_NAME extension.
    if idx == 65535 && cat < LC_ALL {
        return if cat == LC_CTYPE && utf8 {
            b"C.UTF-8\0"
        } else {
            b"C\0"
        };
    }
    let table: &[u8] = match cat {
        _ if cat == LC_NUMERIC => {
            if idx > 1 {
                return b"\0";
            }
            C_NUMERIC
        }
        _ if cat == LC_TIME => {
            if idx > 0x31 {
                return b"\0";
            }
            C_TIME
        }
        _ if cat == LC_MONETARY => {
            // Only CRNCYSTR's slot (idx 0 is ""); musl returns "" above.
            return b"\0";
        }
        _ if cat == LC_MESSAGES => {
            if idx > 3 {
                return b"\0";
            }
            C_MESSAGES
        }
        _ => return b"\0",
    };
    // musl's walk: skip `idx` NUL-terminated items.
    let mut at = 0usize;
    for _ in 0..idx {
        while table[at] != 0 {
            at += 1;
        }
        at += 1;
    }
    &table[at..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: &'static [u8]) -> &'static str {
        core::str::from_utf8(&b[..b.iter().position(|&c| c == 0).unwrap()]).unwrap()
    }

    #[test]
    fn model() {
        // Default: C.UTF-8 (musl).
        assert!(ctype_utf8());
        assert_eq!(mb_cur_max(true), 4);
        assert_eq!(setlocale(LC_CTYPE, Some(b"C")), Some("C\0"));
        assert!(!ctype_utf8());
        assert_eq!(mb_cur_max(ctype_utf8()), 1);
        assert_eq!(setlocale(LC_ALL, None), Some("C\0"));
        // Any non-builtin name is C.UTF-8 (en_US.UTF-8 behaves as musl).
        assert_eq!(
            setlocale(LC_ALL, Some(b"en_US.UTF-8")),
            Some("C.UTF-8;C;C;C;C;C\0")
        );
        assert!(ctype_utf8());
        assert_eq!(setlocale(LC_CTYPE, None), Some("C.UTF-8\0"));
        assert_eq!(setlocale(LC_NUMERIC, None), Some("C\0"));
        assert_eq!(setlocale(99, Some(b"C")), None);
        assert_eq!(setlocale(-1, None), None);
        // Composite round-trip: the serialized form deserializes.
        assert_eq!(
            setlocale(LC_ALL, Some(b"C.UTF-8;C;C;C;C;C")),
            Some("C.UTF-8;C;C;C;C;C\0")
        );
        assert_eq!(setlocale(LC_ALL, Some(b"C;C;C;C;C;C")), Some("C\0"));
        assert_eq!(
            setlocale(LC_ALL, Some(b"C.UTF-8")),
            Some("C.UTF-8;C;C;C;C;C\0")
        );
    }

    #[test]
    fn newlocale_statics() {
        let c = newlocale(1 << LC_CTYPE, b"C", None, true);
        assert!(core::ptr::eq(c, &C_LOCALE));
        let u = newlocale(1 << LC_CTYPE, b"", Some(c), true);
        assert!(core::ptr::eq(u, &C_UTF8_LOCALE));
        // Unmasked CTYPE inherits the base.
        let inh = newlocale(1 << LC_NUMERIC, b"C", Some(&C_UTF8_LOCALE), false);
        assert!(core::ptr::eq(inh, &C_UTF8_LOCALE));
        // NULL base = default locale.
        let def = newlocale(0, b"", None, true);
        assert!(core::ptr::eq(def, &C_UTF8_LOCALE));
    }

    #[test]
    fn resolve_default_order() {
        let env = |pairs: &'static [(&'static [u8], &'static [u8])]| {
            move |k: &[u8]| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| *v)
        };
        assert_eq!(
            resolve_default(LC_CTYPE, env(&[(b"LC_ALL", b"C"), (b"LANG", b"x")])),
            b"C"
        );
        assert_eq!(
            resolve_default(LC_CTYPE, env(&[(b"LC_CTYPE", b"C"), (b"LANG", b"x")])),
            b"C"
        );
        assert_eq!(
            resolve_default(LC_TIME, env(&[(b"LANG", b"nl_NL")])),
            b"nl_NL"
        );
        assert_eq!(
            resolve_default(LC_TIME, env(&[(b"LC_ALL", b"")])),
            b"C.UTF-8"
        );
    }

    #[test]
    fn langinfo_musl_values() {
        // The musl value set (vendor/musl/src/locale/langinfo.c).
        assert_eq!(s(nl_langinfo(CODESET, true)), "UTF-8");
        assert_eq!(s(nl_langinfo(CODESET, false)), "ASCII");
        assert_eq!(s(nl_langinfo(0x20000, true)), "Sun"); // ABDAY_1
        assert_eq!(s(nl_langinfo(0x20006, true)), "Sat"); // ABDAY_7
        assert_eq!(s(nl_langinfo(0x20007, true)), "Sunday"); // DAY_1
        assert_eq!(s(nl_langinfo(0x2000D, true)), "Saturday"); // DAY_7
        assert_eq!(s(nl_langinfo(0x2000E, true)), "Jan"); // ABMON_1
        assert_eq!(s(nl_langinfo(0x20019, true)), "Dec"); // ABMON_12
        assert_eq!(s(nl_langinfo(0x2001A, true)), "January"); // MON_1
        assert_eq!(s(nl_langinfo(0x20025, true)), "December"); // MON_12
        assert_eq!(s(nl_langinfo(0x20026, true)), "AM");
        assert_eq!(s(nl_langinfo(0x20027, true)), "PM");
        assert_eq!(s(nl_langinfo(0x20028, true)), "%a %b %e %T %Y"); // D_T_FMT
        assert_eq!(s(nl_langinfo(0x20029, true)), "%m/%d/%y"); // D_FMT
        assert_eq!(s(nl_langinfo(0x2002A, true)), "%H:%M:%S"); // T_FMT
        assert_eq!(s(nl_langinfo(0x2002B, true)), "%I:%M:%S %p"); // T_FMT_AMPM
        assert_eq!(s(nl_langinfo(0x2002C, true)), ""); // ERA
        assert_eq!(s(nl_langinfo(0x2002F, true)), "0123456789"); // ALT_DIGITS
        assert_eq!(s(nl_langinfo(0x20030, true)), "%a %b %e %T %Y"); // ERA_D_T_FMT
        assert_eq!(s(nl_langinfo(0x20031, true)), "%H:%M:%S"); // ERA_T_FMT
        assert_eq!(s(nl_langinfo(0x20032, true)), ""); // past the table
        assert_eq!(s(nl_langinfo(0x10000, true)), "."); // RADIXCHAR
        assert_eq!(s(nl_langinfo(0x10001, true)), ""); // THOUSEP
        assert_eq!(s(nl_langinfo(0x4000F, true)), ""); // CRNCYSTR
        assert_eq!(s(nl_langinfo(0x50000, true)), "^[yY]"); // YESEXPR
        assert_eq!(s(nl_langinfo(0x50001, true)), "^[nN]"); // NOEXPR
        assert_eq!(s(nl_langinfo(0x50002, true)), "yes"); // YESSTR
        assert_eq!(s(nl_langinfo(0x50003, true)), "no"); // NOSTR
                                                         // _NL_LOCALE_NAME extension.
        assert_eq!(s(nl_langinfo(0xffff, true)), "C.UTF-8");
        assert_eq!(s(nl_langinfo(0xffff, false)), "C");
        assert_eq!(s(nl_langinfo(0x1ffff, true)), "C");
        // Unknown categories are "".
        assert_eq!(s(nl_langinfo(0x70000, true)), "");
    }
}
