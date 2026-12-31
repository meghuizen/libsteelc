//! ctype.h surface: delegation to steelc_cstd::ctype (musl's
//! locale-independent model).

use steelc_cstd::ctype as ct;

macro_rules! pred {
    ($($name:ident => $f:ident;)*) => {$(
        /// ctype.h predicate (C int domain: EOF and 0..=255).
        #[no_mangle]
        pub extern "C" fn $name(c: i32) -> i32 {
            ct::$f(c) as i32
        }
    )*};
}

pred! {
    steelc_isalnum => isalnum;
    steelc_isalpha => isalpha;
    steelc_isblank => isblank;
    steelc_iscntrl => iscntrl;
    steelc_isdigit => isdigit;
    steelc_isgraph => isgraph;
    steelc_islower => islower;
    steelc_isprint => isprint;
    steelc_ispunct => ispunct;
    steelc_isspace => isspace;
    steelc_isupper => isupper;
    steelc_isxdigit => isxdigit;
}

/// tolower(3).
#[no_mangle]
pub extern "C" fn steelc_tolower(c: i32) -> i32 {
    ct::tolower(c)
}

/// toupper(3).
#[no_mangle]
pub extern "C" fn steelc_toupper(c: i32) -> i32 {
    ct::toupper(c)
}
