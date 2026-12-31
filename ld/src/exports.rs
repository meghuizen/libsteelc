//! The main program's export surface.
//!
//! A take-charge static-PIE binary has no dynsym, so loaded objects
//! cannot resolve `malloc` and friends against it the normal way.
//! Instead cabi — the layer where every exported symbol is in scope —
//! generates static tables mapping the REAL musl names (the data in
//! abi/src/symbols.rs is the audited inventory of those names) to
//! linker-resolved addresses, and passes them into every dlopen/dlsym
//! call. The tables ARE the main program's dynsym for this loader; they
//! live in RELRO-protected statics of the binary.

/// The address of one export.
#[derive(Clone, Copy)]
pub enum ExportAddr {
    /// A function (asm thunk or extern fn) address.
    Fn(unsafe extern "C" fn()),
    /// A data object address.
    Data(*const core::ffi::c_void),
}

impl ExportAddr {
    /// The raw address.
    pub fn addr(self) -> usize {
        match self {
            ExportAddr::Fn(f) => f as usize,
            ExportAddr::Data(p) => p as usize,
        }
    }
}

/// One exported symbol of the main program.
#[derive(Clone, Copy)]
pub struct Export {
    /// Symbol name (no NUL).
    pub name: &'static str,
    /// Its address.
    pub addr: ExportAddr,
}

/// A table of exports. `Sync` is sound: the addresses are code and data
/// of the process image, immutable for the process lifetime.
pub struct ExportTable(pub &'static [Export]);

// SAFETY: see the type docs — the raw pointers are process-image
// addresses, never written through, valid for the process lifetime.
unsafe impl Sync for ExportTable {}

/// The export surface handed to the loader: a set of tables.
pub type MainExports<'a> = &'a [&'a ExportTable];

/// Look `name` up across `tables` (linear scan; dlopen-time only —
/// TODO phase 2: sort the generated tables and binary-search).
pub fn lookup(tables: MainExports<'_>, name: &[u8]) -> Option<usize> {
    for t in tables {
        for e in t.0 {
            if e.name.as_bytes() == name {
                return Some(e.addr.addr());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn f1() {}
    static DATUM: u64 = 7;

    #[test]
    fn lookup_finds_fn_and_data() {
        static T: ExportTable = ExportTable(&[
            Export {
                name: "alpha",
                addr: ExportAddr::Fn(f1),
            },
            Export {
                name: "beta",
                addr: ExportAddr::Data(&raw const DATUM as *const core::ffi::c_void),
            },
        ]);
        let tabs: &[&ExportTable] = &[&T];
        assert_eq!(lookup(tabs, b"alpha"), Some(f1 as *const () as usize));
        assert_eq!(lookup(tabs, b"beta"), Some(&raw const DATUM as usize));
        assert_eq!(lookup(tabs, b"gamma"), None);
    }
}
