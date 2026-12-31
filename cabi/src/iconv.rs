//! iconv.h surface: delegation onto steelc-cstd::iconv (the always-
//! built Unicode set; unknown/legacy charsets fail iconv_open with
//! EINVAL — SECURITY.md, CVE-2025-26519).
//!
//! Descriptor encoding (musl's model): a stateless conversion packs
//! into the iconv_t value itself (bit 0 set); a conversion whose source
//! detects a BOM needs mutable state and lives on the heap (bit 0
//! clear), freed by iconv_close.

use crate::errno::err;
use steelc_cstd::iconv::{lookup, Conv, Enc, Stop};

const ICONV_FAIL: usize = usize::MAX;

/// Packed stateless descriptor: bit0=1, from in bits 1..6, to in bits
/// 6..11, //IGNORE in bit 11.
fn pack(from: Enc, to: Enc, ignore: bool) -> usize {
    1 | (from as usize) << 1 | (to as usize) << 6 | (usize::from(ignore)) << 11
}

fn enc_from_bits(b: usize) -> Enc {
    // The inverse of `as usize` on the fieldless enum.
    const ALL: [Enc; 13] = [
        Enc::Utf8,
        Enc::Ascii,
        Enc::Latin1,
        Enc::WcharT,
        Enc::Utf16Be,
        Enc::Utf16Le,
        Enc::Utf32Be,
        Enc::Utf32Le,
        Enc::Ucs2Be,
        Enc::Ucs2Le,
        Enc::Utf16Bom,
        Enc::Utf32Bom,
        Enc::Ucs2Bom,
    ];
    ALL[(b & 31).min(12)]
}

/// iconv_open(3): EINVAL for every charset outside the always-built
/// Unicode set (no legacy tables; TODO phase 2 `iconv-legacy`).
///
/// # Safety
/// `to` and `from` are NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_iconv_open(to: *const u8, from: *const u8) -> usize {
    // SAFETY: caller contract.
    let (tn, fn_) = unsafe {
        (
            core::slice::from_raw_parts(to, crate::string::steelc_strlen(to)),
            core::slice::from_raw_parts(from, crate::string::steelc_strlen(from)),
        )
    };
    let (Some(t), Some(f)) = (lookup(tn), lookup(fn_)) else {
        steelc_rt::errno::set(err::EINVAL);
        return ICONV_FAIL;
    };
    if !f.enc.stateful() {
        return pack(f.enc, t.enc, t.ignore);
    }
    // BOM-detecting source: the descriptor carries state on the heap.
    let p = steelc_alloc::malloc(core::mem::size_of::<Conv>()).cast::<Conv>();
    if p.is_null() {
        steelc_rt::errno::set(err::ENOMEM);
        return ICONV_FAIL;
    }
    // SAFETY: fresh allocation of Conv's size.
    unsafe {
        p.write(Conv {
            from: f.enc,
            to: t.enc,
            ignore: t.ignore,
            state: None,
        });
    }
    p as usize
}

/// iconv(3): musl semantics — returns the non-reversible conversion
/// count, or (size_t)-1 with EILSEQ/EINVAL/E2BIG; all four pointers are
/// advanced past whatever was converted.
///
/// # Safety
/// C contract of iconv: `cd` came from iconv_open; the pointer/size
/// pairs describe readable input and writable output when non-NULL.
#[no_mangle]
pub unsafe extern "C" fn steelc_iconv(
    cd: usize,
    in_: *mut *mut u8,
    inb: *mut usize,
    out: *mut *mut u8,
    outb: *mut usize,
) -> usize {
    let mut packed_conv;
    let conv: &mut Conv = if cd & 1 != 0 {
        packed_conv = Conv {
            from: enc_from_bits(cd >> 1),
            to: enc_from_bits(cd >> 6),
            ignore: cd >> 11 & 1 != 0,
            state: None,
        };
        &mut packed_conv
    } else {
        // SAFETY: caller contract — an even cd is the heap descriptor
        // iconv_open created.
        unsafe { &mut *(cd as *mut Conv) }
    };

    // SAFETY: caller contract (NULL checks below guard every deref).
    unsafe {
        if in_.is_null() || (*in_).is_null() || inb.is_null() || *inb == 0 {
            // Reset to the initial shift state (POSIX).
            conv.state = None;
            return 0;
        }
        let src = core::slice::from_raw_parts(*in_ as *const u8, *inb);
        let dst = if out.is_null() || (*out).is_null() || outb.is_null() {
            &mut [][..]
        } else {
            core::slice::from_raw_parts_mut(*out, *outb)
        };
        let r = steelc_cstd::iconv::run(conv, src, dst);
        *in_ = (*in_).add(r.consumed);
        *inb -= r.consumed;
        if !out.is_null() && !(*out).is_null() {
            *out = (*out).add(r.produced);
            *outb -= r.produced;
        }
        match r.stop {
            None => r.nonrev,
            Some(stop) => {
                steelc_rt::errno::set(match stop {
                    Stop::Ilseq => err::EILSEQ,
                    Stop::Starved => err::EINVAL,
                    Stop::TooBig => err::E2BIG,
                });
                ICONV_FAIL
            }
        }
    }
}

/// iconv_close(3): frees the heap state of a BOM-detecting descriptor.
///
/// # Safety
/// `cd` came from iconv_open and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn steelc_iconv_close(cd: usize) -> i32 {
    if cd & 1 == 0 && cd != 0 {
        steelc_alloc::free(cd as *mut u8);
    }
    0
}
