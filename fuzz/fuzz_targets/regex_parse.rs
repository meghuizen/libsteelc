#![no_main]
use libfuzzer_sys::fuzz_target;
use steelc_regex::Regex;

fuzz_target!(|data: &[u8]| {
    // byte 0 = cflags, byte 1 = eflags, then pattern \0 input.
    if data.len() < 2 {
        return;
    }
    let cflags = (data[0] & 0x0f) as i32;
    let eflags = (data[1] & 0x03) as i32;
    let rest = &data[2..];
    let Some(nul) = rest.iter().position(|&b| b == 0) else {
        return;
    };
    let (pat, input) = (&rest[..nul], &rest[nul + 1..]);
    let Ok(re) = Regex::compile(pat, cflags) else {
        return; // error codes are fine; panics are not
    };
    let mut out = vec![(-1i64, -1i64); re.nsub() + 1];
    let _ = re.exec(input, eflags, &mut out);
    // Reported offsets must be sane.
    for &(s, e) in &out {
        if s >= 0 {
            assert!(e >= s && e as usize <= input.len());
        }
    }
});
