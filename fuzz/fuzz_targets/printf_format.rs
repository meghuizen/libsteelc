#![no_main]
use libfuzzer_sys::fuzz_target;

// TODO: wire up once the parser exists; the target exists from day one so the
// corpus and CI wiring are in place (regressions on known crashes are free).
fuzz_target!(|data: &[u8]| {
    let _ = data;
});
