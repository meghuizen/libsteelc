//! Data for logf: port of musl src/math/logf_data.c + logf_data.h
//! (Copyright (c) 2017-2018, Arm Limited; MIT).

/// `LOGF_TABLE_BITS` from musl logf_data.h (`LOGF_POLY_ORDER` is 4).
pub(crate) const LOGF_TABLE_BITS: u32 = 4;

/// musl `.tab`: (invc, logc) per subinterval.
pub(crate) const TAB: [(f64, f64); 1 << LOGF_TABLE_BITS] = [
    (
        f64::from_bits(0x3ff661ec79f8f3be), // 0x1.661ec79f8f3bep+0
        f64::from_bits(0xbfd57bf7808caade), // -0x1.57bf7808caadep-2
    ),
    (
        f64::from_bits(0x3ff571ed4aaf883d), // 0x1.571ed4aaf883dp+0
        f64::from_bits(0xbfd2bef0a7c06ddb), // -0x1.2bef0a7c06ddbp-2
    ),
    (
        f64::from_bits(0x3ff49539f0f010b0), // 0x1.49539f0f010bp+0
        f64::from_bits(0xbfd01eae7f513a67), // -0x1.01eae7f513a67p-2
    ),
    (
        f64::from_bits(0x3ff3c995b0b80385), // 0x1.3c995b0b80385p+0
        f64::from_bits(0xbfcb31d8a68224e9), // -0x1.b31d8a68224e9p-3
    ),
    (
        f64::from_bits(0x3ff30d190c8864a5), // 0x1.30d190c8864a5p+0
        f64::from_bits(0xbfc6574f0ac07758), // -0x1.6574f0ac07758p-3
    ),
    (
        f64::from_bits(0x3ff25e227b0b8ea0), // 0x1.25e227b0b8eap+0
        f64::from_bits(0xbfc1aa2bc79c8100), // -0x1.1aa2bc79c81p-3
    ),
    (
        f64::from_bits(0x3ff1bb4a4a1a343f), // 0x1.1bb4a4a1a343fp+0
        f64::from_bits(0xbfba4e76ce8c0e5e), // -0x1.a4e76ce8c0e5ep-4
    ),
    (
        f64::from_bits(0x3ff12358f08ae5ba), // 0x1.12358f08ae5bap+0
        f64::from_bits(0xbfb1973c5a611ccc), // -0x1.1973c5a611cccp-4
    ),
    (
        f64::from_bits(0x3ff0953f419900a7), // 0x1.0953f419900a7p+0
        f64::from_bits(0xbfa252f438e10c1e), // -0x1.252f438e10c1ep-5
    ),
    (
        f64::from_bits(0x3ff0000000000000), // 0x1p+0
        f64::from_bits(0x0000000000000000), // 0x0p+0
    ),
    (
        f64::from_bits(0x3fee608cfd9a47ac), // 0x1.e608cfd9a47acp-1
        f64::from_bits(0x3faaa5aa5df25984), // 0x1.aa5aa5df25984p-5
    ),
    (
        f64::from_bits(0x3feca4b31f026aa0), // 0x1.ca4b31f026aap-1
        f64::from_bits(0x3fbc5e53aa362eb4), // 0x1.c5e53aa362eb4p-4
    ),
    (
        f64::from_bits(0x3feb2036576afce6), // 0x1.b2036576afce6p-1
        f64::from_bits(0x3fc526e57720db08), // 0x1.526e57720db08p-3
    ),
    (
        f64::from_bits(0x3fe9c2d163a1aa2d), // 0x1.9c2d163a1aa2dp-1
        f64::from_bits(0x3fcbc2860d224770), // 0x1.bc2860d22477p-3
    ),
    (
        f64::from_bits(0x3fe886e6037841ed), // 0x1.886e6037841edp-1
        f64::from_bits(0x3fd1058bc8a07ee1), // 0x1.1058bc8a07ee1p-2
    ),
    (
        f64::from_bits(0x3fe767dcf5534862), // 0x1.767dcf5534862p-1
        f64::from_bits(0x3fd4043057b6ee09), // 0x1.4043057b6ee09p-2
    ),
];

/// musl `.ln2`: 0x1.62e42fefa39efp-1.
pub(crate) const LN2: f64 = f64::from_bits(0x3fe62e42fefa39ef);

/// musl `.poly` (first-order coefficient is 1).
pub(crate) const POLY: [f64; 3] = [
    f64::from_bits(0xbfd00ea348b88334), // -0x1.00ea348b88334p-2
    f64::from_bits(0x3fd5575b0be00b6a), // 0x1.5575b0be00b6ap-2
    f64::from_bits(0xbfdffffef20a4123), // -0x1.ffffef20a4123p-2
];
