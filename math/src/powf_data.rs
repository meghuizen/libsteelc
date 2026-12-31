//! Data for powf's log2 phase: port of musl src/math/powf_data.c +
//! powf_data.h (Copyright (c) 2017-2018, Arm Limited; MIT).
//!
//! `TOINT_INTRINSICS == 0`, so `POWF_SCALE_BITS == 0` and
//! `POWF_SCALE == 1.0`: the logc values and the polynomial are
//! unscaled (they equal log2f's table with a different polynomial).

/// `POWF_LOG2_TABLE_BITS` from musl powf_data.h
/// (`POWF_LOG2_POLY_ORDER` is 5).
pub(crate) const POWF_LOG2_TABLE_BITS: u32 = 4;

/// `POWF_SCALE_BITS`: 0 because `TOINT_INTRINSICS == 0`.
pub(crate) const POWF_SCALE_BITS: u32 = 0;

/// `POWF_SCALE`: `(double)(1 << POWF_SCALE_BITS)`.
pub(crate) const POWF_SCALE: f64 = 1.0;

/// musl `.tab`: (invc, logc * POWF_SCALE) per subinterval.
pub(crate) const TAB: [(f64, f64); 1 << POWF_LOG2_TABLE_BITS] = [
    (
        f64::from_bits(0x3ff661ec79f8f3be), // 0x1.661ec79f8f3bep+0
        f64::from_bits(0xbfdefec65b963019), // -0x1.efec65b963019p-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff571ed4aaf883d), // 0x1.571ed4aaf883dp+0
        f64::from_bits(0xbfdb0b6832d4fca4), // -0x1.b0b6832d4fca4p-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff49539f0f010b0), // 0x1.49539f0f010bp+0
        f64::from_bits(0xbfd7418b0a1fb77b), // -0x1.7418b0a1fb77bp-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff3c995b0b80385), // 0x1.3c995b0b80385p+0
        f64::from_bits(0xbfd39de91a6dcf7b), // -0x1.39de91a6dcf7bp-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff30d190c8864a5), // 0x1.30d190c8864a5p+0
        f64::from_bits(0xbfd01d9bf3f2b631), // -0x1.01d9bf3f2b631p-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff25e227b0b8ea0), // 0x1.25e227b0b8eap+0
        f64::from_bits(0xbfc97c1d1b3b7af0), // -0x1.97c1d1b3b7afp-3 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff1bb4a4a1a343f), // 0x1.1bb4a4a1a343fp+0
        f64::from_bits(0xbfc2f9e393af3c9f), // -0x1.2f9e393af3c9fp-3 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff12358f08ae5ba), // 0x1.12358f08ae5bap+0
        f64::from_bits(0xbfb960cbbf788d5c), // -0x1.960cbbf788d5cp-4 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff0953f419900a7), // 0x1.0953f419900a7p+0
        f64::from_bits(0xbfaa6f9db6475fce), // -0x1.a6f9db6475fcep-5 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3ff0000000000000), // 0x1p+0
        f64::from_bits(0x0000000000000000), // 0x0p+0 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3fee608cfd9a47ac), // 0x1.e608cfd9a47acp-1
        f64::from_bits(0x3fb338ca9f24f53d), // 0x1.338ca9f24f53dp-4 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3feca4b31f026aa0), // 0x1.ca4b31f026aap-1
        f64::from_bits(0x3fc476a9543891ba), // 0x1.476a9543891bap-3 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3feb2036576afce6), // 0x1.b2036576afce6p-1
        f64::from_bits(0x3fce840b4ac4e4d2), // 0x1.e840b4ac4e4d2p-3 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3fe9c2d163a1aa2d), // 0x1.9c2d163a1aa2dp-1
        f64::from_bits(0x3fd40645f0c6651c), // 0x1.40645f0c6651cp-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3fe886e6037841ed), // 0x1.886e6037841edp-1
        f64::from_bits(0x3fd88e9c2c1b9ff8), // 0x1.88e9c2c1b9ff8p-2 * POWF_SCALE
    ),
    (
        f64::from_bits(0x3fe767dcf5534862), // 0x1.767dcf5534862p-1
        f64::from_bits(0x3fdce0a44eb17bcc), // 0x1.ce0a44eb17bccp-2 * POWF_SCALE
    ),
];

/// musl `.poly` (times `POWF_SCALE`, which is 1).
pub(crate) const POLY: [f64; 5] = [
    f64::from_bits(0x3fd27616c9496e0b), // 0x1.27616c9496e0bp-2 * POWF_SCALE
    f64::from_bits(0xbfd71969a075c67a), // -0x1.71969a075c67ap-2 * POWF_SCALE
    f64::from_bits(0x3fdec70a6ca7badd), // 0x1.ec70a6ca7baddp-2 * POWF_SCALE
    f64::from_bits(0xbfe7154748bef6c8), // -0x1.7154748bef6c8p-1 * POWF_SCALE
    f64::from_bits(0x3ff71547652ab82b), // 0x1.71547652ab82bp0 * POWF_SCALE
];
