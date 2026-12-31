//! Data for log2: port of musl src/math/log2_data.c + log2_data.h
//! (LOG2_TABLE_BITS = 6, LOG2_POLY_ORDER = 7, LOG2_POLY1_ORDER = 11).
//! tab2 (the `!__FP_FAST_FMA` path) is included: we port the
//! non-fma code.

/// `1 << LOG2_TABLE_BITS`.
pub(crate) const LOG2_TABLE_BITS: u32 = 6;

/// musl `__log2_data.invln2hi`: 1/ln2 high part.
pub(crate) const INVLN2HI: f64 = f64::from_bits(0x3ff7154765200000); // 0x1.7154765200000p+0
/// musl `__log2_data.invln2lo`: 1/ln2 low part.
pub(crate) const INVLN2LO: f64 = f64::from_bits(0x3de705fc2eefa200); // 0x1.705fc2eefa200p-33

/// musl `__log2_data.poly1` (B in log2.c).
pub(crate) const POLY1: [f64; 10] = [
    // relative error: 0x1.2fad8188p-63
    // in -0x1.5b51p-5 0x1.6ab2p-5
    f64::from_bits(0xbfe71547652b82fe), // -0x1.71547652b82fep-1
    f64::from_bits(0x3fdec709dc3a03f7), // 0x1.ec709dc3a03f7p-2
    f64::from_bits(0xbfd71547652b7c3f), // -0x1.71547652b7c3fp-2
    f64::from_bits(0x3fd2776c50f05be4), // 0x1.2776c50f05be4p-2
    f64::from_bits(0xbfcec709dd768fe5), // -0x1.ec709dd768fe5p-3
    f64::from_bits(0x3fca61761ec4e736), // 0x1.a61761ec4e736p-3
    f64::from_bits(0xbfc7153fbc64a79b), // -0x1.7153fbc64a79bp-3
    f64::from_bits(0x3fc484d154f01b4a), // 0x1.484d154f01b4ap-3
    f64::from_bits(0xbfc289e4a72c383c), // -0x1.289e4a72c383cp-3
    f64::from_bits(0x3fc0b32f285aee66), // 0x1.0b32f285aee66p-3
];

/// musl `__log2_data.poly` (A in log2.c).
pub(crate) const POLY: [f64; 6] = [
    // relative error: 0x1.a72c2bf8p-58
    // abs error: 0x1.67a552c8p-66
    // in -0x1.f45p-8 0x1.f45p-8
    f64::from_bits(0xbfe71547652b8339), // -0x1.71547652b8339p-1
    f64::from_bits(0x3fdec709dc3a04be), // 0x1.ec709dc3a04bep-2
    f64::from_bits(0xbfd7154764702ffb), // -0x1.7154764702ffbp-2
    f64::from_bits(0x3fd2776c50034c48), // 0x1.2776c50034c48p-2
    f64::from_bits(0xbfcec7b328ea92bc), // -0x1.ec7b328ea92bcp-3
    f64::from_bits(0x3fca6225e117f92e), // 0x1.a6225e117f92ep-3
];

/// One `__log2_data.tab` entry: c is near the center of the ith
/// subinterval of \[0x1.6p-1, 0x1.6p0).
pub(crate) struct Log2Tab {
    /// 1/c.
    pub invc: f64,
    /// (double)log2(c).
    pub logc: f64,
}

/// One `__log2_data.tab2` entry (non-fma path): c split exactly.
// fma arches do not read tab2 (musl #if !__FP_FAST_FMA)
#[allow(dead_code)]
pub(crate) struct Log2Tab2 {
    /// (double)c.
    pub chi: f64,
    /// (double)(c - (double)c).
    pub clo: f64,
}

/// musl `__log2_data.tab`.
pub(crate) const TAB: [Log2Tab; 64] = [
    Log2Tab {
        invc: f64::from_bits(0x3ff724286bb1acf8),
        logc: f64::from_bits(0xbfe1095feecdb000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff6e1f766d2cca1),
        logc: f64::from_bits(0xbfe08494bd76d000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff6a13d0e30d48a),
        logc: f64::from_bits(0xbfe00143aee8f800),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff661ec32d06c85),
        logc: f64::from_bits(0xbfdefec5360b4000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff623fa951198f8),
        logc: f64::from_bits(0xbfddfdd91ab7e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff5e75ba4cf026c),
        logc: f64::from_bits(0xbfdcffae0cc79000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff5ac055a214fb8),
        logc: f64::from_bits(0xbfdc043811fda000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff571ed0f166e1e),
        logc: f64::from_bits(0xbfdb0b67323ae000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff53909590bf835),
        logc: f64::from_bits(0xbfda152f5a2db000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff5014fed61addd),
        logc: f64::from_bits(0xbfd9217f5af86000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff4cab88e487bd0),
        logc: f64::from_bits(0xbfd8304db0719000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff49539b4334fee),
        logc: f64::from_bits(0xbfd74189f9a9e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff460cbdfafd569),
        logc: f64::from_bits(0xbfd6552bb5199000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff42d664ee4b953),
        logc: f64::from_bits(0xbfd56b23a29b1000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff3fb01111dd8a6),
        logc: f64::from_bits(0xbfd483650f5fa000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff3c995b70c5836),
        logc: f64::from_bits(0xbfd39de937f6a000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff3991c4ab6fd4a),
        logc: f64::from_bits(0xbfd2baa1538d6000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff3698e0ce099b5),
        logc: f64::from_bits(0xbfd1d98340ca4000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff33ae48213e7b2),
        logc: f64::from_bits(0xbfd0fa853a40e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff30d191985bdb1),
        logc: f64::from_bits(0xbfd01d9c32e73000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff2e025cab271d7),
        logc: f64::from_bits(0xbfce857da2fa6000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff2b404cf13cd82),
        logc: f64::from_bits(0xbfccd3c8633d8000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff288b02c7ccb50),
        logc: f64::from_bits(0xbfcb26034c14a000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff25e2263944de5),
        logc: f64::from_bits(0xbfc97c1c2f4fe000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff234563d8615b1),
        logc: f64::from_bits(0xbfc7d6023f800000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff20b46e33eaf38),
        logc: f64::from_bits(0xbfc633a71a05e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff1e2eefdcda3dd),
        logc: f64::from_bits(0xbfc494f5e9570000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff1bb4a580b3930),
        logc: f64::from_bits(0xbfc2f9e424e0a000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff19453847f2200),
        logc: f64::from_bits(0xbfc162595afdc000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff16e06c0d5d73c),
        logc: f64::from_bits(0xbfbf9c9a75bd8000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff1485f47b7e4c2),
        logc: f64::from_bits(0xbfbc7b575bf9c000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff12358ad0085d1),
        logc: f64::from_bits(0xbfb960c60ff48000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff0fef00f532227),
        logc: f64::from_bits(0xbfb64ce247b60000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff0db2077d03a8f),
        logc: f64::from_bits(0xbfb33f78b2014000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff0b7e6d65980d9),
        logc: f64::from_bits(0xbfb0387d1a42c000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff0953efe7b408d),
        logc: f64::from_bits(0xbfaa6f9208b50000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff07325cac53b83),
        logc: f64::from_bits(0xbfa47a954f770000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff05197e40d1b5c),
        logc: f64::from_bits(0xbf9d23a8c50c0000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff03091c1208ea2),
        logc: f64::from_bits(0xbf916a2629780000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3ff0101025b37e21),
        logc: f64::from_bits(0xbf7720f8d8e80000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fefc07ef9caa76b),
        logc: f64::from_bits(0x3f86fe53b1500000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fef4465d3f6f184),
        logc: f64::from_bits(0x3fa11ccce10f8000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3feecc079f84107f),
        logc: f64::from_bits(0x3fac4dfc8c8b8000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fee573a99975ae8),
        logc: f64::from_bits(0x3fb3aa321e574000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fede5d6f0bd3de6),
        logc: f64::from_bits(0x3fb918a0d08b8000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fed77b681ff38b3),
        logc: f64::from_bits(0x3fbe72e9da044000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fed0cb5724de943),
        logc: f64::from_bits(0x3fc1dcd2507f6000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3feca4b2dc0e7563),
        logc: f64::from_bits(0x3fc476ab03dea000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fec3f8ee8d6cb51),
        logc: f64::from_bits(0x3fc7074377e22000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3febdd2b4f020c4c),
        logc: f64::from_bits(0x3fc98ede8ba94000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3feb7d6c006015ca),
        logc: f64::from_bits(0x3fcc0db86ad2e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3feb20366e2e338f),
        logc: f64::from_bits(0x3fce840aafcee000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3feac57026295039),
        logc: f64::from_bits(0x3fd0790ab4678000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fea6d01bc2731dd),
        logc: f64::from_bits(0x3fd1ac056801c000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fea16d3bc3ff18b),
        logc: f64::from_bits(0x3fd2db11d4fee000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe9c2d14967fead),
        logc: f64::from_bits(0x3fd406464ec58000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe970e4f47c9902),
        logc: f64::from_bits(0x3fd52dbe093af000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe920fb3982bcf2),
        logc: f64::from_bits(0x3fd651902050d000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe8d30187f759f1),
        logc: f64::from_bits(0x3fd771d2cdeaf000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe886e5ebb9f66d),
        logc: f64::from_bits(0x3fd88e9c857d9000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe83c97b658b994),
        logc: f64::from_bits(0x3fd9a80155e16000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe7f405ffc61022),
        logc: f64::from_bits(0x3fdabe186ed3d000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe7ad22181415ca),
        logc: f64::from_bits(0x3fdbd0f2aea0e000),
    },
    Log2Tab {
        invc: f64::from_bits(0x3fe767dcf99eff8c),
        logc: f64::from_bits(0x3fdce0a43dbf4000),
    },
];

/// musl `__log2_data.tab2`.
// fma arches do not read tab2 (musl #if !__FP_FAST_FMA)
#[allow(dead_code)]
pub(crate) const TAB2: [Log2Tab2; 64] = [
    Log2Tab2 {
        chi: f64::from_bits(0x3fe6200012b90a8e),
        clo: f64::from_bits(0x3c8904ab0644b605),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe66000045734a6),
        clo: f64::from_bits(0x3c61ff9bea62f7a9),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe69fffc325f2c5),
        clo: f64::from_bits(0x3c827ecfcb3c90ba),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe6e00038b95a04),
        clo: f64::from_bits(0x3c88ff8856739326),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe71fffe09994e3),
        clo: f64::from_bits(0x3c8afd40275f82b1),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe7600015590e10),
        clo: f64::from_bits(0xbc72fd75b4238341),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe7a00012655bd5),
        clo: f64::from_bits(0x3c7808e67c242b76),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe7e0003259e9a6),
        clo: f64::from_bits(0xbc6208e426f622b7),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe81fffedb4b2d2),
        clo: f64::from_bits(0xbc8402461ea5c92f),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe860002dfafcc3),
        clo: f64::from_bits(0x3c6df7f4a2f29a1f),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe89ffff78c6b50),
        clo: f64::from_bits(0xbc8e0453094995fd),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe8e00039671566),
        clo: f64::from_bits(0xbc8a04f3bec77b45),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe91fffe2bf1745),
        clo: f64::from_bits(0xbc77fa34400e203c),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe95fffcc5c9fd1),
        clo: f64::from_bits(0xbc76ff8005a0695d),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe9a0003bba4767),
        clo: f64::from_bits(0x3c70f8c4c4ec7e03),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fe9dfffe7b92da5),
        clo: f64::from_bits(0x3c8e7fd9478c4602),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fea1fffd72efdaf),
        clo: f64::from_bits(0xbc6a0c554dcdae7e),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fea5fffde04ff95),
        clo: f64::from_bits(0x3c867da98ce9b26b),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fea9fffca5e8d2b),
        clo: f64::from_bits(0xbc8284c9b54c13de),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feadfffddad03ea),
        clo: f64::from_bits(0x3c5812c8ea602e3c),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feb1ffff10d3d4d),
        clo: f64::from_bits(0xbc8efaddad27789c),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feb5fffce21165a),
        clo: f64::from_bits(0x3c53cb1719c61237),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feb9fffd950e674),
        clo: f64::from_bits(0x3c73f7d94194ce00),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3febe000139ca8af),
        clo: f64::from_bits(0x3c750ac4215d9bc0),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fec20005b46df99),
        clo: f64::from_bits(0x3c6beea653e9c1c9),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fec600040b9f7ae),
        clo: f64::from_bits(0xbc7c079f274a70d6),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feca0006255fd8a),
        clo: f64::from_bits(0xbc7a0b4076e84c1f),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fecdfffd94c095d),
        clo: f64::from_bits(0x3c88f933f99ab5d7),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fed1ffff975d6cf),
        clo: f64::from_bits(0xbc582c08665fe1be),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fed5fffa2561c93),
        clo: f64::from_bits(0xbc7b04289bd295f3),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fed9fff9d228b0c),
        clo: f64::from_bits(0x3c870251340fa236),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fede00065bc7e16),
        clo: f64::from_bits(0xbc75011e16a4d80c),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fee200002f64791),
        clo: f64::from_bits(0x3c89802f09ef62e0),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fee600057d7a6d8),
        clo: f64::from_bits(0xbc7e0b75580cf7fa),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feea00027edc00c),
        clo: f64::from_bits(0xbc8c848309459811),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3feee0006cf5cb7c),
        clo: f64::from_bits(0xbc8f8027951576f4),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fef2000782b7dcc),
        clo: f64::from_bits(0xbc8f81d97274538f),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fef6000260c450a),
        clo: f64::from_bits(0xbc4071002727ffdc),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fef9fffe88cd533),
        clo: f64::from_bits(0xbc581bdce1fda8b0),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3fefdfffd50f8689),
        clo: f64::from_bits(0x3c87f91acb918e6e),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff0200004292367),
        clo: f64::from_bits(0x3c9b7ff365324681),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff05fffe3e3d668),
        clo: f64::from_bits(0x3c86fa08ddae957b),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff0a0000a85a757),
        clo: f64::from_bits(0xbc57e2de80d3fb91),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff0e0001a5f3fcc),
        clo: f64::from_bits(0xbc91823305c5f014),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff11ffff8afbaf5),
        clo: f64::from_bits(0xbc8bfabb6680bac2),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff15fffe54d91ad),
        clo: f64::from_bits(0xbc9d7f121737e7ef),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff1a00011ac36e1),
        clo: f64::from_bits(0x3c9c000a0516f5ff),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff1e00019c84248),
        clo: f64::from_bits(0xbc9082fbe4da5da0),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff220000ffe5e6e),
        clo: f64::from_bits(0xbc88fdd04c9cfb43),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff26000269fd891),
        clo: f64::from_bits(0x3c8cfe2a7994d182),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff2a00029a6e6da),
        clo: f64::from_bits(0xbc700273715e8bc5),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff2dfffe0293e39),
        clo: f64::from_bits(0x3c9b7c39dab2a6f9),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff31ffff7dcf082),
        clo: f64::from_bits(0x3c7df1336edc5254),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff35ffff05a8b60),
        clo: f64::from_bits(0xbc9e03564ccd31eb),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff3a0002e0eaecc),
        clo: f64::from_bits(0x3c75f0e74bd3a477),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff3e000043bb236),
        clo: f64::from_bits(0x3c9c7dcb149d8833),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff4200002d187ff),
        clo: f64::from_bits(0x3c7e08afcf2d3d28),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff460000d387cb1),
        clo: f64::from_bits(0x3c820837856599a6),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff4a00004569f89),
        clo: f64::from_bits(0xbc89fa5c904fbcd2),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff4e000043543f3),
        clo: f64::from_bits(0xbc781125ed175329),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff51fffcc027f0f),
        clo: f64::from_bits(0x3c9883d8847754dc),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff55ffffd87b36f),
        clo: f64::from_bits(0xbc8709e731d02807),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff59ffff21df7ba),
        clo: f64::from_bits(0x3c87f79f68727b02),
    },
    Log2Tab2 {
        chi: f64::from_bits(0x3ff5dfffebfc3481),
        clo: f64::from_bits(0xbc9180902e30e93e),
    },
];
