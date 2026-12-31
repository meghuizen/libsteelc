//! Data for log: port of musl src/math/log_data.c + log_data.h
//! (LOG_TABLE_BITS = 7, LOG_POLY_ORDER = 6, LOG_POLY1_ORDER = 12).
//! tab2 (the `!__FP_FAST_FMA` path) is included: we port the
//! non-fma code.

/// `1 << LOG_TABLE_BITS`.
pub(crate) const LOG_TABLE_BITS: u32 = 7;

/// musl `__log_data.ln2hi`: ln2 high part.
pub(crate) const LN2HI: f64 = f64::from_bits(0x3fe62e42fefa3800); // 0x1.62e42fefa3800p-1
/// musl `__log_data.ln2lo`: ln2 low part.
pub(crate) const LN2LO: f64 = f64::from_bits(0x3d2ef35793c76730); // 0x1.ef35793c76730p-45

/// musl `__log_data.poly1` (B in log.c; first coefficient is 1).
pub(crate) const POLY1: [f64; 11] = [
    // relative error: 0x1.c04d76cp-63
    // in -0x1p-4 0x1.09p-4 (|log(1+x)| > 0x1p-4 outside the interval)
    f64::from_bits(0xbfe0000000000000), // -0x1p-1
    f64::from_bits(0x3fd5555555555577), // 0x1.5555555555577p-2
    f64::from_bits(0xbfcffffffffffdcb), // -0x1.ffffffffffdcbp-3
    f64::from_bits(0x3fc999999995dd0c), // 0x1.999999995dd0cp-3
    f64::from_bits(0xbfc55555556745a7), // -0x1.55555556745a7p-3
    f64::from_bits(0x3fc24924a344de30), // 0x1.24924a344de3p-3
    f64::from_bits(0xbfbfffffa4423d65), // -0x1.fffffa4423d65p-4
    f64::from_bits(0x3fbc7184282ad6ca), // 0x1.c7184282ad6cap-4
    f64::from_bits(0xbfb999eb43b068ff), // -0x1.999eb43b068ffp-4
    f64::from_bits(0x3fb78182f7afd085), // 0x1.78182f7afd085p-4
    f64::from_bits(0xbfb5521375d145cd), // -0x1.5521375d145cdp-4
];

/// musl `__log_data.poly` (A in log.c; first coefficient is 1).
pub(crate) const POLY: [f64; 5] = [
    // relative error: 0x1.926199e8p-56
    // abs error: 0x1.882ff33p-65
    // in -0x1.fp-9 0x1.fp-9
    f64::from_bits(0xbfe0000000000001), // -0x1.0000000000001p-1
    f64::from_bits(0x3fd555555551305b), // 0x1.555555551305bp-2
    f64::from_bits(0xbfcfffffffeb4590), // -0x1.fffffffeb459p-3
    f64::from_bits(0x3fc999b324f10111), // 0x1.999b324f10111p-3
    f64::from_bits(0xbfc55575e506c89f), // -0x1.55575e506c89fp-3
];

/// One `__log_data.tab` entry: c is near the center of the ith
/// subinterval of \[0x1.6p-1, 0x1.6p0).
pub(crate) struct LogTab {
    /// 1/c.
    pub invc: f64,
    /// (double)log(c).
    pub logc: f64,
}

/// One `__log_data.tab2` entry (non-fma path): c split exactly.
// fma arches do not read tab2 (musl #if !__FP_FAST_FMA)
#[allow(dead_code)]
pub(crate) struct LogTab2 {
    /// (double)c.
    pub chi: f64,
    /// (double)(c - (double)c).
    pub clo: f64,
}

/// musl `__log_data.tab`.
pub(crate) const TAB: [LogTab; 128] = [
    LogTab {
        invc: f64::from_bits(0x3ff734f0c3e0de9f),
        logc: f64::from_bits(0xbfd7cc7f79e69000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff713786a2ce91f),
        logc: f64::from_bits(0xbfd76feec20d0000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff6f26008fab5a0),
        logc: f64::from_bits(0xbfd713e31351e000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff6d1a61f138c7d),
        logc: f64::from_bits(0xbfd6b85b38287800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff6b1490bc5b4d1),
        logc: f64::from_bits(0xbfd65d5590807800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff69147332f0cba),
        logc: f64::from_bits(0xbfd602d076180000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff6719f18224223),
        logc: f64::from_bits(0xbfd5a8ca86909000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff6524f99a51ed9),
        logc: f64::from_bits(0xbfd54f4356035000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff63356aa8f24c4),
        logc: f64::from_bits(0xbfd4f637c36b4000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff614b36b9ddc14),
        logc: f64::from_bits(0xbfd49da7fda85000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff5f66452c65c4c),
        logc: f64::from_bits(0xbfd445923989a800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff5d867b5912c4f),
        logc: f64::from_bits(0xbfd3edf439b0b800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff5babccb5b90de),
        logc: f64::from_bits(0xbfd396ce448f7000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff59d61f2d91a78),
        logc: f64::from_bits(0xbfd3401e17bda000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff5805612465687),
        logc: f64::from_bits(0xbfd2e9e2ef468000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff56397cee76bd3),
        logc: f64::from_bits(0xbfd2941b3830e000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff54725e2a77f93),
        logc: f64::from_bits(0xbfd23ec58cda8800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff52aff42064583),
        logc: f64::from_bits(0xbfd1e9e129279000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff50f22dbb2bddf),
        logc: f64::from_bits(0xbfd1956d2b48f800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff4f38f4734ded7),
        logc: f64::from_bits(0xbfd141679ab9f800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff4d843cfde2840),
        logc: f64::from_bits(0xbfd0edd094ef9800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff4bd3ec078a3c8),
        logc: f64::from_bits(0xbfd09aa518db1000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff4a27fc3e0258a),
        logc: f64::from_bits(0xbfd047e65263b800),
    },
    LogTab {
        invc: f64::from_bits(0x3ff4880524d48434),
        logc: f64::from_bits(0xbfcfeb224586f000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff46dce1b192d0b),
        logc: f64::from_bits(0xbfcf474a7517b000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff453d9d3391854),
        logc: f64::from_bits(0xbfcea4443d103000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff43a2744b4845a),
        logc: f64::from_bits(0xbfce020d44e9b000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff420b54115f8fb),
        logc: f64::from_bits(0xbfcd60a22977f000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff40782da3ef4b1),
        logc: f64::from_bits(0xbfccc00104959000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3ee8f5d57fe8f),
        logc: f64::from_bits(0xbfcc202956891000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3d5d9a00b4ce9),
        logc: f64::from_bits(0xbfcb81178d811000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3bd60c010c12b),
        logc: f64::from_bits(0xbfcae2c9ccd3d000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3a5242b75dab8),
        logc: f64::from_bits(0xbfca45402e129000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff38d22cd9fd002),
        logc: f64::from_bits(0xbfc9a877681df000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3755bc5847a1c),
        logc: f64::from_bits(0xbfc90c6d69483000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff35dce49ad36e2),
        logc: f64::from_bits(0xbfc87120a645c000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff34679984dd440),
        logc: f64::from_bits(0xbfc7d68fb4143000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff32f5cceffcb24),
        logc: f64::from_bits(0xbfc73cb83c627000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff3187775a10d49),
        logc: f64::from_bits(0xbfc6a39a9b376000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff301c8373e3990),
        logc: f64::from_bits(0xbfc60b3154b7a000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2eb4ebb95f841),
        logc: f64::from_bits(0xbfc5737d76243000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2d50a0219a9d1),
        logc: f64::from_bits(0xbfc4dc7b8fc23000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2bef9a8b7fd2a),
        logc: f64::from_bits(0xbfc4462c51d20000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2a91c7a0c1bab),
        logc: f64::from_bits(0xbfc3b08abc830000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff293726014b530),
        logc: f64::from_bits(0xbfc31b996b490000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff27dfa5757a1f5),
        logc: f64::from_bits(0xbfc2875490a44000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff268b39b1d3bbf),
        logc: f64::from_bits(0xbfc1f3b9f879a000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2539d838ff5bd),
        logc: f64::from_bits(0xbfc160c8252ca000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff23eb7aac9083b),
        logc: f64::from_bits(0xbfc0ce7f57f72000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff22a012ba940b6),
        logc: f64::from_bits(0xbfc03cdc49fea000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff2157996cc4132),
        logc: f64::from_bits(0xbfbf57bdbc4b8000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff201201dd2fc9b),
        logc: f64::from_bits(0xbfbe370896404000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1ecf4494d480b),
        logc: f64::from_bits(0xbfbd17983ef94000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1d8f5528f6569),
        logc: f64::from_bits(0xbfbbf9674ed8a000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1c52311577e7c),
        logc: f64::from_bits(0xbfbadc79202f6000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1b17c74cb26e9),
        logc: f64::from_bits(0xbfb9c0c3e7288000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff19e010c2c1ab6),
        logc: f64::from_bits(0xbfb8a646b372c000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff18ab07bb670bd),
        logc: f64::from_bits(0xbfb78d01b3ac0000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1778a25efbcb6),
        logc: f64::from_bits(0xbfb674f145380000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff1648d354c31da),
        logc: f64::from_bits(0xbfb55e0e6d878000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff151b990275fdd),
        logc: f64::from_bits(0xbfb4485cdea1e000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff13f0ea432d24c),
        logc: f64::from_bits(0xbfb333d94d6aa000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff12c8b7210f9da),
        logc: f64::from_bits(0xbfb22079f8c56000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff11a3028ecb531),
        logc: f64::from_bits(0xbfb10e4698622000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff107fbda8434af),
        logc: f64::from_bits(0xbfaffa6c6ad20000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0f5ee0f4e6bb3),
        logc: f64::from_bits(0xbfadda8d4a774000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0e4065d2a9fce),
        logc: f64::from_bits(0xbfabbcece4850000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0d244632ca521),
        logc: f64::from_bits(0xbfa9a1894012c000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0c0a77ce2981a),
        logc: f64::from_bits(0xbfa788583302c000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0af2f83c636d1),
        logc: f64::from_bits(0xbfa5715e67d68000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff09ddb98a01339),
        logc: f64::from_bits(0xbfa35c8a49658000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff08cabaf52e7df),
        logc: f64::from_bits(0xbfa149e364154000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff07b9f2f4e28fb),
        logc: f64::from_bits(0xbf9e72c082eb8000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff06ab58c358f19),
        logc: f64::from_bits(0xbf9a55f152528000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff059eea5ecf92c),
        logc: f64::from_bits(0xbf963d62cf818000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff04949cdd12c90),
        logc: f64::from_bits(0xbf9228fb8caa0000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff038c6c6f0ada9),
        logc: f64::from_bits(0xbf8c317b20f90000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff02865137932a9),
        logc: f64::from_bits(0xbf8419355daa0000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff0182427ea7348),
        logc: f64::from_bits(0xbf781203c2ec0000),
    },
    LogTab {
        invc: f64::from_bits(0x3ff008040614b195),
        logc: f64::from_bits(0xbf60040979240000),
    },
    LogTab {
        invc: f64::from_bits(0x3fefe01ff726fa1a),
        logc: f64::from_bits(0x3f6feff384900000),
    },
    LogTab {
        invc: f64::from_bits(0x3fefa11cc261ea74),
        logc: f64::from_bits(0x3f87dc41353d0000),
    },
    LogTab {
        invc: f64::from_bits(0x3fef6310b081992e),
        logc: f64::from_bits(0x3f93cea3c4c28000),
    },
    LogTab {
        invc: f64::from_bits(0x3fef25f63ceeadcd),
        logc: f64::from_bits(0x3f9b9fc114890000),
    },
    LogTab {
        invc: f64::from_bits(0x3feee9c8039113e7),
        logc: f64::from_bits(0x3fa1b0d8ce110000),
    },
    LogTab {
        invc: f64::from_bits(0x3feeae8078cbb1ab),
        logc: f64::from_bits(0x3fa58a5bd001c000),
    },
    LogTab {
        invc: f64::from_bits(0x3fee741aa29d0c9b),
        logc: f64::from_bits(0x3fa95c8340d88000),
    },
    LogTab {
        invc: f64::from_bits(0x3fee3a91830a99b5),
        logc: f64::from_bits(0x3fad276aef578000),
    },
    LogTab {
        invc: f64::from_bits(0x3fee01e009609a56),
        logc: f64::from_bits(0x3fb07598e598c000),
    },
    LogTab {
        invc: f64::from_bits(0x3fedca01e577bb98),
        logc: f64::from_bits(0x3fb253f5e30d2000),
    },
    LogTab {
        invc: f64::from_bits(0x3fed92f20b7c9103),
        logc: f64::from_bits(0x3fb42edd8b380000),
    },
    LogTab {
        invc: f64::from_bits(0x3fed5cac66fb5cce),
        logc: f64::from_bits(0x3fb606598757c000),
    },
    LogTab {
        invc: f64::from_bits(0x3fed272caa5ede9d),
        logc: f64::from_bits(0x3fb7da76356a0000),
    },
    LogTab {
        invc: f64::from_bits(0x3fecf26e3e6b2ccd),
        logc: f64::from_bits(0x3fb9ab434e1c6000),
    },
    LogTab {
        invc: f64::from_bits(0x3fecbe6da2a77902),
        logc: f64::from_bits(0x3fbb78c7bb0d6000),
    },
    LogTab {
        invc: f64::from_bits(0x3fec8b266d37086d),
        logc: f64::from_bits(0x3fbd431332e72000),
    },
    LogTab {
        invc: f64::from_bits(0x3fec5894bd5d5804),
        logc: f64::from_bits(0x3fbf0a3171de6000),
    },
    LogTab {
        invc: f64::from_bits(0x3fec26b533bb9f8c),
        logc: f64::from_bits(0x3fc067152b914000),
    },
    LogTab {
        invc: f64::from_bits(0x3febf583eeece73f),
        logc: f64::from_bits(0x3fc147858292b000),
    },
    LogTab {
        invc: f64::from_bits(0x3febc4fd75db96c1),
        logc: f64::from_bits(0x3fc2266ecdca3000),
    },
    LogTab {
        invc: f64::from_bits(0x3feb951e0c864a28),
        logc: f64::from_bits(0x3fc303d7a6c55000),
    },
    LogTab {
        invc: f64::from_bits(0x3feb65e2c5ef3e2c),
        logc: f64::from_bits(0x3fc3dfc33c331000),
    },
    LogTab {
        invc: f64::from_bits(0x3feb374867c9888b),
        logc: f64::from_bits(0x3fc4ba366b7a8000),
    },
    LogTab {
        invc: f64::from_bits(0x3feb094b211d304a),
        logc: f64::from_bits(0x3fc5933928d1f000),
    },
    LogTab {
        invc: f64::from_bits(0x3feadbe885f2ef7e),
        logc: f64::from_bits(0x3fc66acd2418f000),
    },
    LogTab {
        invc: f64::from_bits(0x3feaaf1d31603da2),
        logc: f64::from_bits(0x3fc740f8ec669000),
    },
    LogTab {
        invc: f64::from_bits(0x3fea82e63fd358a7),
        logc: f64::from_bits(0x3fc815c0f51af000),
    },
    LogTab {
        invc: f64::from_bits(0x3fea5740ef09738b),
        logc: f64::from_bits(0x3fc8e92954f68000),
    },
    LogTab {
        invc: f64::from_bits(0x3fea2c2a90ab4b27),
        logc: f64::from_bits(0x3fc9bb3602f84000),
    },
    LogTab {
        invc: f64::from_bits(0x3fea01a01393f2d1),
        logc: f64::from_bits(0x3fca8bed1c2c0000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe9d79f24db3c1b),
        logc: f64::from_bits(0x3fcb5b515c01d000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe9ae2505c7b190),
        logc: f64::from_bits(0x3fcc2967ccbcc000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe9852ef297ce2f),
        logc: f64::from_bits(0x3fccf635d5486000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe95cbaeea44b75),
        logc: f64::from_bits(0x3fcdc1bd3446c000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe934c69de74838),
        logc: f64::from_bits(0x3fce8c01b8cfe000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe90d4f2f6752e6),
        logc: f64::from_bits(0x3fcf5509c0179000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe8e6528effd79d),
        logc: f64::from_bits(0x3fd00e6c121fb800),
    },
    LogTab {
        invc: f64::from_bits(0x3fe8bfce9fcc007c),
        logc: f64::from_bits(0x3fd071b80e93d000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe899c0dabec30e),
        logc: f64::from_bits(0x3fd0d46b9e867000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe87427aa2317fb),
        logc: f64::from_bits(0x3fd13687334bd000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe84f00acb39a08),
        logc: f64::from_bits(0x3fd1980d67234800),
    },
    LogTab {
        invc: f64::from_bits(0x3fe82a49e8653e55),
        logc: f64::from_bits(0x3fd1f8ffe0cc8000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe8060195f40260),
        logc: f64::from_bits(0x3fd2595fd7636800),
    },
    LogTab {
        invc: f64::from_bits(0x3fe7e22563e0a329),
        logc: f64::from_bits(0x3fd2b9300914a800),
    },
    LogTab {
        invc: f64::from_bits(0x3fe7beb377dcb5ad),
        logc: f64::from_bits(0x3fd3187210436000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe79baa679725c2),
        logc: f64::from_bits(0x3fd377266dec1800),
    },
    LogTab {
        invc: f64::from_bits(0x3fe77907f2170657),
        logc: f64::from_bits(0x3fd3d54ffbaf3000),
    },
    LogTab {
        invc: f64::from_bits(0x3fe756cadbd6130c),
        logc: f64::from_bits(0x3fd432eee32fe000),
    },
];

/// musl `__log_data.tab2`.
// fma arches do not read tab2 (musl #if !__FP_FAST_FMA)
#[allow(dead_code)]
pub(crate) const TAB2: [LogTab2; 128] = [
    LogTab2 {
        chi: f64::from_bits(0x3fe61000014fb66b),
        clo: f64::from_bits(0x3c7e026c91425b3c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe63000034db495),
        clo: f64::from_bits(0x3c8dbfea48005d41),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe650000d94d478),
        clo: f64::from_bits(0x3c8e7fa786d6a5b7),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe67000074e6fad),
        clo: f64::from_bits(0x3c61fcea6b54254c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe68ffffedf0fae),
        clo: f64::from_bits(0xbc7c7e274c590efd),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe6b0000763c5bc),
        clo: f64::from_bits(0xbc8ac16848dcda01),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe6d0001e5cc1f6),
        clo: f64::from_bits(0x3c833f1c9d499311),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe6efffeb05f63e),
        clo: f64::from_bits(0xbc7e80041ae22d53),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe710000e869780),
        clo: f64::from_bits(0x3c7bff6671097952),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe72ffffc67e912),
        clo: f64::from_bits(0x3c8c00e226bd8724),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe74fffdf81116a),
        clo: f64::from_bits(0xbc6e02916ef101d2),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe770000f679c90),
        clo: f64::from_bits(0xbc67fc71cd549c74),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe78ffffa7ec835),
        clo: f64::from_bits(0x3c81bec19ef50483),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe7affffe20c2e6),
        clo: f64::from_bits(0xbc707e1729cc6465),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe7cfffed3fc900),
        clo: f64::from_bits(0xbc808072087b8b1c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe7efffe9261a76),
        clo: f64::from_bits(0x3c8dc0286d9df9ae),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe81000049ca3e8),
        clo: f64::from_bits(0x3c897fd251e54c33),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe8300017932c8f),
        clo: f64::from_bits(0xbc8afee9b630f381),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe850000633739c),
        clo: f64::from_bits(0x3c89bfbf6b6535bc),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe87000204289c6),
        clo: f64::from_bits(0xbc8bbf65f3117b75),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe88fffebf57904),
        clo: f64::from_bits(0xbc89006ea23dcb57),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe8b00022bc04df),
        clo: f64::from_bits(0xbc7d00df38e04b0a),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe8cfffe50c1b8a),
        clo: f64::from_bits(0xbc88007146ff9f05),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe8effffc918e43),
        clo: f64::from_bits(0x3c83817bd07a7038),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe910001efa5fc7),
        clo: f64::from_bits(0x3c893e9176dfb403),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe9300013467bb9),
        clo: f64::from_bits(0x3c7f804e4b980276),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe94fffe6ee076f),
        clo: f64::from_bits(0xbc8f7ef0d9ff622e),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe96fffde3c12d1),
        clo: f64::from_bits(0xbc7082aa962638ba),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe98ffff4458a0d),
        clo: f64::from_bits(0xbc87801b9164a8ef),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe9afffdd982e3e),
        clo: f64::from_bits(0xbc8740e08a5a9337),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe9cfffed49fb66),
        clo: f64::from_bits(0x3c3fce08c19be000),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fe9f00020f19c51),
        clo: f64::from_bits(0xbc8a3faa27885b0a),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fea10001145b006),
        clo: f64::from_bits(0x3c74ff489958da56),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fea300007bbf6fa),
        clo: f64::from_bits(0x3c8cbeab8a2b6d18),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fea500010971d79),
        clo: f64::from_bits(0x3c88fecadd787930),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fea70001df52e48),
        clo: f64::from_bits(0xbc8f41763dd8abdb),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fea90001c593352),
        clo: f64::from_bits(0xbc8ebf0284c27612),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feab0002a4f3e4b),
        clo: f64::from_bits(0xbc69fd043cff3f5f),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feacfffd7ae1ed1),
        clo: f64::from_bits(0xbc823ee7129070b4),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feaefffee510478),
        clo: f64::from_bits(0x3c6a063ee00edea3),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feb0fffdb650d5b),
        clo: f64::from_bits(0x3c5a06c8381f0ab9),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feb2ffffeaaca57),
        clo: f64::from_bits(0xbc79011e74233c1d),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feb4fffd995badc),
        clo: f64::from_bits(0xbc79ff1068862a9f),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feb7000249e659c),
        clo: f64::from_bits(0x3c8aff45d0864f3e),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feb8ffff9871640),
        clo: f64::from_bits(0x3c7cfe7796c2c3f9),
    },
    LogTab2 {
        chi: f64::from_bits(0x3febafffd204cb4f),
        clo: f64::from_bits(0xbc63ff27eef22bc4),
    },
    LogTab2 {
        chi: f64::from_bits(0x3febcfffd2415c45),
        clo: f64::from_bits(0xbc6cffb7ee3bea21),
    },
    LogTab2 {
        chi: f64::from_bits(0x3febeffff86309df),
        clo: f64::from_bits(0xbc814103972e0b5c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fec0fffe1b57653),
        clo: f64::from_bits(0x3c8bc16494b76a19),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fec2ffff1fa57e3),
        clo: f64::from_bits(0xbc64feef8d30c6ed),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fec4fffdcbfe424),
        clo: f64::from_bits(0xbc843f68bcec4775),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fec6fffed54b9f7),
        clo: f64::from_bits(0x3c847ea3f053e0ec),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fec8fffeb998fd5),
        clo: f64::from_bits(0x3c7383068df992f1),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fecb0002125219a),
        clo: f64::from_bits(0xbc68fd8e64180e04),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feccfffdd94469c),
        clo: f64::from_bits(0x3c8e7ebe1cc7ea72),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fecefffeafdc476),
        clo: f64::from_bits(0x3c8ebe39ad9f88fe),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fed1000169af82b),
        clo: f64::from_bits(0x3c757d91a8b95a71),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fed30000d0ff71d),
        clo: f64::from_bits(0x3c89c1906970c7da),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fed4fffea790fc4),
        clo: f64::from_bits(0xbc580e37c558fe0c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fed70002edc87e5),
        clo: f64::from_bits(0xbc7f80d64dc10f44),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fed900021dc82aa),
        clo: f64::from_bits(0xbc747c8f94fd5c5c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fedafffd86b0283),
        clo: f64::from_bits(0x3c8c7f1dc521617e),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fedd000296c4739),
        clo: f64::from_bits(0x3c88019eb2ffb153),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fedefffe54490f5),
        clo: f64::from_bits(0x3c6e00d2c652cc89),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fee0fffcdabf694),
        clo: f64::from_bits(0xbc7f8340202d69d2),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fee2fffdb52c8dd),
        clo: f64::from_bits(0x3c7b00c1ca1b0864),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fee4ffff24216ef),
        clo: f64::from_bits(0x3c72ffa8b094ab51),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fee6fffe88a5e11),
        clo: f64::from_bits(0xbc57f673b1efbe59),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fee9000119eff0d),
        clo: f64::from_bits(0xbc84808d5e0bc801),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feeafffdfa51744),
        clo: f64::from_bits(0x3c780006d54320b5),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feed0001a127fa1),
        clo: f64::from_bits(0xbc5002f860565c92),
    },
    LogTab2 {
        chi: f64::from_bits(0x3feef00007babcc4),
        clo: f64::from_bits(0xbc8540445d35e611),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fef0ffff57a8d02),
        clo: f64::from_bits(0xbc4ffb3139ef9105),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fef30001ee58ac7),
        clo: f64::from_bits(0x3c8a81acf2731155),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fef4ffff5823494),
        clo: f64::from_bits(0x3c8a3f41d4d7c743),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fef6ffffca94c6b),
        clo: f64::from_bits(0xbc6202f41c987875),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fef8fffe1f9c441),
        clo: f64::from_bits(0x3c777dd1f477e74b),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fefafffd2e0e37e),
        clo: f64::from_bits(0xbc6f01199a7ca331),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fefd0001c77e49e),
        clo: f64::from_bits(0x3c7181ee4bceacb1),
    },
    LogTab2 {
        chi: f64::from_bits(0x3fefeffff7e0c331),
        clo: f64::from_bits(0xbc6e05370170875a),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff00ffff465606e),
        clo: f64::from_bits(0xbc8a7ead491c0ada),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff02ffff3867a58),
        clo: f64::from_bits(0xbc977f69c3fcb2e0),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff04ffffdfc0d17),
        clo: f64::from_bits(0x3c97bffe34cb945b),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff0700003cd4d82),
        clo: f64::from_bits(0x3c820083c0e456cb),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff08ffff9f2cbe8),
        clo: f64::from_bits(0xbc6dffdfbe37751a),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff0b000010cda65),
        clo: f64::from_bits(0xbc913f7faee626eb),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff0d00001a4d338),
        clo: f64::from_bits(0x3c807dfa79489ff7),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff0effffadafdfd),
        clo: f64::from_bits(0xbc77040570d66bc0),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff110000bbafd96),
        clo: f64::from_bits(0x3c8e80d4846d0b62),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff12ffffae5f45d),
        clo: f64::from_bits(0x3c9dbffa64fd36ef),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff150000dd59ad9),
        clo: f64::from_bits(0x3c9a0077701250ae),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff170000f21559a),
        clo: f64::from_bits(0x3c8dfdf9e2e3deee),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff18ffffc275426),
        clo: f64::from_bits(0x3c910030dc3b7273),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff1b000123d3c59),
        clo: f64::from_bits(0x3c997f7980030188),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff1cffff8299eb7),
        clo: f64::from_bits(0xbc65f932ab9f8c67),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff1effff48ad400),
        clo: f64::from_bits(0x3c937fbf9da75beb),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff210000c8b86a4),
        clo: f64::from_bits(0x3c9f806b91fd5b22),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff2300003854303),
        clo: f64::from_bits(0x3c93ffc2eb9fbf33),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff24fffffbcf684),
        clo: f64::from_bits(0x3c7601e77e2e2e72),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff26ffff52921d9),
        clo: f64::from_bits(0x3c7ffcbb767f0c61),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff2900014933a3c),
        clo: f64::from_bits(0xbc7202ca3c02412b),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff2b00014556313),
        clo: f64::from_bits(0xbc92808233f21f02),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff2cfffebfe523b),
        clo: f64::from_bits(0xbc88ff7e384fdcf2),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff2f0000bb8ad96),
        clo: f64::from_bits(0xbc85ff51503041c5),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff30ffffb7ae2af),
        clo: f64::from_bits(0xbc810071885e289d),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff32ffffeac5f7f),
        clo: f64::from_bits(0xbc91ff5d3fb7b715),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff350000ca66756),
        clo: f64::from_bits(0x3c957f82228b82bd),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff3700011fbf721),
        clo: f64::from_bits(0x3c8000bac40dd5cc),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff38ffff9592fb9),
        clo: f64::from_bits(0xbc943f9d2db2a751),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff3b00004ddd242),
        clo: f64::from_bits(0x3c857f6b707638e1),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff3cffff5b2c957),
        clo: f64::from_bits(0x3c7a023a10bf1231),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff3efffeab0b418),
        clo: f64::from_bits(0x3c987f6d66b152b0),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff410001532aff4),
        clo: f64::from_bits(0x3c67f8375f198524),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff4300017478b29),
        clo: f64::from_bits(0x3c8301e672dc5143),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff44fffe795b463),
        clo: f64::from_bits(0x3c89ff69b8b2895a),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff46fffe80475e0),
        clo: f64::from_bits(0xbc95c0b19bc2f254),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff48fffef6fc1e7),
        clo: f64::from_bits(0x3c9b4009f23a2a72),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff4afffe5bea704),
        clo: f64::from_bits(0xbc94ffb7bf0d7d45),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff4d000171027de),
        clo: f64::from_bits(0xbc99c06471dc6a3d),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff4f0000ff03ee2),
        clo: f64::from_bits(0x3c977f890b85531c),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff5100012dc4bd1),
        clo: f64::from_bits(0x3c6004657166a436),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff530001605277a),
        clo: f64::from_bits(0xbc96bfcece233209),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff54fffecdb704c),
        clo: f64::from_bits(0xbc8902720505a1d7),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff56fffef5f54a9),
        clo: f64::from_bits(0x3c9bbfe60ec96412),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff5900017e61012),
        clo: f64::from_bits(0x3c887ec581afef90),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff5b00003c93e92),
        clo: f64::from_bits(0xbc9f41080abf0cc0),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff5d0001d4919bc),
        clo: f64::from_bits(0xbc98812afb254729),
    },
    LogTab2 {
        chi: f64::from_bits(0x3ff5efffe7b87a89),
        clo: f64::from_bits(0xbc947eb780ed6904),
    },
];
