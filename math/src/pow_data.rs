//! Data for the log part of pow: port of musl src/math/pow_data.c +
//! pow_data.h (POW_LOG_TABLE_BITS = 7, POW_LOG_POLY_ORDER = 8).
//! musl's unused `pad` field (an indexing-speed trick) is dropped.

/// `1 << POW_LOG_TABLE_BITS`.
pub(crate) const POW_LOG_TABLE_BITS: u32 = 7;

/// musl `__pow_log_data.ln2hi`: ln2 high part.
pub(crate) const LN2HI: f64 = f64::from_bits(0x3fe62e42fefa3800); // 0x1.62e42fefa3800p-1
/// musl `__pow_log_data.ln2lo`: ln2 low part.
pub(crate) const LN2LO: f64 = f64::from_bits(0x3d2ef35793c76730); // 0x1.ef35793c76730p-45

/// musl `__pow_log_data.poly` (A in pow.c; first coefficient is 1).
/// Coefficients are scaled to match the scaling during evaluation.
pub(crate) const POLY: [f64; 7] = [
    // relative error: 0x1.11922ap-70
    // in -0x1.6bp-8 0x1.6bp-8
    // Coefficients are scaled to match the scaling during evaluation.
    f64::from_bits(0xbfe0000000000000), // -0x1p-1
    f64::from_bits(0xbfe5555555555560), // 0x1.555555555556p-2 * -2
    f64::from_bits(0x3fe0000000000006), // -0x1.0000000000006p-2 * -2
    f64::from_bits(0x3fe999999959554e), // 0x1.999999959554ep-3 * 4
    f64::from_bits(0xbfe555555529a47a), // -0x1.555555529a47ap-3 * 4
    f64::from_bits(0xbff2495b9b4845e9), // 0x1.2495b9b4845e9p-3 * -8
    f64::from_bits(0x3ff0002b8b263fc3), // -0x1.0002b8b263fc3p-3 * -8
];

/// One `__pow_log_data.tab` entry, computed as
/// tab\[i\].invc = 1/c,
/// tab\[i\].logc = round(0x1p43*log(c))/0x1p43,
/// tab\[i\].logctail = (double)(log(c) - logc),
/// where c is chosen near the center of the subinterval such that
/// 1/c has only a few precision bits so z/c - 1 is exactly
/// representible as double.
pub(crate) struct PowLogTab {
    /// 1/c.
    pub invc: f64,
    /// round(0x1p43*log(c))/0x1p43.
    pub logc: f64,
    /// (double)(log(c) - logc).
    pub logctail: f64,
}

/// musl `__pow_log_data.tab`.
pub(crate) const TAB: [PowLogTab; 128] = [
    PowLogTab {
        invc: f64::from_bits(0x3ff6a00000000000),
        logc: f64::from_bits(0xbfd62c82f2b9c800),
        logctail: f64::from_bits(0x3cfab42428375680),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff6800000000000),
        logc: f64::from_bits(0xbfd5d1bdbf580800),
        logctail: f64::from_bits(0xbd1ca508d8e0f720),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff6600000000000),
        logc: f64::from_bits(0xbfd5767717455800),
        logctail: f64::from_bits(0xbd2362a4d5b6506d),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff6400000000000),
        logc: f64::from_bits(0xbfd51aad872df800),
        logctail: f64::from_bits(0xbce684e49eb067d5),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff6200000000000),
        logc: f64::from_bits(0xbfd4be5f95777800),
        logctail: f64::from_bits(0xbd041b6993293ee0),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff6000000000000),
        logc: f64::from_bits(0xbfd4618bc21c6000),
        logctail: f64::from_bits(0x3d13d82f484c84cc),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5e00000000000),
        logc: f64::from_bits(0xbfd404308686a800),
        logctail: f64::from_bits(0x3cdc42f3ed820b3a),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5c00000000000),
        logc: f64::from_bits(0xbfd3a64c55694800),
        logctail: f64::from_bits(0x3d20b1c686519460),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5a00000000000),
        logc: f64::from_bits(0xbfd347dd9a988000),
        logctail: f64::from_bits(0x3d25594dd4c58092),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5800000000000),
        logc: f64::from_bits(0xbfd2e8e2bae12000),
        logctail: f64::from_bits(0x3d267b1e99b72bd8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5600000000000),
        logc: f64::from_bits(0xbfd2895a13de8800),
        logctail: f64::from_bits(0x3d15ca14b6cfb03f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5600000000000),
        logc: f64::from_bits(0xbfd2895a13de8800),
        logctail: f64::from_bits(0x3d15ca14b6cfb03f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5400000000000),
        logc: f64::from_bits(0xbfd22941fbcf7800),
        logctail: f64::from_bits(0xbd165a242853da76),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5200000000000),
        logc: f64::from_bits(0xbfd1c898c1699800),
        logctail: f64::from_bits(0xbd1fafbc68e75404),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff5000000000000),
        logc: f64::from_bits(0xbfd1675cababa800),
        logctail: f64::from_bits(0x3d1f1fc63382a8f0),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4e00000000000),
        logc: f64::from_bits(0xbfd1058bf9ae4800),
        logctail: f64::from_bits(0xbd26a8c4fd055a66),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4c00000000000),
        logc: f64::from_bits(0xbfd0a324e2739000),
        logctail: f64::from_bits(0xbd0c6bee7ef4030e),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4a00000000000),
        logc: f64::from_bits(0xbfd0402594b4d000),
        logctail: f64::from_bits(0xbcf036b89ef42d7f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4a00000000000),
        logc: f64::from_bits(0xbfd0402594b4d000),
        logctail: f64::from_bits(0xbcf036b89ef42d7f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4800000000000),
        logc: f64::from_bits(0xbfcfb9186d5e4000),
        logctail: f64::from_bits(0x3d0d572aab993c87),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4600000000000),
        logc: f64::from_bits(0xbfcef0adcbdc6000),
        logctail: f64::from_bits(0x3d2b26b79c86af24),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4400000000000),
        logc: f64::from_bits(0xbfce27076e2af000),
        logctail: f64::from_bits(0xbd172f4f543fff10),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4200000000000),
        logc: f64::from_bits(0xbfcd5c216b4fc000),
        logctail: f64::from_bits(0x3d21ba91bbca681b),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4000000000000),
        logc: f64::from_bits(0xbfcc8ff7c79aa000),
        logctail: f64::from_bits(0x3d27794f689f8434),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff4000000000000),
        logc: f64::from_bits(0xbfcc8ff7c79aa000),
        logctail: f64::from_bits(0x3d27794f689f8434),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3e00000000000),
        logc: f64::from_bits(0xbfcbc286742d9000),
        logctail: f64::from_bits(0x3d194eb0318bb78f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3c00000000000),
        logc: f64::from_bits(0xbfcaf3c94e80c000),
        logctail: f64::from_bits(0x3cba4e633fcd9066),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3a00000000000),
        logc: f64::from_bits(0xbfca23bc1fe2b000),
        logctail: f64::from_bits(0xbd258c64dc46c1ea),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3a00000000000),
        logc: f64::from_bits(0xbfca23bc1fe2b000),
        logctail: f64::from_bits(0xbd258c64dc46c1ea),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3800000000000),
        logc: f64::from_bits(0xbfc9525a9cf45000),
        logctail: f64::from_bits(0xbd2ad1d904c1d4e3),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3600000000000),
        logc: f64::from_bits(0xbfc87fa06520d000),
        logctail: f64::from_bits(0x3d2bbdbf7fdbfa09),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3400000000000),
        logc: f64::from_bits(0xbfc7ab890210e000),
        logctail: f64::from_bits(0x3d2bdb9072534a58),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3400000000000),
        logc: f64::from_bits(0xbfc7ab890210e000),
        logctail: f64::from_bits(0x3d2bdb9072534a58),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3200000000000),
        logc: f64::from_bits(0xbfc6d60fe719d000),
        logctail: f64::from_bits(0xbd10e46aa3b2e266),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3000000000000),
        logc: f64::from_bits(0xbfc5ff3070a79000),
        logctail: f64::from_bits(0xbd1e9e439f105039),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff3000000000000),
        logc: f64::from_bits(0xbfc5ff3070a79000),
        logctail: f64::from_bits(0xbd1e9e439f105039),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2e00000000000),
        logc: f64::from_bits(0xbfc526e5e3a1b000),
        logctail: f64::from_bits(0xbd20de8b90075b8f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2c00000000000),
        logc: f64::from_bits(0xbfc44d2b6ccb8000),
        logctail: f64::from_bits(0x3d170cc16135783c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2c00000000000),
        logc: f64::from_bits(0xbfc44d2b6ccb8000),
        logctail: f64::from_bits(0x3d170cc16135783c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2a00000000000),
        logc: f64::from_bits(0xbfc371fc201e9000),
        logctail: f64::from_bits(0x3cf178864d27543a),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2800000000000),
        logc: f64::from_bits(0xbfc29552f81ff000),
        logctail: f64::from_bits(0xbd248d301771c408),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2600000000000),
        logc: f64::from_bits(0xbfc1b72ad52f6000),
        logctail: f64::from_bits(0xbd2e80a41811a396),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2600000000000),
        logc: f64::from_bits(0xbfc1b72ad52f6000),
        logctail: f64::from_bits(0xbd2e80a41811a396),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2400000000000),
        logc: f64::from_bits(0xbfc0d77e7cd09000),
        logctail: f64::from_bits(0x3d0a699688e85bf4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2400000000000),
        logc: f64::from_bits(0xbfc0d77e7cd09000),
        logctail: f64::from_bits(0x3d0a699688e85bf4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2200000000000),
        logc: f64::from_bits(0xbfbfec9131dbe000),
        logctail: f64::from_bits(0xbd2575545ca333f2),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2000000000000),
        logc: f64::from_bits(0xbfbe27076e2b0000),
        logctail: f64::from_bits(0x3d2a342c2af0003c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff2000000000000),
        logc: f64::from_bits(0xbfbe27076e2b0000),
        logctail: f64::from_bits(0x3d2a342c2af0003c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1e00000000000),
        logc: f64::from_bits(0xbfbc5e548f5bc000),
        logctail: f64::from_bits(0xbd1d0c57585fbe06),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1c00000000000),
        logc: f64::from_bits(0xbfba926d3a4ae000),
        logctail: f64::from_bits(0x3d253935e85baac8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1c00000000000),
        logc: f64::from_bits(0xbfba926d3a4ae000),
        logctail: f64::from_bits(0x3d253935e85baac8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1a00000000000),
        logc: f64::from_bits(0xbfb8c345d631a000),
        logctail: f64::from_bits(0x3d137c294d2f5668),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1a00000000000),
        logc: f64::from_bits(0xbfb8c345d631a000),
        logctail: f64::from_bits(0x3d137c294d2f5668),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1800000000000),
        logc: f64::from_bits(0xbfb6f0d28ae56000),
        logctail: f64::from_bits(0xbd269737c93373da),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1600000000000),
        logc: f64::from_bits(0xbfb51b073f062000),
        logctail: f64::from_bits(0x3d1f025b61c65e57),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1600000000000),
        logc: f64::from_bits(0xbfb51b073f062000),
        logctail: f64::from_bits(0x3d1f025b61c65e57),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1400000000000),
        logc: f64::from_bits(0xbfb341d7961be000),
        logctail: f64::from_bits(0x3d2c5edaccf913df),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1400000000000),
        logc: f64::from_bits(0xbfb341d7961be000),
        logctail: f64::from_bits(0x3d2c5edaccf913df),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1200000000000),
        logc: f64::from_bits(0xbfb16536eea38000),
        logctail: f64::from_bits(0x3d147c5e768fa309),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1000000000000),
        logc: f64::from_bits(0xbfaf0a30c0118000),
        logctail: f64::from_bits(0x3d2d599e83368e91),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff1000000000000),
        logc: f64::from_bits(0xbfaf0a30c0118000),
        logctail: f64::from_bits(0x3d2d599e83368e91),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0e00000000000),
        logc: f64::from_bits(0xbfab42dd71198000),
        logctail: f64::from_bits(0x3d1c827ae5d6704c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0e00000000000),
        logc: f64::from_bits(0xbfab42dd71198000),
        logctail: f64::from_bits(0x3d1c827ae5d6704c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0c00000000000),
        logc: f64::from_bits(0xbfa77458f632c000),
        logctail: f64::from_bits(0xbd2cfc4634f2a1ee),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0c00000000000),
        logc: f64::from_bits(0xbfa77458f632c000),
        logctail: f64::from_bits(0xbd2cfc4634f2a1ee),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0a00000000000),
        logc: f64::from_bits(0xbfa39e87b9fec000),
        logctail: f64::from_bits(0x3cf502b7f526feaa),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0a00000000000),
        logc: f64::from_bits(0xbfa39e87b9fec000),
        logctail: f64::from_bits(0x3cf502b7f526feaa),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0800000000000),
        logc: f64::from_bits(0xbf9f829b0e780000),
        logctail: f64::from_bits(0xbd2980267c7e09e4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0800000000000),
        logc: f64::from_bits(0xbf9f829b0e780000),
        logctail: f64::from_bits(0xbd2980267c7e09e4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0600000000000),
        logc: f64::from_bits(0xbf97b91b07d58000),
        logctail: f64::from_bits(0xbd288d5493faa639),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0400000000000),
        logc: f64::from_bits(0xbf8fc0a8b0fc0000),
        logctail: f64::from_bits(0xbcdf1e7cf6d3a69c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0400000000000),
        logc: f64::from_bits(0xbf8fc0a8b0fc0000),
        logctail: f64::from_bits(0xbcdf1e7cf6d3a69c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0200000000000),
        logc: f64::from_bits(0xbf7fe02a6b100000),
        logctail: f64::from_bits(0xbd19e23f0dda40e4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0200000000000),
        logc: f64::from_bits(0xbf7fe02a6b100000),
        logctail: f64::from_bits(0xbd19e23f0dda40e4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0000000000000),
        logc: f64::from_bits(0x0000000000000000),
        logctail: f64::from_bits(0x0000000000000000),
    },
    PowLogTab {
        invc: f64::from_bits(0x3ff0000000000000),
        logc: f64::from_bits(0x0000000000000000),
        logctail: f64::from_bits(0x0000000000000000),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fefc00000000000),
        logc: f64::from_bits(0x3f80101575890000),
        logctail: f64::from_bits(0xbd10c76b999d2be8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fef800000000000),
        logc: f64::from_bits(0x3f90205658938000),
        logctail: f64::from_bits(0xbd23dc5b06e2f7d2),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fef400000000000),
        logc: f64::from_bits(0x3f98492528c90000),
        logctail: f64::from_bits(0xbd2aa0ba325a0c34),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fef000000000000),
        logc: f64::from_bits(0x3fa0415d89e74000),
        logctail: f64::from_bits(0x3d0111c05cf1d753),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feec00000000000),
        logc: f64::from_bits(0x3fa466aed42e0000),
        logctail: f64::from_bits(0xbd2c167375bdfd28),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fee800000000000),
        logc: f64::from_bits(0x3fa894aa149fc000),
        logctail: f64::from_bits(0xbd197995d05a267d),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fee400000000000),
        logc: f64::from_bits(0x3faccb73cdddc000),
        logctail: f64::from_bits(0xbd1a68f247d82807),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fee200000000000),
        logc: f64::from_bits(0x3faeea31c006c000),
        logctail: f64::from_bits(0xbd0e113e4fc93b7b),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fede00000000000),
        logc: f64::from_bits(0x3fb1973bd1466000),
        logctail: f64::from_bits(0xbd25325d560d9e9b),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feda00000000000),
        logc: f64::from_bits(0x3fb3bdf5a7d1e000),
        logctail: f64::from_bits(0x3d2cc85ea5db4ed7),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fed600000000000),
        logc: f64::from_bits(0x3fb5e95a4d97a000),
        logctail: f64::from_bits(0xbd2c69063c5d1d1e),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fed400000000000),
        logc: f64::from_bits(0x3fb700d30aeac000),
        logctail: f64::from_bits(0x3cec1e8da99ded32),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fed000000000000),
        logc: f64::from_bits(0x3fb9335e5d594000),
        logctail: f64::from_bits(0x3d23115c3abd47da),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fecc00000000000),
        logc: f64::from_bits(0x3fbb6ac88dad6000),
        logctail: f64::from_bits(0xbd1390802bf768e5),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feca00000000000),
        logc: f64::from_bits(0x3fbc885801bc4000),
        logctail: f64::from_bits(0x3d2646d1c65aacd3),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fec600000000000),
        logc: f64::from_bits(0x3fbec739830a2000),
        logctail: f64::from_bits(0xbd2dc068afe645e0),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fec400000000000),
        logc: f64::from_bits(0x3fbfe89139dbe000),
        logctail: f64::from_bits(0xbd2534d64fa10afd),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fec000000000000),
        logc: f64::from_bits(0x3fc1178e8227e000),
        logctail: f64::from_bits(0x3d21ef78ce2d07f2),
    },
    PowLogTab {
        invc: f64::from_bits(0x3febe00000000000),
        logc: f64::from_bits(0x3fc1aa2b7e23f000),
        logctail: f64::from_bits(0x3d2ca78e44389934),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feba00000000000),
        logc: f64::from_bits(0x3fc2d1610c868000),
        logctail: f64::from_bits(0x3d039d6ccb81b4a1),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feb800000000000),
        logc: f64::from_bits(0x3fc365fcb0159000),
        logctail: f64::from_bits(0x3cc62fa8234b7289),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feb400000000000),
        logc: f64::from_bits(0x3fc4913d8333b000),
        logctail: f64::from_bits(0x3d25837954fdb678),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feb200000000000),
        logc: f64::from_bits(0x3fc527e5e4a1b000),
        logctail: f64::from_bits(0x3d2633e8e5697dc7),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feae00000000000),
        logc: f64::from_bits(0x3fc6574ebe8c1000),
        logctail: f64::from_bits(0x3d19cf8b2c3c2e78),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feac00000000000),
        logc: f64::from_bits(0x3fc6f0128b757000),
        logctail: f64::from_bits(0xbd25118de59c21e1),
    },
    PowLogTab {
        invc: f64::from_bits(0x3feaa00000000000),
        logc: f64::from_bits(0x3fc7898d85445000),
        logctail: f64::from_bits(0xbd1c661070914305),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fea600000000000),
        logc: f64::from_bits(0x3fc8beafeb390000),
        logctail: f64::from_bits(0xbd073d54aae92cd1),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fea400000000000),
        logc: f64::from_bits(0x3fc95a5adcf70000),
        logctail: f64::from_bits(0x3d07f22858a0ff6f),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fea000000000000),
        logc: f64::from_bits(0x3fca93ed3c8ae000),
        logctail: f64::from_bits(0xbd28724350562169),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9e00000000000),
        logc: f64::from_bits(0x3fcb31d8575bd000),
        logctail: f64::from_bits(0xbd0c358d4eace1aa),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9c00000000000),
        logc: f64::from_bits(0x3fcbd087383be000),
        logctail: f64::from_bits(0xbd2d4bc4595412b6),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9a00000000000),
        logc: f64::from_bits(0x3fcc6ffbc6f01000),
        logctail: f64::from_bits(0xbcf1ec72c5962bd2),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9600000000000),
        logc: f64::from_bits(0x3fcdb13db0d49000),
        logctail: f64::from_bits(0xbd2aff2af715b035),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9400000000000),
        logc: f64::from_bits(0x3fce530effe71000),
        logctail: f64::from_bits(0x3cc212276041f430),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9200000000000),
        logc: f64::from_bits(0x3fcef5ade4dd0000),
        logctail: f64::from_bits(0xbcca211565bb8e11),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe9000000000000),
        logc: f64::from_bits(0x3fcf991c6cb3b000),
        logctail: f64::from_bits(0x3d1bcbecca0cdf30),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8c00000000000),
        logc: f64::from_bits(0x3fd07138604d5800),
        logctail: f64::from_bits(0x3cf89cdb16ed4e91),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8a00000000000),
        logc: f64::from_bits(0x3fd0c42d67616000),
        logctail: f64::from_bits(0x3d27188b163ceae9),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8800000000000),
        logc: f64::from_bits(0x3fd1178e8227e800),
        logctail: f64::from_bits(0xbd2c210e63a5f01c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8600000000000),
        logc: f64::from_bits(0x3fd16b5ccbacf800),
        logctail: f64::from_bits(0x3d2b9acdf7a51681),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8400000000000),
        logc: f64::from_bits(0x3fd1bf99635a6800),
        logctail: f64::from_bits(0x3d2ca6ed5147bdb7),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe8200000000000),
        logc: f64::from_bits(0x3fd214456d0eb800),
        logctail: f64::from_bits(0x3d0a87deba46baea),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7e00000000000),
        logc: f64::from_bits(0x3fd2bef07cdc9000),
        logctail: f64::from_bits(0x3d2a9cfa4a5004f4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7c00000000000),
        logc: f64::from_bits(0x3fd314f1e1d36000),
        logctail: f64::from_bits(0xbd28e27ad3213cb8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7a00000000000),
        logc: f64::from_bits(0x3fd36b6776be1000),
        logctail: f64::from_bits(0x3d116ecdb0f177c8),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7800000000000),
        logc: f64::from_bits(0x3fd3c25277333000),
        logctail: f64::from_bits(0x3d183b54b606bd5c),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7600000000000),
        logc: f64::from_bits(0x3fd419b423d5e800),
        logctail: f64::from_bits(0x3d08e436ec90e09d),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7400000000000),
        logc: f64::from_bits(0x3fd4718dc271c800),
        logctail: f64::from_bits(0xbd2f27ce0967d675),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7200000000000),
        logc: f64::from_bits(0x3fd4c9e09e173000),
        logctail: f64::from_bits(0xbd2e20891b0ad8a4),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe7000000000000),
        logc: f64::from_bits(0x3fd522ae0738a000),
        logctail: f64::from_bits(0x3d2ebe708164c759),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe6e00000000000),
        logc: f64::from_bits(0x3fd57bf753c8d000),
        logctail: f64::from_bits(0x3d1fadedee5d40ef),
    },
    PowLogTab {
        invc: f64::from_bits(0x3fe6c00000000000),
        logc: f64::from_bits(0x3fd5d5bddf596000),
        logctail: f64::from_bits(0xbd0a0b2a08a465dc),
    },
];
