//! __sindf/__cosdf/__tandf: float trig kernels (computed in double);
//! port of musl src/math/__sindf.c, __cosdf.c, __tandf.c (origin:
//! FreeBSD msun k_sinf.c, k_cosf.c, k_tanf.c).

// origin: FreeBSD /usr/src/lib/msun/src/k_sinf.c, k_cosf.c, k_tanf.c
//
// Conversion to float by Ian Lance Taylor, Cygnus Support, ian@cygnus.com.
// Optimized by Bruce D. Evans. (k_cosf.c: Debugged and optimized.)
//
// ====================================================
// Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
// (k_tanf.c: Copyright 2004 Sun Microsystems, Inc.  All Rights Reserved.)
//
// Developed at SunPro, a Sun Microsystems, Inc. business.
// Permission to use, copy, modify, and distribute this
// software is freely granted, provided that this notice
// is preserved.
// ====================================================

/* |sin(x)/x - s(x)| < 2**-37.5 (~[-4.89e-12, 4.824e-12]). */
const S1: f64 = f64::from_bits(0xBFC5555554CBAC77); // -0x15555554cbac77.0p-55 = -0.166666666416265235595
const S2: f64 = f64::from_bits(0x3F811110896EFBB2); //  0x111110896efbb2.0p-59 =  0.0083333293858894631756
const S3: f64 = f64::from_bits(0xBF2A00F9E2CAE774); // -0x1a00f9e2cae774.0p-65 = -0.000198393348360966317347
const S4: f64 = f64::from_bits(0x3EC6CD878C3B46A7); //  0x16cd878c3b46a7.0p-71 =  0.0000027183114939898219064

/// musl `__sindf`: kernel sine for the float functions, computed in
/// double on the already-reduced argument.
pub(crate) fn k_sindf(x: f64) -> f32 {
    /* Try to optimize for parallel evaluation as in __tandf.c. */
    let z = x * x;
    let w = z * z;
    let r = S3 + z * S4;
    let s = z * x;
    ((x + s * (S1 + z * S2)) + s * w * r) as f32
}

/* |cos(x) - c(x)| < 2**-34.1 (~[-5.37e-11, 5.295e-11]). */
const C0: f64 = f64::from_bits(0xBFDFFFFFFD0C5E81); // -0x1ffffffd0c5e81.0p-54 = -0.499999997251031003120
const C1: f64 = f64::from_bits(0x3FA55553E1053A42); //  0x155553e1053a42.0p-57 =  0.0416666233237390631894
const C2: f64 = f64::from_bits(0xBF56C087E80F1E27); // -0x16c087e80f1e27.0p-62 = -0.00138867637746099294692
const C3: f64 = f64::from_bits(0x3EF99342E0EE5069); //  0x199342e0ee5069.0p-68 =  0.0000243904487962774090654

/// musl `__cosdf`: kernel cosine for the float functions, computed in
/// double on the already-reduced argument.
pub(crate) fn k_cosdf(x: f64) -> f32 {
    /* Try to optimize for parallel evaluation as in __tandf.c. */
    let z = x * x;
    let w = z * z;
    let r = C2 + z * C3;
    (((1.0 + z * C0) + w * C1) + (w * z) * r) as f32
}

/* |tan(x)/x - t(x)| < 2**-25.5 (~[-2e-08, 2e-08]). */
const T: [f64; 6] = [
    f64::from_bits(0x3FD5554D3418C99F), // 0x15554d3418c99f.0p-54 = 0.333331395030791399758
    f64::from_bits(0x3FC112FD38999F72), // 0x1112fd38999f72.0p-55 = 0.133392002712976742718
    f64::from_bits(0x3FAB54C91D865AFE), // 0x1b54c91d865afe.0p-57 = 0.0533812378445670393523
    f64::from_bits(0x3F991DF3908C33CE), // 0x191df3908c33ce.0p-58 = 0.0245283181166547278873
    f64::from_bits(0x3F685DADFCECF44E), // 0x185dadfcecf44e.0p-61 = 0.00297435743359967304927
    f64::from_bits(0x3F8362B9BF971BCD), // 0x1362b9bf971bcd.0p-59 = 0.00946564784943673166728
];

/// musl `__tandf`: kernel tangent for the float functions, computed
/// in double on the already-reduced argument; `odd != 0` selects
/// `-1/tan`.
pub(crate) fn k_tandf(x: f64, odd: i32) -> f32 {
    let z = x * x;
    /*
     * Split up the polynomial into small independent terms to give
     * opportunities for parallel evaluation.  The chosen splitting is
     * micro-optimized for Athlons (XP, X64).  It costs 2 multiplications
     * relative to Horner's method on sequential machines.
     *
     * We add the small terms from lowest degree up for efficiency on
     * non-sequential machines (the lowest degree terms tend to be ready
     * earlier).  Apart from this, we don't care about order of
     * operations, and don't need to to care since we have precision to
     * spare.  However, the chosen splitting is good for accuracy too,
     * and would give results as accurate as Horner's method if the
     * small terms were added from highest degree down.
     */
    let mut r = T[4] + z * T[5];
    let t = T[2] + z * T[3];
    let w = z * z;
    let s = z * x;
    let u = T[0] + z * T[1];
    r = (x + s * u) + (s * w) * (t + w * r);
    (if odd != 0 { -1.0 / r } else { r }) as f32
}
