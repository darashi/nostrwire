// BIP-340 verification. All inputs to the group arithmetic are public.
use super::{Sha256, modinv};
use core::cmp::Ordering;
use core::ops::{Add, Mul, Sub};

type Words = [u64; 4]; // Little-endian limbs.
type Wide = [u64; 8]; // Products, and signed values in two's complement.
const FOLD: u64 = 0x1000003d1; // 2^256 == 2^32 + 977 (mod p).
const P: Words = [0xfffffffefffffc2f, u64::MAX, u64::MAX, u64::MAX];
const ORDER: Words = [
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    u64::MAX,
];

fn words(bytes: &[u8]) -> Words {
    let mut out = [0; 4];
    for (word, chunk) in out.iter_mut().rev().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    out
}

fn cmp(a: Words, b: Words) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

#[inline(always)]
fn add_words<const N: usize>(a: [u64; N], b: [u64; N]) -> ([u64; N], u64) {
    let mut out = [0; N];
    let mut carry = 0u128;
    for (i, word) in out.iter_mut().enumerate() {
        carry += u128::from(a[i]) + u128::from(b[i]);
        *word = carry as u64;
        carry >>= 64;
    }
    (out, carry as u64)
}

fn subtract(a: Words, b: Words) -> (Words, bool) {
    let mut out = [0; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(u64::from(borrow));
        out[i] = v;
        borrow = b1 || b2;
    }
    (out, borrow)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Field(Words);

impl Field {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);

    // Reduces any 512-bit value. Folding the high half twice leaves a value
    // below 2^256 + 2^67. Whether that carried past 2^256 or is at least p,
    // adding FOLD modulo 2^256 subtracts p once.
    fn reduce_wide(wide: [u64; 8]) -> Self {
        let mut low = [0; 4];
        let mut carry = 0u128;
        for (i, word) in low.iter_mut().enumerate() {
            carry += u128::from(wide[i]) + u128::from(wide[i + 4]) * u128::from(FOLD);
            *word = carry as u64;
            carry >>= 64;
        }
        let mut carry = u128::from(carry as u64) * u128::from(FOLD);
        for word in &mut low {
            carry += u128::from(*word);
            *word = carry as u64;
            carry >>= 64;
        }
        let mut reduced = [0; 4];
        let mut fold_carry = u128::from(FOLD);
        for (word, low) in reduced.iter_mut().zip(low) {
            fold_carry += u128::from(low);
            *word = fold_carry as u64;
            fold_carry >>= 64;
        }
        Self(if carry | fold_carry != 0 {
            reduced
        } else {
            low
        })
    }

    #[inline(always)]
    fn square(self) -> Self {
        // Each of the six products above the diagonal occurs twice.
        let cross = product_terms::<true>(self.0, self.0);
        let mut diagonal = [0; 8];
        for (i, x) in self.0.into_iter().enumerate() {
            let square = u128::from(x) * u128::from(x);
            diagonal[2 * i] = square as u64;
            diagonal[2 * i + 1] = (square >> 64) as u64;
        }
        Self::reduce_wide(wide_add(wide_add(cross, cross), diagonal))
    }

    fn squares(mut self, count: usize) -> Self {
        for _ in 0..count {
            self = self.square();
        }
        self
    }

    // Add p for odd inputs before shifting the 257-bit sum right.
    fn half(self) -> Self {
        let mask = (self.0[0] & 1).wrapping_neg();
        let ([a, b, c, d], carry) = add_words(self.0, P.map(|word| word & mask));
        Self([
            (a >> 1) | (b << 63),
            (b >> 1) | (c << 63),
            (c >> 1) | (d << 63),
            (d >> 1) | (carry << 63),
        ])
    }

    fn twice(self) -> Self {
        self + self
    }

    // The inverse of a nonzero element in variable time, by the safegcd
    // algorithm of Bernstein and Yang as in libsecp256k1's modinv64_var: about
    // a tenth of the cost of exponentiation.
    fn inverse_var(self) -> Self {
        Self(modinv::inverse(self.0))
    }

    // self^(p-2), the inverse of a nonzero element.
    #[cfg(test)]
    fn invert(self) -> Self {
        let exponent = subtract(P, [2, 0, 0, 0]).0;
        let mut result = Self::ONE;
        for bit in (0..256).rev() {
            result = result.square();
            if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
                result = result * self;
            }
        }
        result
    }
}

// Add and Sub reduce without branching. Their reductions turn on
// a carry or borrow past 2^256, which for elements near p is about as likely
// as not, so as branches they mispredicted about half the time and made
// verifying signatures by many keys about a sixth slower.
impl Add for Field {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let (sum, carry) = add_words(self.0, rhs.0);
        // The sum is below 2p. Adding FOLD modulo 2^256 subtracts p, which
        // is due when the sum carried or the addition carries.
        let mut reduced = [0; 4];
        let mut fold_carry = u128::from(FOLD);
        for (word, sum) in reduced.iter_mut().zip(sum) {
            fold_carry += u128::from(sum);
            *word = fold_carry as u64;
            fold_carry >>= 64;
        }
        let mask = 0u64.wrapping_sub(carry | fold_carry as u64);
        Self(core::array::from_fn(|i| reduced[i] & mask | sum[i] & !mask))
    }
}

impl Sub for Field {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        // Subtracting FOLD modulo 2^256 adds p back after a borrow.
        let (diff, borrowed) = subtract(self.0, rhs.0);
        let fold = u64::from(borrowed).wrapping_mul(FOLD);
        Self(subtract(diff, [fold, 0, 0, 0]).0)
    }
}

impl Mul for Field {
    type Output = Self;
    // Out of line, every product passes its limbs through memory, which made
    // verification about a quarter slower.
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self::reduce_wide(product(self.0, rhs.0))
    }
}

#[inline(always)]
fn product(a: Words, b: Words) -> Wide {
    product_terms::<false>(a, b)
}

#[inline(always)]
fn product_terms<const ABOVE_DIAGONAL: bool>(a: Words, b: Words) -> Wide {
    let mut product = [0u64; 8];
    for (i, a) in a.into_iter().enumerate() {
        let mut carry = 0u128;
        let start = if ABOVE_DIAGONAL { i + 1 } else { 0 };
        for j in start..4 {
            carry += u128::from(a) * u128::from(b[j]) + u128::from(product[i + j]);
            product[i + j] = carry as u64;
            carry >>= 64;
        }
        product[i + 4] = carry as u64;
    }
    product
}

#[derive(Clone, Copy)]
struct Affine {
    x: Field,
    y: Field,
}

const GENERATOR: Affine = Affine {
    x: Field([
        0x59f2815b16f81798,
        0x029bfcdb2dce28d9,
        0x55a06295ce870b07,
        0x79be667ef9dcbbac,
    ]),
    y: Field([
        0x9c47d08ffb10d4b8,
        0xfd17b448a6855419,
        0x5da4fbfc0e1108a8,
        0x483ada7726a3c465,
    ]),
};

impl Affine {
    fn lift_x(x: Words) -> Option<Self> {
        if cmp(x, P).is_ge() {
            return None;
        }
        let x = Field(x);
        let c = x.square() * x + Field([7, 0, 0, 0]);
        // c^((p+1)/4) is a square root if one exists. Build the runs of
        // ones in that exponent using x_k = c^(2^k - 1).
        let x2 = c.square() * c;
        let x3 = x2.square() * c;
        let x6 = x3.squares(3) * x3;
        let x9 = x6.squares(3) * x3;
        let x11 = x9.squares(2) * x2;
        let x22 = x11.squares(11) * x11;
        let x44 = x22.squares(22) * x22;
        let x88 = x44.squares(44) * x44;
        let x176 = x88.squares(88) * x88;
        let x220 = x176.squares(44) * x44;
        let x223 = x220.squares(3) * x3;
        // Binary exponent: 223 ones, 0, 22 ones, 0000, 11, 00.
        let mut y = ((x223.squares(23) * x22).squares(6) * x2).squares(2);
        if y.square() != c {
            return None;
        }
        if y.0[0] & 1 != 0 {
            y = Field::ZERO - y;
        }
        Some(Self { x, y })
    }

    fn negate(self) -> Self {
        Self {
            x: self.x,
            y: Field::ZERO - self.y,
        }
    }

    // LAMBDA times the point, which on this curve only scales x by BETA.
    fn endomorphism(self) -> Self {
        Self {
            x: self.x * Field(BETA),
            y: self.y,
        }
    }
}

// Jacobian coordinates represent (X/Z^2, Y/Z^3). Z=0 denotes infinity.
#[derive(Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
}

impl Point {
    const INFINITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ZERO,
    };

    fn from_affine(point: Affine) -> Self {
        Self {
            x: point.x,
            y: point.y,
            z: Field::ONE,
        }
    }

    // Only for points other than infinity.
    #[cfg(test)]
    fn to_affine(self) -> Affine {
        let inverse = self.z.invert();
        let inverse_squared = inverse.square();
        Affine {
            x: self.x * inverse_squared,
            y: self.y * (inverse_squared * inverse),
        }
    }

    fn double(self) -> Self {
        let xx = self.x.square();
        let yy = self.y.square();
        // Use 3X²/2 and YZ for the tangent in place of 3X² and 2YZ.
        // This scales the result's X, Y and Z by 1/4, 1/8 and 1/2.
        let s = self.x * yy;
        let m = xx + xx.half();
        let x = m.square() - s.twice();
        let y = m * (s - x) - yy.square();
        Self {
            x,
            y,
            z: self.y * self.z,
        }
    }

    fn add_affine(self, other: Affine) -> Self {
        if self.z == Field::ZERO {
            return Self {
                x: other.x,
                y: other.y,
                z: Field::ONE,
            };
        }
        let zz = self.z.square();
        let h = other.x * zz - self.x;
        let r = other.y * (zz * self.z) - self.y;
        if h == Field::ZERO {
            return if r == Field::ZERO {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let hh = h.square();
        let hhh = h * hh;
        let v = self.x * hh;
        let x = r.square() - hhh - v.twice();
        let y = r * (v - x) - self.y * hhh;
        Self {
            x,
            y,
            z: self.z * h,
        }
    }

    // add_affine for a point whose z coordinate is 1 / scale rather than 1,
    // as in libsecp256k1's secp256k1_gej_add_zinv_var.
    fn add_scaled(self, other: Affine, scale: Field) -> Self {
        if self.z == Field::ZERO {
            let scale_squared = scale.square();
            return Self {
                x: other.x * scale_squared,
                y: other.y * (scale_squared * scale),
                z: Field::ONE,
            };
        }
        let z = self.z * scale;
        let zz = z.square();
        let h = other.x * zz - self.x;
        let r = other.y * (zz * z) - self.y;
        if h == Field::ZERO {
            return if r == Field::ZERO {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let hh = h.square();
        let hhh = h * hh;
        let v = self.x * hh;
        let x = r.square() - hhh - v.twice();
        let y = r * (v - x) - self.y * hhh;
        Self {
            x,
            y,
            z: self.z * h,
        }
    }
}

// The endomorphism (x, y) -> (BETA x, y) multiplies points by LAMBDA. The
// constants, the lattice basis (A1, -B1) and (A2, B2) of pairs (a, b) with
// a + b LAMBDA = 0 mod n, and G1 = round(2^384 B2 / n) and
// G2 = round(2^384 B1 / n) are those of libsecp256k1, derived again by
// extended Euclid (Guide to Elliptic Curve Cryptography, algorithm 3.74).
// The tests check that the endomorphism multiplies by LAMBDA, that the
// halves of a split recombine and that they stay below 2^128.
const BETA: Words = [
    0xc1396c28719501ee,
    0x9cf0497512f58995,
    0x6e64479eac3434e9,
    0x7ae96a2b657c0710,
];
const A1: Words = [0xe86c90e49284eb15, 0x3086d221a7d46bcd, 0, 0];
const B1: Words = [0x6f547fa90abfe4c3, 0xe4437ed6010e8828, 0, 0];
const A2: Words = [0x57c1108d9d44cfd8, 0x14ca50f7a8e2f3f6, 1, 0];
const B2: Words = A1;
const G1: Words = [
    0xe893209a45dbb031,
    0x3daa8a1471e8ca7f,
    0xe86c90e49284eb15,
    0x3086d221a7d46bcd,
];
const G2: Words = [
    0x1571b4ae8ac47f71,
    0x221208ac9df506c6,
    0x6f547fa90abfe4c4,
    0xe4437ed6010e8828,
];

#[inline(always)]
fn wide_add(a: Wide, b: Wide) -> Wide {
    add_words(a, b).0
}

fn wide_negate(a: Wide) -> Wide {
    wide_add(a.map(|word| !word), [1, 0, 0, 0, 0, 0, 0, 0])
}

fn widen(a: Words) -> Wide {
    [a[0], a[1], a[2], a[3], 0, 0, 0, 0]
}

// round(k g / 2^384), below 2^128 for a 256-bit g.
fn rounded_quotient(k: Words, g: Words) -> Words {
    let rounded = wide_add(product(k, g), [0, 0, 0, 0, 0, 1 << 63, 0, 0]);
    [rounded[6], rounded[7], 0, 0]
}

// Split any 256-bit k into k1 + k2 LAMBDA = k mod n, each returned as whether
// it is negative and its magnitude. c1 and c2 are b k / n within 1/2 + 2^-129,
// and a1 b2 - a2 b1 = n cancels k, so |k1| <= (A1 + A2) (1/2 + 2^-129)
// < 2^127.35 and |k2| <= (B1 + B2) (1/2 + 2^-129) < 2^127.12.
fn split(k: Words) -> [(bool, u128); 2] {
    let c1 = rounded_quotient(k, G1);
    let c2 = rounded_quotient(k, G2);
    let k1 = wide_add(
        widen(k),
        wide_negate(wide_add(product(c1, A1), product(c2, A2))),
    );
    let k2 = wide_add(product(c1, B1), wide_negate(product(c2, B2)));
    [k1, k2].map(|half| {
        let negative = half[7] >> 63 == 1;
        let magnitude = if negative { wide_negate(half) } else { half };
        assert!(magnitude[2..] == [0; 6], "the halves are short");
        (
            negative,
            u128::from(magnitude[0]) | u128::from(magnitude[1]) << 64,
        )
    })
}

// Odd digits below 2^(WIDTH - 1) in absolute value whose nonzero entries are
// at least WIDTH apart, so a 128-bit scalar needs about 128 / (WIDTH + 1)
// additions of odd multiples.
fn window_digits<const WIDTH: u32>(k: u128) -> [i16; 129] {
    let mut digits = [0; 129];
    let mut rest = k;
    for digit in &mut digits {
        if rest == 0 {
            break;
        }
        if rest & 1 == 1 {
            let low = (rest & ((1 << WIDTH) - 1)) as i16;
            let value = if low >= 1 << (WIDTH - 1) {
                low - (1 << WIDTH)
            } else {
                low
            };
            *digit = value;
            // Subtract the digit and halve. Both are odd, so this is half of
            // rest - 1 less half of value - 1, which cannot overflow.
            let half = (value - 1) / 2;
            rest = (rest >> 1).wrapping_sub(half as i128 as u128);
        } else {
            rest >>= 1;
        }
    }
    digits
}

// (2i + 1)G and (2i + 1) LAMBDA G for the digits of window_digits.
include!("generator_multiples.rs");

const fn affine(x: Words, y: Words) -> Affine {
    Affine {
        x: Field(x),
        y: Field(y),
    }
}

pub(crate) fn verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let s = words(&sig[32..]);
    if cmp(s, ORDER).is_ge() {
        return false;
    }
    let r = words(&sig[..32]);
    if cmp(r, P).is_ge() {
        return false;
    }
    let Some(public_key) = Affine::lift_x(words(key)) else {
        return false;
    };

    let mut challenge = Sha256::bip340_challenge();
    challenge.update(&sig[..32]);
    challenge.update(key);
    challenge.update(msg);
    let e = words(&challenge.finish());
    // R must have an even y and the x coordinate r, which needs it affine
    // but not r lifted to a point.
    let sum = combination(s, e, public_key);
    if sum.z == Field::ZERO {
        return false;
    }
    let inverse = sum.z.inverse_var();
    let inverse_squared = inverse.square();
    let y = sum.y * (inverse_squared * inverse);
    y.0[0] & 1 == 0 && sum.x * inverse_squared == Field(r)
}

// sG - eP as s1 G + s2 LAMBDA G - e1 P - e2 LAMBDA P, whose scalars are
// half as long, so the sum needs half the doublings.
fn combination(s: Words, e: Words, public_key: Affine) -> Point {
    let generator_tables = &GENERATOR_MULTIPLES;
    let (key_table, scale) = odd_multiples(public_key);
    let key_tables = [key_table, key_table.map(Affine::endomorphism)];
    let generator_terms = split(s)
        .map(|(negative, magnitude)| (negative, window_digits::<{ GENERATOR_WIDTH }>(magnitude)));
    // The key terms are subtracted, so their signs flip.
    let key_terms = split(e)
        .map(|(negative, magnitude)| (!negative, window_digits::<{ KEY_WIDTH }>(magnitude)));
    let multiple = |table: &[Affine], digit: i16, negative: bool| {
        let multiple = table[usize::from(digit.unsigned_abs() / 2)];
        if (digit < 0) != negative {
            multiple.negate()
        } else {
            multiple
        }
    };
    // The sum is kept in the coordinates in which the key table is affine,
    // where z coordinates are 1 / scale of those of real points.
    let mut sum = Point::INFINITY;
    // The digits of a magnitude below 2^128 end at index 128, which window
    // digits reach when a negative digit carries out of the top.
    for i in (0..129).rev() {
        sum = sum.double();
        for (table, (negative, digits)) in generator_tables.iter().zip(&generator_terms) {
            let digit = digits[i];
            if digit != 0 {
                sum = sum.add_scaled(multiple(table, digit, *negative), scale);
            }
        }
        for (table, (negative, digits)) in key_tables.iter().zip(&key_terms) {
            let digit = digits[i];
            if digit != 0 {
                sum = sum.add_affine(multiple(table, digit, *negative));
            }
        }
    }
    Point {
        z: sum.z * scale,
        ..sum
    }
}

// Wider generator digits mean fewer additions but larger tables, two of
// GENERATOR_TABLE points: 128 KiB at 12, where verification was 4% faster
// than at 8 with 8 KiB, and 2% slower than at 14 with 512 KiB.
const GENERATOR_WIDTH: u32 = 12;
const GENERATOR_TABLE: usize = 1 << (GENERATOR_WIDTH - 2);
const KEY_WIDTH: u32 = 5;
const KEY_TABLE: usize = 1 << (KEY_WIDTH - 2);

// The odd multiples P, 3P, ..., 15P for window digits of KEY_WIDTH, without
// an inversion. They are affine on the isomorphic curve in which 2P is affine,
// and then brought to one common z coordinate, the returned scale, and
// returned as affine in those coordinates (libsecp256k1's "effective affine").
// Point must not be infinity.
fn odd_multiples(point: Affine) -> ([Affine; KEY_TABLE], Field) {
    let twice = Point::from_affine(point).double();
    let twice_affine = Affine {
        x: twice.x,
        y: twice.y,
    };
    let zz = twice.z.square();
    let first = Point {
        x: point.x * zz,
        y: point.y * (zz * twice.z),
        z: Field::ONE,
    };
    let mut points = [first; KEY_TABLE];
    for i in 1..KEY_TABLE {
        points[i] = points[i - 1].add_affine(twice_affine);
    }
    // The z coordinate of each point is that of the previous times h, which
    // is recomputed from the previous point. Going backwards, the product of
    // these ratios brings each point to the z coordinate of the last.
    let mut table = [GENERATOR; KEY_TABLE];
    let mut ratio = Field::ONE;
    for i in (0..KEY_TABLE).rev() {
        if i < KEY_TABLE - 1 {
            let previous = points[i];
            ratio = ratio * (twice_affine.x * previous.z.square() - previous.x);
        }
        let ratio_squared = ratio.square();
        table[i] = Affine {
            x: points[i].x * ratio_squared,
            y: points[i].y * (ratio_squared * ratio),
        };
    }
    (table, points[KEY_TABLE - 1].z * twice.z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::unhex;
    use crate::prelude::*;

    const LAMBDA: Words = [
        0xdf02967c1b23bd72,
        0x122e22ea20816678,
        0xa5261c028812645a,
        0x5363ad4cc05c30e0,
    ];

    #[test]
    fn generator_multiples_match() {
        let twice = Point::from_affine(GENERATOR).double().to_affine();
        let mut point = GENERATOR;
        for i in 0..GENERATOR_TABLE {
            for (table, expected) in GENERATOR_MULTIPLES
                .iter()
                .zip([point, point.endomorphism()])
            {
                assert!(
                    table[i].x == expected.x && table[i].y == expected.y,
                    "entry {i}"
                );
            }
            point = Point::from_affine(point).add_affine(twice).to_affine();
        }
    }

    fn random_scalars(count: usize) -> Vec<Words> {
        let half = [
            0xdfe92f46681b20a0,
            0x5d576e7357a4501d,
            u64::MAX,
            u64::MAX >> 1,
        ];
        let mut scalars = vec![
            [0; 4],
            [1, 0, 0, 0],
            [2, 0, 0, 0],
            subtract(ORDER, [1, 0, 0, 0]).0,
            half,
            subtract(half, [u64::MAX, 0, 0, 0]).0,
            LAMBDA,
            subtract(ORDER, LAMBDA).0,
            [0, 0, 1, 0],
            [u64::MAX, u64::MAX, 0, 0],
            [0, 0, 0, 1 << 63],
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        while scalars.len() < count {
            let words = core::array::from_fn(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            });
            if cmp(words, ORDER).is_lt() {
                scalars.push(words);
            }
        }
        scalars
    }

    // Double-and-add over plain binary digits, sharing no code with verify's
    // windows and tables.
    fn multiply(point: Affine, scalar: Words) -> Point {
        let mut sum = Point::INFINITY;
        for bit in (0..256).rev() {
            sum = sum.double();
            if scalar[bit / 64] >> (bit % 64) & 1 == 1 {
                sum = sum.add_affine(point);
            }
        }
        sum
    }

    fn same(a: Affine, b: Affine) -> bool {
        a.x == b.x && a.y == b.y
    }

    // The windows, tables, halves and signs of combination against plain
    // double-and-add, with e at and above n, which hashes almost never give
    // and split takes unreduced.
    #[test]
    fn combination_matches_double_and_add() {
        let scalars = random_scalars(120);
        // n, n + x for x below 2^128, and 2^256 - 1.
        let mut extra = vec![ORDER, [u64::MAX; 4]];
        extra.extend(scalars[1..20].iter().map(|k| {
            let sum = wide_add(widen(ORDER), widen([k[0], k[1], 0, 0]));
            [sum[0], sum[1], sum[2], sum[3]]
        }));
        let keys: Vec<Affine> = scalars[1..6]
            .iter()
            .map(|&k| multiply(GENERATOR, k).to_affine())
            .collect();
        for (i, &s) in scalars.iter().enumerate() {
            let key = keys[i % keys.len()];
            for e in [scalars[(i * 7 + 3) % scalars.len()], extra[i % extra.len()]] {
                let expected = multiply(GENERATOR, s);
                let minus_e_key = multiply(key.negate(), e);
                let expected = match (expected.z == Field::ZERO, minus_e_key.z == Field::ZERO) {
                    (true, _) => minus_e_key,
                    (_, true) => expected,
                    _ => expected.add_affine(minus_e_key.to_affine()),
                };
                let actual = combination(s, e, key);
                assert_eq!(actual.z == Field::ZERO, expected.z == Field::ZERO);
                if expected.z != Field::ZERO {
                    assert!(
                        same(actual.to_affine(), expected.to_affine()),
                        "{s:x?} {e:x?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_endomorphism_multiplies_by_lambda() {
        let image = multiply(GENERATOR, LAMBDA).to_affine();
        assert!(same(image, GENERATOR.endomorphism()));
        let point = multiply(GENERATOR, [12345, 0, 0, 0]).to_affine();
        assert!(same(
            multiply(point, LAMBDA).to_affine(),
            point.endomorphism()
        ));
    }

    #[test]
    fn split_halves_are_short() {
        let above_order = [ORDER, [u64::MAX; 4], [0, 0, 0, u64::MAX]];
        for k in random_scalars(100_000).into_iter().chain(above_order) {
            // split asserts that each half fits in 128 bits.
            split(k);
        }
    }

    #[test]
    fn split_halves_recombine_to_the_scalar() {
        for k in random_scalars(200).into_iter().skip(1) {
            let [(negative1, k1), (negative2, k2)] = split(k)
                .map(|(negative, half)| (negative, [half as u64, (half >> 64) as u64, 0, 0]));
            let signed = |point: Affine, negative: bool| {
                if negative { point.negate() } else { point }
            };
            let first = multiply(signed(GENERATOR, negative1), k1);
            let second = multiply(signed(GENERATOR.endomorphism(), negative2), k2);
            let sum = if second.z == Field::ZERO {
                first
            } else {
                first.add_affine(second.to_affine())
            };
            assert!(
                same(sum.to_affine(), multiply(GENERATOR, k).to_affine()),
                "{k:x?}"
            );
        }
    }

    // Rebuild each scalar from its digits. Digit 128 adds 2^128, which the
    // wrapping 128-bit sum drops, so it is checked against the sum's carry.
    #[test]
    fn digits_rebuild_the_scalar() {
        let mut scalars = vec![
            0,
            1,
            3,
            0x7f,
            0x80,
            0xff,
            1 << 127,
            u128::MAX,
            u128::MAX - 1,
            u128::MAX / 3,
            u128::MAX / 3 * 2,
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        while scalars.len() < 5000 {
            scalars.push(u128::from(next()) << 64 | u128::from(next()));
        }
        for k in scalars {
            for (digits, largest, gap) in [
                (
                    window_digits::<{ KEY_WIDTH }>(k),
                    (1 << (KEY_WIDTH - 1)) - 1,
                    KEY_WIDTH as usize,
                ),
                (
                    window_digits::<{ GENERATOR_WIDTH }>(k),
                    (1 << (GENERATOR_WIDTH - 1)) - 1,
                    GENERATOR_WIDTH as usize,
                ),
            ] {
                // The sum in 136 bits: a 128-bit low part and a signed high part.
                let (mut low, mut high) = (0u128, 0i64);
                for (i, &digit) in digits.iter().enumerate() {
                    assert!(digit == 0 || digit % 2 != 0 && digit.unsigned_abs() <= largest);
                    if i == 128 {
                        high += i64::from(digit);
                        continue;
                    }
                    let term = (i128::from(digit) << i) as u128;
                    let (sum, carry) = low.overflowing_add(term);
                    low = sum;
                    high += i64::from(carry) - i64::from(digit < 0);
                }
                assert_eq!((low, high), (k, 0), "{k:x}");
                let nonzero: Vec<_> = (0..129).filter(|&i| digits[i] != 0).collect();
                assert!(
                    nonzero.windows(2).all(|pair| pair[1] - pair[0] >= gap),
                    "{k:x}"
                );
            }
        }
    }

    // The reduction before reduce_wide: fold the high half once, then fold
    // what carried out until nothing does.
    fn reference_reduce_wide(wide: [u64; 8]) -> Field {
        let mut low = [0; 4];
        let mut carry = 0u128;
        for (i, word) in low.iter_mut().enumerate() {
            carry += u128::from(wide[i]) + u128::from(wide[i + 4]) * u128::from(FOLD);
            *word = carry as u64;
            carry >>= 64;
        }
        let mut high = carry as u64;
        while high != 0 {
            let mut carry = u128::from(high) * u128::from(FOLD);
            for word in &mut low {
                carry += u128::from(*word);
                *word = carry as u64;
                carry >>= 64;
            }
            high = carry as u64;
        }
        if cmp(low, P).is_ge() {
            low = subtract(low, P).0;
        }
        Field(low)
    }

    // Elements near 0, near p and with high limbs set, plus pseudo-random ones.
    fn field_samples() -> Vec<Field> {
        let below_p = |delta: u64| Field(subtract(P, [delta, 0, 0, 0]).0);
        let mut samples: Vec<Field> = [0, 1, 2, FOLD - 1, FOLD, FOLD + 1, u64::MAX]
            .map(|word| Field([word, 0, 0, 0]))
            .into();
        samples.extend([1, 2, 3, FOLD - 1, FOLD, FOLD + 1, 1 << 40].map(below_p));
        samples.push(Field([0, 0, 0, 1 << 63]));
        samples.push(Field([0, 0, 1, 0]));
        samples.push(Field([u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1]));
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        while samples.len() < 300 {
            let words = core::array::from_fn(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            });
            if cmp(words, P).is_lt() {
                samples.push(Field(words));
            }
        }
        samples
    }

    #[test]
    fn field_halves_are_reduced_and_double_back() {
        for a in field_samples() {
            let half = a.half();
            assert!(cmp(half.0, P).is_lt());
            assert!(half.twice() == a, "{:x?}", a.0);
        }
    }

    #[test]
    fn field_squares_match_multiplication() {
        for a in field_samples() {
            assert!(a.square() == a * a, "{:x?}", a.0);
        }
    }

    #[test]
    fn field_multiplication_matches_the_reference_reduction() {
        let samples = field_samples();
        for &a in &samples {
            for &b in &samples {
                let reduced = a * b;
                assert!(reduced == reference_reduce_wide(product(a.0, b.0)));
                assert!(cmp(reduced.0, P).is_lt());
            }
        }
    }

    // The branchless reductions of Add and Sub against the reference reduction
    // of the plain sum, and against each other.
    #[test]
    fn addition_and_subtraction_match_the_reference_reduction() {
        let samples = field_samples();
        for &a in &samples {
            for &b in &samples {
                let sum = a + b;
                assert!(sum == reference_reduce_wide(wide_add(widen(a.0), widen(b.0))));
                assert!(cmp(sum.0, P).is_lt());
                let difference = a - b;
                assert!(cmp(difference.0, P).is_lt());
                assert!(difference + b == a);
            }
        }
    }

    // Every sample but zero, and its inverse, have the product one, with
    // the same inverse by exponentiation.
    #[test]
    fn variable_time_inverses_match_exponentiation() {
        for a in field_samples() {
            if a == Field::ZERO {
                continue;
            }
            let inverse = a.inverse_var();
            assert!(inverse == a.invert(), "{:x?}", a.0);
            assert!(a * inverse == Field::ONE);
        }
    }

    // After the first fold the low half is all ones and FOLD / 2 carried out,
    // so the second fold carries past 2^256. A low half of p and above, and
    // all ones throughout, take the other paths to the final subtraction.
    #[test]
    fn wide_reduction_carries_past_2_256_and_subtracts_p() {
        let max = u64::MAX;
        for wide in [
            [max, max, max, (1 << 63) - 1, 0, 0, 0, 1 << 63],
            [P[0], P[1], P[2], P[3], 0, 0, 0, 0],
            [P[0] + 5, P[1], P[2], P[3], 0, 0, 0, 0],
            [max; 8],
        ] {
            let reduced = Field::reduce_wide(wide);
            assert!(reduced == reference_reduce_wide(wide), "{wide:x?}");
            assert!(cmp(reduced.0, P).is_lt());
        }
    }

    #[test]
    fn bip340_verification_vectors() {
        // Verification inputs from bitcoin/bips, bip-0340/test-vectors.csv.
        for (index, row) in include_str!("../../tests/data/bip340.tsv")
            .lines()
            .enumerate()
        {
            let fields: Vec<_> = row.split('\t').collect();
            let key = unhex(fields[0]).unwrap();
            let sig = unhex(fields[2]).unwrap();
            let msg: Vec<_> = fields[1]
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| unhex::<1>(core::str::from_utf8(pair).unwrap()).unwrap()[0])
                .collect();
            assert_eq!(
                verify(&key, &msg, &sig),
                fields[3] == "TRUE",
                "vector {index}"
            );
        }
    }
}
