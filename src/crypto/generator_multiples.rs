// (2i + 1)G and (2i + 1) LAMBDA G for i below GENERATOR_TABLE, the generator
// tables of schnorr.rs, computed at compile time. Field and Point methods are
// not const, so this has its own plain arithmetic, used for nothing else. The
// test `generator_multiples_match` recomputes the tables with those methods.
static GENERATOR_MULTIPLES: [[Affine; GENERATOR_TABLE]; 2] = generator_multiples();

mod constant {
    use super::{FOLD, P, Wide, Words};

    pub(super) const fn add(a: Words, b: Words) -> Words {
        let mut out = [0; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            carry += a[i] as u128 + b[i] as u128;
            out[i] = carry as u64;
            carry >>= 64;
            i += 1;
        }
        reduce(out, carry as u64)
    }

    pub(super) const fn sub(a: Words, b: Words) -> Words {
        let mut out = [0; 4];
        let mut borrow = 0u128;
        let mut i = 0;
        while i < 4 {
            let difference = (a[i] as u128).wrapping_sub(b[i] as u128 + borrow);
            out[i] = difference as u64;
            borrow = difference >> 127;
            i += 1;
        }
        if borrow == 0 {
            return out;
        }
        // out is a - b + 2^256, so adding p modulo 2^256 leaves a - b + p.
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            carry += out[i] as u128 + P[i] as u128;
            out[i] = carry as u64;
            carry >>= 64;
            i += 1;
        }
        out
    }

    pub(super) const fn mul(a: Words, b: Words) -> Words {
        let mut product: Wide = [0; 8];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let mut j = 0;
            while j < 4 {
                carry += a[i] as u128 * b[j] as u128 + product[i + j] as u128;
                product[i + j] = carry as u64;
                carry >>= 64;
                j += 1;
            }
            product[i + 4] = carry as u64;
            i += 1;
        }
        let mut low = [0; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            carry += product[i] as u128 + product[i + 4] as u128 * FOLD as u128;
            low[i] = carry as u64;
            carry >>= 64;
            i += 1;
        }
        reduce(low, carry as u64)
    }

    // low + high 2^256, folding high in until nothing carries, below p.
    const fn reduce(mut low: Words, mut high: u64) -> Words {
        while high != 0 {
            let mut carry = high as u128 * FOLD as u128;
            let mut i = 0;
            while i < 4 {
                carry += low[i] as u128;
                low[i] = carry as u64;
                carry >>= 64;
                i += 1;
            }
            high = carry as u64;
        }
        if at_least_p(low) {
            let mut carry = FOLD as u128;
            let mut i = 0;
            while i < 4 {
                carry += low[i] as u128;
                low[i] = carry as u64;
                carry >>= 64;
                i += 1;
            }
        }
        low
    }

    const fn at_least_p(a: Words) -> bool {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if a[i] != P[i] {
                return a[i] > P[i];
            }
        }
        true
    }

    // a^(p-2), the inverse of a nonzero element.
    pub(super) const fn invert(a: Words) -> Words {
        let exponent = sub(P, [2, 0, 0, 0]);
        let mut result = [1, 0, 0, 0];
        let mut bit = 256;
        while bit > 0 {
            bit -= 1;
            result = mul(result, result);
            if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
                result = mul(result, a);
            }
        }
        result
    }
}

const fn generator_multiples() -> [[Affine; GENERATOR_TABLE]; 2] {
    use constant::{add, invert, mul, sub};
    let (gx, gy) = (GENERATOR.x.0, GENERATOR.y.0);
    // 2G, doubled in Jacobian coordinates from z = 1 and made affine.
    let xx = mul(gx, gx);
    let yy = mul(gy, gy);
    let s = mul(add(gx, gx), add(yy, yy));
    let m = add(add(xx, xx), xx);
    let x = sub(mul(m, m), add(s, s));
    let yyyy = mul(yy, yy);
    let yyyy8 = add(add(add(yyyy, yyyy), add(yyyy, yyyy)), add(add(yyyy, yyyy), add(yyyy, yyyy)));
    let y = sub(mul(m, sub(s, x)), yyyy8);
    let z_inverse = invert(add(gy, gy));
    let zz_inverse = mul(z_inverse, z_inverse);
    let (tx, ty) = (mul(x, zz_inverse), mul(y, mul(zz_inverse, z_inverse)));

    // (2i + 1)G in Jacobian coordinates, each the last plus 2G. No sum
    // meets 2G or its negation, as the multiples stay far below the order.
    let one = [1, 0, 0, 0];
    let mut xs = [gx; GENERATOR_TABLE];
    let mut ys = [gy; GENERATOR_TABLE];
    let mut zs = [one; GENERATOR_TABLE];
    let mut i = 1;
    while i < GENERATOR_TABLE {
        let (x, y, z) = (xs[i - 1], ys[i - 1], zs[i - 1]);
        let zz = mul(z, z);
        let h = sub(mul(tx, zz), x);
        let r = sub(mul(ty, mul(zz, z)), y);
        assert!(!matches!(h, [0, 0, 0, 0]), "a sum meets 2G");
        let hh = mul(h, h);
        let hhh = mul(h, hh);
        let v = mul(x, hh);
        let x3 = sub(sub(mul(r, r), hhh), add(v, v));
        ys[i] = sub(mul(r, sub(v, x3)), mul(y, hhh));
        xs[i] = x3;
        zs[i] = mul(z, h);
        i += 1;
    }

    // One inversion for every z: invert the product of all of them, then
    // peel one factor off at a time, last to first.
    let mut prefix = [one; GENERATOR_TABLE];
    let mut i = 1;
    while i < GENERATOR_TABLE {
        prefix[i] = mul(prefix[i - 1], zs[i - 1]);
        i += 1;
    }
    let mut inverse = invert(mul(prefix[GENERATOR_TABLE - 1], zs[GENERATOR_TABLE - 1]));
    let mut tables = [[GENERATOR; GENERATOR_TABLE]; 2];
    let mut i = GENERATOR_TABLE;
    while i > 0 {
        i -= 1;
        let z_inverse = mul(inverse, prefix[i]);
        inverse = mul(inverse, zs[i]);
        let zz_inverse = mul(z_inverse, z_inverse);
        let x = mul(xs[i], zz_inverse);
        let y = mul(ys[i], mul(zz_inverse, z_inverse));
        tables[0][i] = affine(x, y);
        tables[1][i] = affine(mul(x, BETA), y);
    }
    tables
}
