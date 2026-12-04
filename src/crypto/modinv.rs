// Variable-time inversion modulo the secp256k1 field prime by the safegcd
// algorithm of Bernstein and Yang, following libsecp256k1's modinv64 with
// Pornin's variable-time divsteps. Only public values are inverted.
//
// Numbers are signed and held in five limbs of 62 bits, with any sign in the
// top limb. Each round of 62 divsteps reduces to a 2x2 matrix, applied to f
// and g, which shrink towards gcd(p, x) = 1, and to d and e, which track the
// inverse modulo p.

type Signed62 = [i64; 5];

const M62: u64 = u64::MAX >> 2;
// p = 2^256 - 2^32 - 977 in limbs, and p^-1 modulo 2^62.
const MODULUS: Signed62 = [-0x1000003d1, 0, 0, 0, 256];
const MODULUS_INV62: u64 = 0x27c7f6e22ddacacf;

// The transition matrix of a round, scaled by 2^62.
struct Matrix {
    u: i64,
    v: i64,
    q: i64,
    r: i64,
}

// Up to 62 divsteps on the low bits of f and g, skipping runs of zeros in g at
// once and eliminating up to the low bits that eta allows in each step.
fn divsteps(mut eta: i64, f0: u64, g0: u64) -> (i64, Matrix) {
    let (mut u, mut v, mut q, mut r) = (1u64, 0u64, 0u64, 1u64);
    let (mut f, mut g) = (f0, g0);
    let mut i = 62;
    loop {
        let zeros = (g | u64::MAX << i).trailing_zeros();
        g >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= i64::from(zeros);
        i -= zeros;
        if i == 0 {
            break;
        }
        let w = if eta < 0 {
            eta = -eta;
            (f, g) = (g, f.wrapping_neg());
            (u, q) = (q, u.wrapping_neg());
            (v, r) = (r, v.wrapping_neg());
            let limit = (eta as u32 + 1).min(i);
            let mask = u64::MAX >> (64 - limit) & 63;
            // f * g * (f^2 - 2) is -g / f modulo 64.
            f.wrapping_mul(g)
                .wrapping_mul(f.wrapping_mul(f).wrapping_sub(2))
                & mask
        } else {
            let limit = (eta as u32 + 1).min(i);
            let mask = u64::MAX >> (64 - limit) & 15;
            // f + ((f + 1) & 4) * 2 is 1 / f modulo 16.
            let inverse = f.wrapping_add((f.wrapping_add(1) & 4) << 1);
            inverse.wrapping_neg().wrapping_mul(g) & mask
        };
        g = g.wrapping_add(f.wrapping_mul(w));
        q = q.wrapping_add(u.wrapping_mul(w));
        r = r.wrapping_add(v.wrapping_mul(w));
    }
    let matrix = Matrix {
        u: u as i64,
        v: v as i64,
        q: q as i64,
        r: r as i64,
    };
    (eta, matrix)
}

// (d, e) = matrix (d, e) / 2^62 modulo p, adding multiples of p that make the
// low 62 bits zero. Inputs and outputs are in (-2p, p).
fn update_de(d: &mut Signed62, e: &mut Signed62, t: &Matrix) {
    let sd = d[4] >> 63;
    let se = e[4] >> 63;
    let mut md = (t.u & sd) + (t.v & se);
    let mut me = (t.q & sd) + (t.r & se);
    let mut cd = i128::from(t.u) * i128::from(d[0]) + i128::from(t.v) * i128::from(e[0]);
    let mut ce = i128::from(t.q) * i128::from(d[0]) + i128::from(t.r) * i128::from(e[0]);
    md -= (MODULUS_INV62
        .wrapping_mul(cd as u64)
        .wrapping_add(md as u64)
        & M62) as i64;
    me -= (MODULUS_INV62
        .wrapping_mul(ce as u64)
        .wrapping_add(me as u64)
        & M62) as i64;
    cd += i128::from(MODULUS[0]) * i128::from(md);
    ce += i128::from(MODULUS[0]) * i128::from(me);
    cd >>= 62;
    ce >>= 62;
    for i in 1..5 {
        cd += i128::from(t.u) * i128::from(d[i]) + i128::from(t.v) * i128::from(e[i]);
        ce += i128::from(t.q) * i128::from(d[i]) + i128::from(t.r) * i128::from(e[i]);
        cd += i128::from(MODULUS[i]) * i128::from(md);
        ce += i128::from(MODULUS[i]) * i128::from(me);
        d[i - 1] = (cd as u64 & M62) as i64;
        e[i - 1] = (ce as u64 & M62) as i64;
        cd >>= 62;
        ce >>= 62;
    }
    d[4] = cd as i64;
    e[4] = ce as i64;
}

// (f, g) = matrix (f, g) / 2^62, exactly, over the low `len` limbs.
fn update_fg(len: usize, f: &mut Signed62, g: &mut Signed62, t: &Matrix) {
    let mut cf = i128::from(t.u) * i128::from(f[0]) + i128::from(t.v) * i128::from(g[0]);
    let mut cg = i128::from(t.q) * i128::from(f[0]) + i128::from(t.r) * i128::from(g[0]);
    cf >>= 62;
    cg >>= 62;
    for i in 1..len {
        cf += i128::from(t.u) * i128::from(f[i]) + i128::from(t.v) * i128::from(g[i]);
        cg += i128::from(t.q) * i128::from(f[i]) + i128::from(t.r) * i128::from(g[i]);
        f[i - 1] = (cf as u64 & M62) as i64;
        g[i - 1] = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
    }
    f[len - 1] = cf as i64;
    g[len - 1] = cg as i64;
}

// r in (-2p, p), negated when sign is negative, brought into [0, p).
fn normalize(r: &mut Signed62, sign: i64) {
    let add_modulus = |r: &mut Signed62| {
        let cond = r[4] >> 63;
        for (limb, modulus) in r.iter_mut().zip(MODULUS) {
            *limb += modulus & cond;
        }
    };
    let carry = |r: &mut Signed62| {
        for i in 0..4 {
            r[i + 1] += r[i] >> 62;
            r[i] &= M62 as i64;
        }
    };
    add_modulus(r);
    let negate = sign >> 63;
    for limb in r.iter_mut() {
        *limb = (*limb ^ negate) - negate;
    }
    carry(r);
    add_modulus(r);
    carry(r);
}

// The inverse of x, reduced and nonzero, modulo p.
pub(super) fn inverse(x: [u64; 4]) -> [u64; 4] {
    let mut d: Signed62 = [0; 5];
    let mut e: Signed62 = [1, 0, 0, 0, 0];
    let mut f = MODULUS;
    let mut g: Signed62 = [
        (x[0] & M62) as i64,
        ((x[0] >> 62 | x[1] << 2) & M62) as i64,
        ((x[1] >> 60 | x[2] << 4) & M62) as i64,
        ((x[2] >> 58 | x[3] << 6) & M62) as i64,
        (x[3] >> 56) as i64,
    ];
    let mut len = 5;
    let mut eta = -1;
    loop {
        let matrix;
        (eta, matrix) = divsteps(eta, f[0] as u64, g[0] as u64);
        update_de(&mut d, &mut e, &matrix);
        update_fg(len, &mut f, &mut g, &matrix);
        if g[..len].iter().all(|&limb| limb == 0) {
            break;
        }
        // Drop the top limbs of f and g once both fit in one fewer.
        let (fn_, gn) = (f[len - 1], g[len - 1]);
        if len >= 2 && (fn_ ^ fn_ >> 63) | (gn ^ gn >> 63) == 0 {
            f[len - 2] |= ((fn_ as u64) << 62) as i64;
            g[len - 2] |= ((gn as u64) << 62) as i64;
            len -= 1;
        }
    }
    // f is now +-1, the sign that d still carries.
    normalize(&mut d, f[len - 1]);
    let d = d.map(|limb| limb as u64);
    [
        d[0] | d[1] << 62,
        d[1] >> 2 | d[2] << 60,
        d[2] >> 4 | d[3] << 58,
        d[3] >> 6 | d[4] << 56,
    ]
}
