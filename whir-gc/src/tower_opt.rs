//! Low-AND bilinear multiplier for Plonky3's 128-bit Wiedemann binary tower
//! `GF(2^128)` (`T_{k+1} = T_k[X] / (X^2 + αX + 1)`).
//!
//! Synthesizes a compact `OnceLock<FlatPlan>` containing only `XOR` and `AND`
//! gates (no constant wires, zero external dependencies) via
//! Chudnovsky-Chudnovsky bilinear multiplication on the genus-3 Artin-Schreier
//! curve `X_3: y^4 + y = x^3 + x^2 + 1` over `GF(4)` with the non-principal
//! divisor `G' = 70 P_inf - P_4`:
//!
//! - Pole basis `L(70 P_inf)` has `GF(4)`-dimension 68 (136 bits); requiring
//!   functions to vanish at a degree-4 place `P_4` yields `L(G')` of
//!   `GF(4)`-dimension 64 (128 bits), lifted to `GF(2^128)` by inverting
//!   evaluation at a degree-64 place `Q`.
//! - Evaluation/product places total 130 `GF(4)`-degrees (260 bits): `P_inf`
//!   with multiplicity `u=2` (`GF(4)[t]/(t^2)`: 9 ANDs), all 16 degree-2 closed
//!   places (`16 × 9 = 144` ANDs), and all 32 degree-3 closed places
//!   (`32 × 15 = 480` ANDs) = 633 ANDs (vs 2,187 Karatsuba, 3.45× reduction).
//!
//! Because the emitted circuit is strictly `GF(2)`-bilinear (XOR linear encode,
//! single layer of independent `AND` gates, XOR linear decode), checking all
//! `128 × 128 = 16,384` standard-basis pairs `(2^i, 2^j)` algebraically proves
//! exact correctness on all `2^256` input pairs
//! (`tests::exhaustive_128_basis_matches_plonky3`).
//!
//! Basis ordering matches `crate::tower` and `p3-binary-field` verbatim (bit 0 first).

use std::sync::OnceLock;

use garbled_snark_verifier::circuits::sect233k1::builder::CircuitTrait;

const BITS: usize = 128;

// ---------------------------------------------------------------------------
// Compact straight-line XAG plan (only XOR and AND gates).
// ---------------------------------------------------------------------------

struct FlatPlan {
    /// Wire indices `0..BITS` are `x`, `BITS..2*BITS` are `y`; gate `i` defines
    /// wire `2*BITS + i`. Bit 31 of `a` encodes `is_and`.
    gates: Vec<(u32, u32)>,
    outputs: Vec<u32>,
}

const AND_FLAG: u32 = 1 << 31;

struct FlatBuilder {
    n_in: usize,
    gates: Vec<(u32, u32)>,
}

impl FlatBuilder {
    fn new(n_in: usize) -> Self {
        Self {
            n_in,
            gates: Vec::new(),
        }
    }

    fn xor(&mut self, a: u32, b: u32) -> u32 {
        let id = (self.n_in + self.gates.len()) as u32;
        self.gates.push((a, b));
        id
    }

    fn and(&mut self, a: u32, b: u32) -> u32 {
        let id = (self.n_in + self.gates.len()) as u32;
        self.gates.push((a | AND_FLAG, b));
        id
    }

    fn finish(self, outputs: Vec<u32>) -> FlatPlan {
        // Dead-code elimination & compact renumbering.
        let total = self.n_in + self.gates.len();
        let mut live = vec![false; total];
        for &o in &outputs {
            live[o as usize] = true;
        }
        for i in (0..self.gates.len()).rev() {
            let wid = self.n_in + i;
            if live[wid] {
                let (a_raw, b) = self.gates[i];
                let a = a_raw & !AND_FLAG;
                live[a as usize] = true;
                live[b as usize] = true;
            }
        }
        let mut remap = vec![0u32; total];
        for (i, slot) in remap.iter_mut().enumerate().take(self.n_in) {
            *slot = i as u32;
        }
        let mut gates = Vec::with_capacity(self.gates.len());
        let mut next = self.n_in as u32;
        for (i, &(a_raw, b)) in self.gates.iter().enumerate() {
            let wid = self.n_in + i;
            if live[wid] {
                let is_and = (a_raw & AND_FLAG) != 0;
                let a = a_raw & !AND_FLAG;
                let na = remap[a as usize];
                let nb = remap[b as usize];
                gates.push((if is_and { na | AND_FLAG } else { na }, nb));
                remap[wid] = next;
                next += 1;
            }
        }
        let outputs = outputs.into_iter().map(|o| remap[o as usize]).collect();
        FlatPlan { gates, outputs }
    }
}

impl FlatPlan {
    fn emit<T: CircuitTrait>(&self, b: &mut T, x: &[usize], y: &[usize]) -> Vec<usize> {
        let n_in = 2 * BITS;
        debug_assert_eq!(x.len(), BITS);
        debug_assert_eq!(y.len(), BITS);
        let mut w = Vec::with_capacity(n_in + self.gates.len());
        w.extend_from_slice(x);
        w.extend_from_slice(y);
        for &(a_raw, d) in &self.gates {
            let is_and = (a_raw & AND_FLAG) != 0;
            let a = (a_raw & !AND_FLAG) as usize;
            let out = if is_and {
                b.and_wire(w[a], w[d as usize])
            } else {
                b.xor_wire(w[a], w[d as usize])
            };
            w.push(out);
        }
        self.outputs.iter().map(|&o| w[o as usize]).collect()
    }

    #[cfg(test)]
    fn and_count(&self) -> usize {
        self.gates
            .iter()
            .filter(|&&(a_raw, _)| (a_raw & AND_FLAG) != 0)
            .count()
    }

    #[cfg(test)]
    fn eval_u64(&self, x_bits: &[u64], y_bits: &[u64]) -> Vec<u64> {
        let n_in = 2 * BITS;
        debug_assert_eq!(x_bits.len(), BITS);
        debug_assert_eq!(y_bits.len(), BITS);
        let mut w = Vec::with_capacity(n_in + self.gates.len());
        w.extend_from_slice(x_bits);
        w.extend_from_slice(y_bits);
        for &(a_raw, d) in &self.gates {
            let is_and = (a_raw & AND_FLAG) != 0;
            let a = (a_raw & !AND_FLAG) as usize;
            w.push(if is_and {
                w[a] & w[d as usize]
            } else {
                w[a] ^ w[d as usize]
            });
        }
        self.outputs.iter().map(|&o| w[o as usize]).collect()
    }
}

// ---------------------------------------------------------------------------
// Paar's greedy CSE for GF(2)-linear layers (built once per process).
// ---------------------------------------------------------------------------

struct LinearPlan {
    n_in: usize,
    steps: Vec<(usize, usize)>,
    out_terms: Vec<Vec<usize>>,
}

impl LinearPlan {
    fn build(n_in: usize, rows: &[Vec<usize>]) -> Self {
        let n_rows = rows.len();
        if n_in == 0 || n_rows == 0 {
            return Self {
                n_in,
                steps: Vec::new(),
                out_terms: vec![Vec::new(); n_rows],
            };
        }
        let mut num_cols = n_in;
        let rwords = n_rows.div_ceil(64);
        let mut col_rows: Vec<Vec<u64>> = vec![vec![0u64; rwords]; num_cols];
        for (r, row) in rows.iter().enumerate() {
            for &col in row {
                col_rows[col][r >> 6] ^= 1u64 << (r & 63);
            }
        }
        let mut col_weight: Vec<u32> = col_rows
            .iter()
            .map(|cr| cr.iter().map(|w| w.count_ones()).sum())
            .collect();

        // Higher iteration cap than fast-search mode since each plan is cached once.
        let max_iters = n_rows.min(512) + 128;
        let mut steps = Vec::with_capacity(max_iters.min(n_rows * 2));
        let mut active: Vec<usize> = (0..num_cols).filter(|&c| col_weight[c] >= 2).collect();

        for _ in 0..max_iters {
            active.retain(|&c| col_weight[c] >= 2);
            if active.len() < 2 {
                break;
            }
            active.sort_unstable_by(|&a, &b| col_weight[b].cmp(&col_weight[a]));

            let mut best_count = 1u32;
            let mut best_pair = (0usize, 0usize);

            for (idx_i, &ci) in active.iter().enumerate() {
                if col_weight[ci] <= best_count {
                    break;
                }
                let ri = &col_rows[ci];
                for &cj in &active[idx_i + 1..] {
                    if col_weight[cj] <= best_count {
                        break;
                    }
                    let rj = &col_rows[cj];
                    let mut cnt = 0u32;
                    for k in 0..rwords {
                        cnt += (ri[k] & rj[k]).count_ones();
                    }
                    if cnt > best_count {
                        best_count = cnt;
                        best_pair = (ci, cj);
                    }
                }
            }

            if best_count < 2 {
                break;
            }

            let (ci, cj) = best_pair;
            let new_col = num_cols;
            num_cols += 1;
            steps.push((ci, cj));

            let mut new_cr = vec![0u64; rwords];
            let mut common_count = 0u32;
            for k in 0..rwords {
                let common = col_rows[ci][k] & col_rows[cj][k];
                if common != 0 {
                    new_cr[k] = common;
                    col_rows[ci][k] ^= common;
                    col_rows[cj][k] ^= common;
                    common_count += common.count_ones();
                }
            }
            col_weight[ci] -= common_count;
            col_weight[cj] -= common_count;
            col_rows.push(new_cr);
            col_weight.push(common_count);
            if common_count >= 2 {
                active.push(new_col);
            }
        }

        let mut out_terms: Vec<Vec<usize>> = vec![Vec::new(); n_rows];
        for (col, cr) in col_rows.iter().enumerate() {
            for (k, &word) in cr.iter().enumerate() {
                let mut x = word;
                while x != 0 {
                    let b = x.trailing_zeros() as usize;
                    out_terms[(k << 6) + b].push(col);
                    x &= x - 1;
                }
            }
        }
        Self {
            n_in,
            steps,
            out_terms,
        }
    }

    fn emit(&self, b: &mut FlatBuilder, inputs: &[u32]) -> Vec<u32> {
        debug_assert_eq!(inputs.len(), self.n_in);
        let mut wires = Vec::with_capacity(self.n_in + self.steps.len());
        wires.extend_from_slice(inputs);
        for &(ci, cj) in &self.steps {
            let nw = b.xor(wires[ci], wires[cj]);
            wires.push(nw);
        }
        self.out_terms
            .iter()
            .map(|row| {
                assert!(
                    !row.is_empty(),
                    "bilinear tower multiplier rows must be non-empty"
                );
                let mut terms: Vec<u32> = row.iter().map(|&idx| wires[idx]).collect();
                while terms.len() > 1 {
                    let mut next = Vec::with_capacity(terms.len().div_ceil(2));
                    let mut i = 0;
                    while i + 1 < terms.len() {
                        next.push(b.xor(terms[i], terms[i + 1]));
                        i += 2;
                    }
                    if i < terms.len() {
                        next.push(terms[i]);
                    }
                    terms = next;
                }
                terms[0]
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Reference Wiedemann tower arithmetic (matches crate::tower verbatim).
// ---------------------------------------------------------------------------

#[inline]
fn tower_mul_alpha_ref(c: u128, bits: usize) -> u128 {
    if bits == 1 {
        return c & 1;
    }
    let half = bits / 2;
    let mask = if half == 128 {
        !0u128
    } else {
        (1u128 << half) - 1
    };
    let c0 = c & mask;
    let c1 = (c >> half) & mask;
    c1 | ((c0 ^ tower_mul_alpha_ref(c1, half)) << half)
}

fn tower_mul_ref(a: u128, b: u128, bits: usize) -> u128 {
    if bits == 1 {
        return (a & 1) & (b & 1);
    }
    let half = bits / 2;
    let mask = if half == 128 {
        !0u128
    } else {
        (1u128 << half) - 1
    };
    let a0 = a & mask;
    let a1 = (a >> half) & mask;
    let b0 = b & mask;
    let b1 = (b >> half) & mask;
    let z0 = tower_mul_ref(a0, b0, half);
    let z2 = tower_mul_ref(a1, b1, half);
    let z1 = tower_mul_ref(a0 ^ a1, b0 ^ b1, half) ^ z0 ^ z2;
    let lo = z0 ^ z2;
    let hi = z1 ^ tower_mul_alpha_ref(z2, half);
    lo | (hi << half)
}

#[inline]
fn gf4_mul(a: u8, b: u8) -> u8 {
    tower_mul_ref(a as u128, b as u128, 2) as u8
}

#[inline]
fn gf4_inv(a: u8) -> u8 {
    match a {
        1 => 1,
        2 => 3,
        3 => 2,
        _ => unreachable!(),
    }
}

fn tower_sq_ref(a: u128, bits: usize) -> u128 {
    tower_mul_ref(a, a, bits)
}

fn mat_inv_gf4(mat: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let n = mat.len();
    let mut a = mat.to_vec();
    let mut inv: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut r = vec![0u8; n];
            r[i] = 1;
            r
        })
        .collect();
    for col in 0..n {
        let pivot = (col..n)
            .find(|&r| a[r][col] != 0)
            .expect("GF(4) matrix must invert");
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let pinv = gf4_inv(a[col][col]);
        for c in 0..n {
            a[col][c] = gf4_mul(a[col][c], pinv);
            inv[col][c] = gf4_mul(inv[col][c], pinv);
        }
        for r in 0..n {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                for c in 0..n {
                    let av = gf4_mul(f, a[col][c]);
                    let iv = gf4_mul(f, inv[col][c]);
                    a[r][c] ^= av;
                    inv[r][c] ^= iv;
                }
            }
        }
    }
    inv
}

fn mat_mul_gf4(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let m = a.len();
    let k = a[0].len();
    let n = b[0].len();
    let mut out = vec![vec![0u8; n]; m];
    for i in 0..m {
        for t in 0..k {
            if a[i][t] == 0 {
                continue;
            }
            for j in 0..n {
                out[i][j] ^= gf4_mul(a[i][t], b[t][j]);
            }
        }
    }
    out
}

fn expand_gf4_to_f2_rows(m: &[Vec<u8>]) -> Vec<Vec<usize>> {
    let mut rows = vec![Vec::new(); m.len() * 2];
    for (i, mrow) in m.iter().enumerate() {
        for (j, &c) in mrow.iter().enumerate() {
            if c == 0 {
                continue;
            }
            for in_b in 0..2 {
                let prod = gf4_mul(c, 1u8 << in_b);
                for out_b in 0..2 {
                    if ((prod >> out_b) & 1) == 1 {
                        rows[i * 2 + out_b].push(j * 2 + in_b);
                    }
                }
            }
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Polynomial arithmetic over GF(4).
// ---------------------------------------------------------------------------

fn poly_trim_t1(mut p: Vec<u8>) -> Vec<u8> {
    while p.last() == Some(&0) {
        p.pop();
    }
    p
}

fn poly_mul_t1(a: &[u8], b: &[u8]) -> Vec<u8> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u8; a.len() + b.len() - 1];
    for (i, &ai) in a.iter().enumerate() {
        if ai == 0 {
            continue;
        }
        for (j, &bj) in b.iter().enumerate() {
            out[i + j] ^= gf4_mul(ai, bj);
        }
    }
    poly_trim_t1(out)
}

fn poly_mod_t1(a: &[u8], m: &[u8]) -> Vec<u8> {
    let m = poly_trim_t1(m.to_vec());
    let dm = m.len() - 1;
    let lead_inv = gf4_inv(*m.last().unwrap());
    let mut r = a.to_vec();
    while r.len() > dm {
        let coef = *r.last().unwrap();
        if coef != 0 {
            let scale = gf4_mul(coef, lead_inv);
            let off = r.len() - m.len();
            for (i, &mi) in m.iter().enumerate() {
                r[off + i] ^= gf4_mul(scale, mi);
            }
        }
        r.pop();
    }
    poly_trim_t1(r)
}

fn poly_gcd_t1(mut a: Vec<u8>, mut b: Vec<u8>) -> Vec<u8> {
    a = poly_trim_t1(a);
    b = poly_trim_t1(b);
    while !b.is_empty() {
        let r = poly_mod_t1(&a, &b);
        a = b;
        b = r;
    }
    a
}

fn is_irred_t1(p: &[u8]) -> bool {
    let d = p.len() - 1;
    if d == 0 {
        return false;
    }
    if d == 1 {
        return true;
    }
    let mut cur = vec![0u8, 1u8];
    for _ in 1..=(d / 2) {
        cur = poly_mod_t1(&poly_mul_t1(&cur, &cur), p);
        cur = poly_mod_t1(&poly_mul_t1(&cur, &cur), p);
        let mut diff = cur.clone();
        if diff.len() < 2 {
            diff.resize(2, 0);
        }
        diff[1] ^= 1;
        if poly_gcd_t1(diff, p.to_vec()).len() > 1 {
            return false;
        }
    }
    true
}

fn monic_irreds_t1(d: usize, limit: usize) -> Vec<Vec<u8>> {
    if limit == 0 {
        return Vec::new();
    }
    let total = 1usize << (2 * d);
    let mut out = Vec::new();
    for code in 0..total {
        let mut p = Vec::with_capacity(d + 1);
        for k in 0..d {
            p.push(((code >> (2 * k)) & 3) as u8);
        }
        p.push(1);
        if is_irred_t1(&p) {
            out.push(p);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn reduction_mat_gf4(q: &[u8]) -> Vec<Vec<u8>> {
    let d = q.len() - 1;
    let mut r_mod = vec![vec![0u8; 2 * d - 1]; d];
    let mut cur = vec![1u8];
    for k in 0..(2 * d - 1) {
        for (rrow, &ci) in r_mod.iter_mut().zip(cur.iter()) {
            rrow[k] = ci;
        }
        let mut next = vec![0u8; cur.len() + 1];
        next[1..].copy_from_slice(&cur);
        cur = poly_mod_t1(&next, q);
    }
    r_mod
}

// ---------------------------------------------------------------------------
// Exact GF(2) bilinear place multipliers over GF(4).
// ---------------------------------------------------------------------------

struct BilinearGF2 {
    bits: usize,
    muls: usize,
    u_rows: Vec<Vec<usize>>,
    v_rows: Vec<Vec<usize>>,
    w_rows: Vec<Vec<usize>>,
}

#[derive(Clone)]
struct BilinearPlan {
    u_plan: LinearPlan,
    v_plan: LinearPlan,
    w_plan: LinearPlan,
}

impl Clone for LinearPlan {
    fn clone(&self) -> Self {
        Self {
            n_in: self.n_in,
            steps: self.steps.clone(),
            out_terms: self.out_terms.clone(),
        }
    }
}

impl BilinearPlan {
    fn from_bilinear(b: &BilinearGF2) -> Self {
        Self {
            u_plan: LinearPlan::build(b.bits, &b.u_rows),
            v_plan: LinearPlan::build(b.bits, &b.v_rows),
            w_plan: LinearPlan::build(b.muls, &b.w_rows),
        }
    }

    fn emit(&self, b: &mut FlatBuilder, a: &[u32], c: &[u32]) -> Vec<u32> {
        let u = self.u_plan.emit(b, a);
        let v = self.v_plan.emit(b, c);
        let prods: Vec<u32> = u.iter().zip(v.iter()).map(|(&x, &y)| b.and(x, y)).collect();
        self.w_plan.emit(b, &prods)
    }
}

fn gf4_poly_mod_bilinear(q: &[u8]) -> BilinearGF2 {
    let d = q.len() - 1;
    let bits = 2 * d;
    let xor_sets = |a: &[usize], b: &[usize]| -> Vec<usize> {
        let mut mask = 0u16;
        for &i in a {
            mask ^= 1u16 << i;
        }
        for &i in b {
            mask ^= 1u16 << i;
        }
        (0..bits).filter(|i| ((mask >> i) & 1) == 1).collect()
    };

    let push_gf4_mul = |u_rows: &mut Vec<Vec<usize>>,
                        v_rows: &mut Vec<Vec<usize>>,
                        a0: &[usize],
                        a1: &[usize]|
     -> [usize; 3] {
        let idx = u_rows.len();
        let a01 = xor_sets(a0, a1);
        u_rows.push(a0.to_vec());
        v_rows.push(a0.to_vec());
        u_rows.push(a1.to_vec());
        v_rows.push(a1.to_vec());
        u_rows.push(a01.clone());
        v_rows.push(a01);
        [idx, idx + 1, idx + 2]
    };

    let add_gf4_out = |w_t1: &mut [Vec<(usize, u8)>],
                       recon: &[Vec<u8>],
                       slot: usize,
                       ms: [usize; 3],
                       scale: u8| {
        let c0 = gf4_mul(scale, 3);
        let c1 = gf4_mul(scale, 1);
        let c2 = gf4_mul(scale, 2);
        for (oi, row) in w_t1.iter_mut().enumerate() {
            let coef = recon[oi][slot];
            if coef == 0 {
                continue;
            }
            row.push((ms[0], gf4_mul(coef, c0)));
            row.push((ms[1], gf4_mul(coef, c1)));
            row.push((ms[2], gf4_mul(coef, c2)));
        }
    };

    let finish_w = |w_t1: &[Vec<(usize, u8)>], muls: usize| -> Vec<Vec<usize>> {
        let mut w_rows = vec![Vec::new(); bits];
        for (oi, terms) in w_t1.iter().enumerate() {
            let mut m0 = 0u64;
            let mut m1 = 0u64;
            for &(idx, val) in terms {
                if (val & 1) == 1 {
                    m0 ^= 1u64 << idx;
                }
                if ((val >> 1) & 1) == 1 {
                    m1 ^= 1u64 << idx;
                }
            }
            for k in 0..muls {
                if ((m0 >> k) & 1) == 1 {
                    w_rows[2 * oi].push(k);
                }
                if ((m1 >> k) & 1) == 1 {
                    w_rows[2 * oi + 1].push(k);
                }
            }
        }
        w_rows
    };

    let r_mod = reduction_mat_gf4(q);
    let mut u_rows = Vec::new();
    let mut v_rows = Vec::new();
    let mut w_t1 = vec![Vec::new(); d];

    match d {
        2 => {
            let ms0 = push_gf4_mul(&mut u_rows, &mut v_rows, &[0], &[1]);
            let ms1 = push_gf4_mul(&mut u_rows, &mut v_rows, &[2], &[3]);
            let s0 = vec![0, 2];
            let s1 = vec![1, 3];
            let ms2 = push_gf4_mul(&mut u_rows, &mut v_rows, &s0, &s1);
            let k_mat = vec![vec![1u8, 0, 0], vec![1, 1, 1], vec![0, 1, 0]];
            let recon = mat_mul_gf4(&r_mod, &k_mat);
            add_gf4_out(&mut w_t1, &recon, 0, ms0, 1);
            add_gf4_out(&mut w_t1, &recon, 1, ms1, 1);
            add_gf4_out(&mut w_t1, &recon, 2, ms2, 1);
        }
        3 => {
            let mut e_mat = vec![vec![0u8; 5]; 5];
            for (ri, &z) in [0u8, 1, 2, 3].iter().enumerate() {
                let mut zp = 1u8;
                for cell in &mut e_mat[ri] {
                    *cell = zp;
                    zp = gf4_mul(zp, z);
                }
            }
            e_mat[4][4] = 1;
            let e_inv = mat_inv_gf4(&e_mat);
            let recon = mat_mul_gf4(&r_mod, &e_inv);
            let mut e_in: Vec<Vec<u8>> = e_mat.iter().map(|r| r[..3].to_vec()).collect();
            e_in[4] = vec![0, 0, 1];
            let e_f2 = expand_gf4_to_f2_rows(&e_in);
            for slot in 0..5 {
                let ms = push_gf4_mul(
                    &mut u_rows,
                    &mut v_rows,
                    &e_f2[2 * slot],
                    &e_f2[2 * slot + 1],
                );
                add_gf4_out(&mut w_t1, &recon, slot, ms, 1);
            }
        }
        _ => panic!("unsupported GF(4) place degree {d}"),
    }

    let muls = u_rows.len();
    let w_rows = finish_w(&w_t1, muls);
    BilinearGF2 {
        bits,
        muls,
        u_rows,
        v_rows,
        w_rows,
    }
}

// ---------------------------------------------------------------------------
// Chudnovsky-Chudnovsky GF(2^128) multiplier (633 ANDs).
// Curve X_3: y^4 + y = x^3 + x^2 + 1 over GF(4), G' = 70 P_inf - P_4.
// ---------------------------------------------------------------------------

fn mat_inv_f2_bits(rows: &[Vec<u64>], n: usize) -> Option<Vec<Vec<u64>>> {
    let words = n.div_ceil(64);
    let mut a: Vec<Vec<u64>> = rows.to_vec();
    let mut inv: Vec<Vec<u64>> = (0..n)
        .map(|i| {
            let mut r = vec![0u64; words];
            r[i >> 6] = 1u64 << (i & 63);
            r
        })
        .collect();
    for col in 0..n {
        let cw = col >> 6;
        let cb = 1u64 << (col & 63);
        let pivot = (col..n).find(|&r| (a[r][cw] & cb) != 0)?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let prow_a = a[col].clone();
        let prow_i = inv[col].clone();
        for r in 0..n {
            if r != col && (a[r][cw] & cb) != 0 {
                for k in 0..words {
                    a[r][k] ^= prow_a[k];
                    inv[r][k] ^= prow_i[k];
                }
            }
        }
    }
    Some(inv)
}

struct F4ArtinSchreierSolver128 {
    row_ops: Vec<u128>,
    pivots: [Option<usize>; 128],
}

impl F4ArtinSchreierSolver128 {
    fn new() -> Self {
        let mut mat = [0u128; 128];
        for col in 0..128usize {
            let y = 1u128 << col;
            let y2 = tower_sq_ref(y, 128);
            let y4 = tower_sq_ref(y2, 128);
            let val = y4 ^ y;
            for (r, mrow) in mat.iter_mut().enumerate() {
                if ((val >> r) & 1) == 1 {
                    *mrow |= 1u128 << col;
                }
            }
        }
        let mut row_ops = vec![0u128; 128];
        for (i, ro) in row_ops.iter_mut().enumerate() {
            *ro = 1u128 << i;
        }
        let mut pivots = [None; 128];
        let mut cur_row = 0usize;
        for col in 0..128usize {
            if let Some(p) = (cur_row..128).find(|&r| ((mat[r] >> col) & 1) == 1) {
                mat.swap(cur_row, p);
                row_ops.swap(cur_row, p);
                let piv_m = mat[cur_row];
                let piv_o = row_ops[cur_row];
                for r in 0..128 {
                    if r != cur_row && ((mat[r] >> col) & 1) == 1 {
                        mat[r] ^= piv_m;
                        row_ops[r] ^= piv_o;
                    }
                }
                pivots[cur_row] = Some(col);
                cur_row += 1;
            }
        }
        Self { row_ops, pivots }
    }

    fn solve(&self, rhs: u128) -> Option<u128> {
        let mut y = 0u128;
        for r in 0..128 {
            let bit = (self.row_ops[r] & rhs).count_ones() & 1;
            match self.pivots[r] {
                Some(col) => {
                    if bit == 1 {
                        y |= 1u128 << col;
                    }
                }
                None => {
                    if bit != 0 {
                        return None;
                    }
                }
            }
        }
        Some(y)
    }
}

fn gf4_ext_mul(a: u8, b: u8, q: &[u8]) -> u8 {
    let d = q.len() - 1;
    let pa: Vec<u8> = (0..d).map(|i| (a >> (2 * i)) & 3).collect();
    let pb: Vec<u8> = (0..d).map(|i| (b >> (2 * i)) & 3).collect();
    let prod = poly_mod_t1(&poly_mul_t1(&pa, &pb), q);
    let mut out = 0u8;
    for (i, &c) in prod.iter().enumerate() {
        out |= (c & 3) << (2 * i);
    }
    out
}

fn gf4_ext_pow(mut base: u8, mut exp: usize, q: &[u8]) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = gf4_ext_mul(res, base, q);
        }
        base = gf4_ext_mul(base, base, q);
        exp >>= 1;
    }
    res
}

fn mat_nullspace_f2_bits(mat: &[Vec<u64>], n_cols: usize) -> Vec<Vec<u64>> {
    let words = n_cols.div_ceil(64);
    let mut a: Vec<Vec<u64>> = mat.to_vec();
    let mut piv_cols: Vec<usize> = Vec::new();
    let mut cur_row = 0usize;
    for col in 0..n_cols {
        if cur_row >= a.len() {
            break;
        }
        let cw = col >> 6;
        let cb = 1u64 << (col & 63);
        let Some(p) = (cur_row..a.len()).find(|&r| (a[r][cw] & cb) != 0) else {
            continue;
        };
        a.swap(cur_row, p);
        let prow = a[cur_row].clone();
        for (r, arow) in a.iter_mut().enumerate() {
            if r != cur_row && (arow[cw] & cb) != 0 {
                for k in 0..words {
                    arow[k] ^= prow[k];
                }
            }
        }
        piv_cols.push(col);
        cur_row += 1;
    }
    let mut is_piv = vec![false; n_cols];
    for &pc in &piv_cols {
        is_piv[pc] = true;
    }
    let free_cols: Vec<usize> = (0..n_cols).filter(|&c| !is_piv[c]).collect();
    let dim_ker = free_cols.len();
    let kwords = dim_ker.div_ceil(64);
    let mut ker = vec![vec![0u64; kwords]; n_cols];
    for (j, &fc) in free_cols.iter().enumerate() {
        let jw = j >> 6;
        let jb = 1u64 << (j & 63);
        ker[fc][jw] |= jb;
        let fw = fc >> 6;
        let fb = 1u64 << (fc & 63);
        for (r, &pc) in piv_cols.iter().enumerate() {
            if (a[r][fw] & fb) != 0 {
                ker[pc][jw] |= jb;
            }
        }
    }
    ker
}

fn gf4_t2_bilinear() -> BilinearGF2 {
    let u_rows = vec![
        vec![0],
        vec![1],
        vec![0, 1],
        vec![2],
        vec![3],
        vec![2, 3],
        vec![0, 2],
        vec![1, 3],
        vec![0, 1, 2, 3],
    ];
    let v_rows = u_rows.clone();
    let w_rows = vec![
        vec![0, 1],
        vec![0, 2],
        vec![0, 1, 3, 4, 6, 7],
        vec![0, 2, 3, 5, 6, 8],
    ];
    BilinearGF2 {
        bits: 4,
        muls: 9,
        u_rows,
        v_rows,
        w_rows,
    }
}

fn build_gf128_curve_plan() -> FlatPlan {
    // Monomial bases of L(70 P_inf) (68 GF(4)-elems) and L(140 P_inf) (138 GF(4)-elems)
    // on X_3: y^4 + y = x^3 + x^2 + 1 over GF(4) (pole orders: ord(x)=-4, ord(y)=-3).
    let mut basis_70: Vec<(usize, usize)> = Vec::with_capacity(68);
    for j in 0..4 {
        for i in 0..=17 {
            if 4 * i + 3 * j <= 70 {
                basis_70.push((i, j));
            }
        }
    }
    let mut basis_140: Vec<(usize, usize)> = Vec::with_capacity(138);
    for j in 0..4 {
        for i in 0..=35 {
            if 4 * i + 3 * j <= 140 {
                basis_140.push((i, j));
            }
        }
    }
    assert_eq!(basis_70.len(), 68);
    assert_eq!(basis_140.len(), 138);

    let q2 = monic_irreds_t1(2, 1).pop().unwrap();
    let q3 = monic_irreds_t1(3, 1).pop().unwrap();
    let q4 = monic_irreds_t1(4, 1).pop().unwrap();
    let enum_places = |q: &[u8]| -> Vec<(u8, u8)> {
        let d = q.len() - 1;
        let size = 1usize << (2 * d);
        let mut seen = vec![false; size * size];
        let mut out = Vec::new();
        for x in 0..size {
            let xb = x as u8;
            let x2 = gf4_ext_mul(xb, xb, q);
            let x3 = gf4_ext_mul(x2, xb, q);
            let rhs = x3 ^ x2 ^ 1;
            for y in 0..size {
                let yb = y as u8;
                if (gf4_ext_pow(yb, 4, q) ^ yb) != rhs {
                    continue;
                }
                let idx = x * size + y;
                if seen[idx] {
                    continue;
                }
                let mut orb_len = 0usize;
                let (mut cx, mut cy) = (xb, yb);
                while !seen[(cx as usize) * size + (cy as usize)] {
                    seen[(cx as usize) * size + (cy as usize)] = true;
                    orb_len += 1;
                    cx = gf4_ext_pow(cx, 4, q);
                    cy = gf4_ext_pow(cy, 4, q);
                }
                if orb_len == d {
                    out.push((xb, yb));
                }
            }
        }
        out
    };
    let p2 = enum_places(&q2);
    let p3 = enum_places(&q3);
    let p4 = enum_places(&q4);
    assert_eq!((p2.len(), p3.len(), p4.len()), (16, 32, 56));

    let b_inf2 = gf4_t2_bilinear();
    let b2 = gf4_poly_mod_bilinear(&q2);
    let b3 = gf4_poly_mod_bilinear(&q3);

    let eval_places_mat = |chosen: &[(usize, u8, u8, &[u8])],
                           basis: &[(usize, usize)],
                           top_pole: usize|
     -> Vec<Vec<u64>> {
        let cols = basis.len() * 2;
        let cwords = cols.div_ceil(64);
        let mut mat = vec![vec![0u64; cwords]; 260];
        for (k, &(i, j)) in basis.iter().enumerate() {
            let dp = 4 * i + 3 * j;
            if dp == top_pole || dp == top_pole - 1 {
                let row_base = if dp == top_pole { 0 } else { 2 };
                let (c0, c1) = (2 * k, 2 * k + 1);
                mat[row_base][c0 >> 6] |= 1u64 << (c0 & 63);
                mat[row_base + 1][c1 >> 6] |= 1u64 << (c1 & 63);
            }
        }
        let mut row_off = 4usize;
        for &(d, x, y, q) in chosen {
            let mut xp = [1u8; 36];
            let mut yp = [1u8; 4];
            for i in 1..36 {
                xp[i] = gf4_ext_mul(xp[i - 1], x, q);
            }
            for j in 1..4 {
                yp[j] = gf4_ext_mul(yp[j - 1], y, q);
            }
            for (k, &(i, j)) in basis.iter().enumerate() {
                let v0 = gf4_ext_mul(xp[i], yp[j], q);
                let v1 = gf4_ext_mul(v0, 2, q);
                for (col, val) in [(2 * k, v0), (2 * k + 1, v1)] {
                    let cw = col >> 6;
                    let cb = 1u64 << (col & 63);
                    for b in 0..(2 * d) {
                        if ((val >> b) & 1) == 1 {
                            mat[row_off + b][cw] |= cb;
                        }
                    }
                }
            }
            row_off += 2 * d;
        }
        assert_eq!(row_off, 260);
        mat
    };

    let mut chosen: Vec<(usize, u8, u8, &[u8])> = Vec::with_capacity(48);
    for &(x, y) in &p2 {
        chosen.push((2, x, y, q2.as_slice()));
    }
    for &(x, y) in &p3 {
        chosen.push((3, x, y, q3.as_slice()));
    }

    let e140_top = eval_places_mat(&chosen, &basis_140, 140);
    let (p4_used, s276_inv) = {
        let mut found = None;
        for &(x4, y4) in &p4 {
            let mut xp = [1u8; 36];
            let mut yp = [1u8; 4];
            for i in 1..36 {
                xp[i] = gf4_ext_mul(xp[i - 1], x4, &q4);
            }
            for j in 1..4 {
                yp[j] = gf4_ext_mul(yp[j - 1], y4, &q4);
            }
            let x4_sq = xp[2];
            let mut s = e140_top.clone();
            let mut v_rows = vec![vec![0u64; 276usize.div_ceil(64)]; 16];
            for (k, &(i, j)) in basis_140.iter().enumerate() {
                let v0_b = gf4_ext_mul(xp[i], yp[j], &q4);
                let mut dv_b = 0u8;
                if (i & 1) == 1 {
                    dv_b ^= gf4_ext_mul(xp[i - 1], yp[j], &q4);
                }
                if (j & 1) == 1 {
                    dv_b ^= gf4_ext_mul(gf4_ext_mul(xp[i], yp[j - 1], &q4), x4_sq, &q4);
                }
                let v1_b = gf4_ext_mul(v0_b, 2, &q4);
                let dv1_b = gf4_ext_mul(dv_b, 2, &q4);
                for (col, val, dval) in [(2 * k, v0_b, dv_b), (2 * k + 1, v1_b, dv1_b)] {
                    let cw = col >> 6;
                    let cb = 1u64 << (col & 63);
                    for b in 0..8 {
                        if ((val >> b) & 1) == 1 {
                            v_rows[b][cw] |= cb;
                        }
                        if ((dval >> b) & 1) == 1 {
                            v_rows[8 + b][cw] |= cb;
                        }
                    }
                }
            }
            s.extend(v_rows);
            if let Some(inv) = mat_inv_f2_bits(&s, 276) {
                found = Some(((x4, y4), inv));
                break;
            }
        }
        found.expect("X_3 non-principal G' = 70 P_inf - P_4 must have full-rank S_276")
    };

    let (x4, y4) = p4_used;
    let mut xp4 = [1u8; 18];
    let mut yp4 = [1u8; 4];
    for i in 1..18 {
        xp4[i] = gf4_ext_mul(xp4[i - 1], x4, &q4);
    }
    for j in 1..4 {
        yp4[j] = gf4_ext_mul(yp4[j - 1], y4, &q4);
    }
    let mut vg = vec![vec![0u64; 136usize.div_ceil(64)]; 8];
    for (k, &(i, j)) in basis_70.iter().enumerate() {
        let v0 = gf4_ext_mul(xp4[i], yp4[j], &q4);
        let v1 = gf4_ext_mul(v0, 2, &q4);
        for (col, val) in [(2 * k, v0), (2 * k + 1, v1)] {
            let cw = col >> 6;
            let cb = 1u64 << (col & 63);
            for (b, vrow) in vg.iter_mut().enumerate() {
                if ((val >> b) & 1) == 1 {
                    vrow[cw] |= cb;
                }
            }
        }
    }
    let k_g = mat_nullspace_f2_bits(&vg, 136);

    let mul_f2 = |a: &[Vec<u64>], b: &[Vec<u64>], n_mid: usize, n_cols: usize| -> Vec<Vec<u64>> {
        let cw = n_cols.div_ceil(64);
        let mw = n_mid.div_ceil(64);
        let mut bt = vec![vec![0u64; mw]; n_cols];
        for (r, brow) in b.iter().enumerate().take(n_mid) {
            for c in 0..n_cols {
                if ((brow[c >> 6] >> (c & 63)) & 1) == 1 {
                    bt[c][r >> 6] |= 1u64 << (r & 63);
                }
            }
        }
        let mut out = vec![vec![0u64; cw]; a.len()];
        for (r, arow) in a.iter().enumerate() {
            for (c, bcol) in bt.iter().enumerate() {
                let mut p = 0u32;
                for k in 0..mw {
                    p ^= (arow[k] & bcol[k]).count_ones();
                }
                if (p & 1) == 1 {
                    out[r][c >> 6] |= 1u64 << (c & 63);
                }
            }
        }
        out
    };

    let solver = F4ArtinSchreierSolver128::new();
    let (x_q, y_q, mq_inv) = {
        let mut rng = 0x1234_5678_9ABC_DEF1u128;
        let mut found = None;
        for _ in 0..1000 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let x = rng ^ (rng >> 33) | (1u128 << 64);
            let x2 = tower_sq_ref(x, 128);
            let x3 = tower_mul_ref(x2, x, 128);
            let rhs = x3 ^ x2 ^ 1;
            let Some(y) = solver.solve(rhs) else {
                continue;
            };
            let mut xpow = [1u128; 18];
            let mut ypow = [1u128; 4];
            for i in 1..18 {
                xpow[i] = tower_mul_ref(xpow[i - 1], x, 128);
            }
            for j in 1..4 {
                ypow[j] = tower_mul_ref(ypow[j - 1], y, 128);
            }
            let mut q70 = vec![vec![0u64; 136usize.div_ceil(64)]; 128];
            for (k, &(i, j)) in basis_70.iter().enumerate() {
                let v0 = tower_mul_ref(xpow[i], ypow[j], 128);
                let v1 = tower_mul_ref(v0, 2, 128);
                for (col, val) in [(2 * k, v0), (2 * k + 1, v1)] {
                    let cw = col >> 6;
                    let cb = 1u64 << (col & 63);
                    for (row, qrow) in q70.iter_mut().enumerate() {
                        if ((val >> row) & 1) == 1 {
                            qrow[cw] |= cb;
                        }
                    }
                }
            }
            let mq = mul_f2(&q70, &k_g, 136, 128);
            if let Some(inv) = mat_inv_f2_bits(&mq, 128) {
                found = Some((x, y, inv));
                break;
            }
        }
        found.expect("failed to find degree-64 place Q on X_3")
    };

    let lift = mul_f2(&k_g, &mq_inv, 128, 128);
    let e70 = eval_places_mat(&chosen, &basis_70, 70);
    let encode = mul_f2(&e70, &lift, 136, 128);

    let mut xq_pow = [1u128; 36];
    let mut yq_pow = [1u128; 4];
    for i in 1..36 {
        xq_pow[i] = tower_mul_ref(xq_pow[i - 1], x_q, 128);
    }
    for j in 1..4 {
        yq_pow[j] = tower_mul_ref(yq_pow[j - 1], y_q, 128);
    }
    let mut q140 = vec![vec![0u64; 276usize.div_ceil(64)]; 128];
    for (k, &(i, j)) in basis_140.iter().enumerate() {
        let v0 = tower_mul_ref(xq_pow[i], yq_pow[j], 128);
        let v1 = tower_mul_ref(v0, 2, 128);
        for (col, val) in [(2 * k, v0), (2 * k + 1, v1)] {
            let cw = col >> 6;
            let cb = 1u64 << (col & 63);
            for (row, qrow) in q140.iter_mut().enumerate() {
                if ((val >> row) & 1) == 1 {
                    qrow[cw] |= cb;
                }
            }
        }
    }
    let decode = mul_f2(&q140, &s276_inv, 276, 260);

    let encode_rows: Vec<Vec<usize>> = encode
        .iter()
        .map(|r| {
            (0..128)
                .filter(|&b| ((r[b >> 6] >> (b & 63)) & 1) == 1)
                .collect()
        })
        .collect();
    let decode_rows: Vec<Vec<usize>> = decode
        .iter()
        .map(|r| {
            (0..260)
                .filter(|&b| ((r[b >> 6] >> (b & 63)) & 1) == 1)
                .collect()
        })
        .collect();

    let encode_plan = LinearPlan::build(128, &encode_rows);
    let decode_plan = LinearPlan::build(260, &decode_rows);
    let p_inf_plan = BilinearPlan::from_bilinear(&b_inf2);
    let p2_plan = BilinearPlan::from_bilinear(&b2);
    let p3_plan = BilinearPlan::from_bilinear(&b3);

    let mut places = Vec::with_capacity(49);
    places.push((0, 4, p_inf_plan));
    let mut slot_off = 4usize;
    for &(d, _, _, _) in &chosen {
        let plan = match d {
            2 => p2_plan.clone(),
            3 => p3_plan.clone(),
            _ => unreachable!(),
        };
        places.push((slot_off, 2 * d, plan));
        slot_off += 2 * d;
    }
    assert_eq!(slot_off, 260);

    let mut bld = FlatBuilder::new(256);
    let a: Vec<u32> = (0..128).collect();
    let b: Vec<u32> = (128..256).collect();
    let ea = encode_plan.emit(&mut bld, &a);
    let eb = encode_plan.emit(&mut bld, &b);
    let mut prod_wires = Vec::with_capacity(260);
    for (off, w, plan) in &places {
        prod_wires.extend(plan.emit(&mut bld, &ea[*off..*off + *w], &eb[*off..*off + *w]));
    }
    let out = decode_plan.emit(&mut bld, &prod_wires);
    bld.finish(out)
}

static PLAN_128: OnceLock<FlatPlan> = OnceLock::new();

/// Emit optimized 633-AND multiplication for 128-bit Wiedemann tower elements.
pub(crate) fn mul_gf128<T: CircuitTrait>(b: &mut T, x: &[usize], y: &[usize]) -> Vec<usize> {
    PLAN_128.get_or_init(build_gf128_curve_plan).emit(b, x, y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_binary_field::{BinaryField128, TowerLevel};

    /// By GF(2)-bilinearity (XOR encode, single AND layer, XOR decode), checking
    /// all `128 × 128 = 16,384` standard-basis pairs `(2^i, 2^j)` proves exactness
    /// on all `2^256` inputs.
    #[test]
    fn exhaustive_128_basis_matches_plonky3() {
        let plan = PLAN_128.get_or_init(build_gf128_curve_plan);
        assert_eq!(plan.and_count(), 633, "GF(2^128) AND count");
        let total = BITS * BITS;
        let mut x_bits = [0u64; BITS];
        let mut y_bits = [0u64; BITS];
        let mut base = 0usize;
        while base < total {
            let chunk = (total - base).min(64);
            x_bits.fill(0);
            y_bits.fill(0);
            for lane in 0..chunk {
                let idx = base + lane;
                x_bits[idx / BITS] |= 1u64 << lane;
                y_bits[idx % BITS] |= 1u64 << lane;
            }
            let out = plan.eval_u64(&x_bits, &y_bits);
            for lane in 0..chunk {
                let idx = base + lane;
                let i = idx / BITS;
                let j = idx % BITS;
                let mut got = 0u128;
                for (b, &word) in out.iter().enumerate() {
                    if ((word >> lane) & 1) == 1 {
                        got |= 1u128 << b;
                    }
                }
                let exp = (BinaryField128::from_repr(1u128 << i)
                    * BinaryField128::from_repr(1u128 << j))
                .to_repr();
                assert_eq!(got, exp, "GF(2^128) basis mismatch at (2^{i}, 2^{j})");
            }
            base += chunk;
        }
    }
}
