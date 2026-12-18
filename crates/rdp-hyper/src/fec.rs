//! Reed-Solomon erasure coding over GF(2^8), so a frame survives lost packets
//! without waiting a round trip for a resend.
//!
//! Systematic: the `k` data shards go out unchanged, followed by `m` parity
//! shards. Any `k` of the `k + m` shards rebuild the data. Parity row `i` is
//! row `i` of a Cauchy matrix (`1 / (x_i ^ y_j)` with `x_i = k + i`,
//! `y_j = j`); every square submatrix of a Cauchy matrix is invertible, which
//! is what makes any `k` shards enough.

/// Most shards (data + parity) in one coded block.
pub const MAX_SHARDS: usize = 255;

const POLY: u16 = 0x11d;

struct Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_tables() -> Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Tables { exp, log }
}

static T: Tables = build_tables();

const fn mul_const(t: &Tables, a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
    }
}

/// Precomputed GF(2^8) nibble multiplication tables for every multiplier `c`:
/// `MUL_TABLE[c][0]` = `c * (0..16)`, `MUL_TABLE[c][1]` = `c * ((0..16) << 4)`.
/// 8 KB total — stays hot in L1d and removes per-(i,j) table construction.
const fn build_mul_tables() -> [[[u8; 16]; 2]; 256] {
    let t = build_tables();
    let mut out = [[[0u8; 16]; 2]; 256];
    let mut c = 0usize;
    while c < 256 {
        let mut x = 0usize;
        while x < 16 {
            out[c][0][x] = mul_const(&t, c as u8, x as u8);
            out[c][1][x] = mul_const(&t, c as u8, (x as u8) << 4);
            x += 1;
        }
        c += 1;
    }
    out
}

static MUL_TABLE: [[[u8; 16]; 2]; 256] = build_mul_tables();

#[inline(always)]
fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        T.exp[T.log[a as usize] as usize + T.log[b as usize] as usize]
    }
}

#[inline(always)]
fn inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    T.exp[255 - T.log[a as usize] as usize]
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn has_avx2() -> bool {
    static AVX2: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVX2.get_or_init(|| std::arch::is_x86_feature_detected!("avx2"))
}

/// `out ^= c * src`, byte-wise — the hot loop. Multiplication by `c` is
/// linear over XOR, so `c * s = c * (s & 15) ^ c * (s & 240)`: two 16-entry
/// tables, which AVX2 looks up 32 bytes at a time (PSHUFB), and an ARM CPU
/// (the Android client's Snapdragon) 16 at a time (NEON's TBL).
#[allow(dead_code)]
fn mul_add(out: &mut [u8], src: &[u8], c: u8) {
    #[cfg(target_arch = "x86_64")]
    let avx2 = has_avx2();
    #[cfg(not(target_arch = "x86_64"))]
    let avx2 = false;
    mul_add_inner(out, src, c, avx2);
}

#[inline]
fn mul_add_inner(out: &mut [u8], src: &[u8], c: u8, avx2: bool) {
    let n = out.len().min(src.len());
    let out = &mut out[..n];
    let src = &src[..n];
    match c {
        0 => {}
        1 => {
            #[allow(unused_mut, unused_assignments)]
            let mut done = 0;
            #[cfg(target_arch = "x86_64")]
            if avx2 {
                // SAFETY: AVX2 checked by caller.
                done = unsafe { xor_avx2(out, src) };
            }
            for (o, s) in out[done..].iter_mut().zip(&src[done..]) {
                *o ^= s;
            }
        }
        _ => {
            let tbl = &MUL_TABLE[c as usize];
            let (lo, hi) = (&tbl[0], &tbl[1]);
            #[allow(unused_mut, unused_assignments)]
            let mut done = 0;
            #[cfg(target_arch = "x86_64")]
            if avx2 {
                // SAFETY: AVX2 is present (checked above).
                done = unsafe { mul_add_avx2(out, src, lo, hi) };
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = avx2;
                // SAFETY: NEON is part of AArch64.
                done = unsafe { mul_add_neon(out, src, lo, hi) };
            }
            for (o, s) in out[done..].iter_mut().zip(&src[done..]) {
                *o ^= lo[(s & 15) as usize] ^ hi[(s >> 4) as usize];
            }
        }
    }
}

/// `buf *= c` in place (used for the common single-erasure recovery fast path).
fn mul_in_place(buf: &mut [u8], c: u8, avx2: bool) {
    match c {
        0 => buf.fill(0),
        1 => {}
        _ => {
            let tbl = &MUL_TABLE[c as usize];
            let (lo, hi) = (&tbl[0], &tbl[1]);
            #[allow(unused_mut, unused_assignments)]
            let mut done = 0;
            #[cfg(target_arch = "x86_64")]
            if avx2 {
                // SAFETY: AVX2 checked by caller.
                done = unsafe { mul_in_place_avx2(buf, lo, hi) };
            }
            for b in &mut buf[done..] {
                *b = lo[(*b & 15) as usize] ^ hi[(*b >> 4) as usize];
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_avx2(out: &mut [u8], src: &[u8]) -> usize {
    use std::arch::x86_64::*;
    let n = out.len().min(src.len()) & !31;
    let mut i = 0;
    while i < n {
        let s = _mm256_loadu_si256(src.as_ptr().add(i).cast());
        let o = _mm256_loadu_si256(out.as_ptr().add(i).cast());
        _mm256_storeu_si256(out.as_mut_ptr().add(i).cast(), _mm256_xor_si256(o, s));
        i += 32;
    }
    n
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_in_place_avx2(buf: &mut [u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
    use std::arch::x86_64::*;
    let n = buf.len() & !31;
    let lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr().cast()));
    let hi_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr().cast()));
    let mask = _mm256_set1_epi8(0x0F);
    let mut i = 0;
    while i < n {
        let s = _mm256_loadu_si256(buf.as_ptr().add(i).cast());
        let l = _mm256_shuffle_epi8(lo_t, _mm256_and_si256(s, mask));
        let h = _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi64(s, 4), mask));
        _mm256_storeu_si256(buf.as_mut_ptr().add(i).cast(), _mm256_xor_si256(l, h));
        i += 32;
    }
    n
}

/// The AVX2 body of [`mul_add`]; returns how many bytes it did (a multiple
/// of 32 — the caller finishes the tail).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_add_avx2(out: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
    use std::arch::x86_64::*;
    let n = out.len().min(src.len()) & !31;
    let lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr().cast()));
    let hi_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr().cast()));
    let mask = _mm256_set1_epi8(0x0F);
    let mut i = 0;
    while i < n {
        let s = _mm256_loadu_si256(src.as_ptr().add(i).cast());
        let l = _mm256_shuffle_epi8(lo_t, _mm256_and_si256(s, mask));
        let h = _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi64(s, 4), mask));
        let o = _mm256_loadu_si256(out.as_ptr().add(i).cast());
        _mm256_storeu_si256(out.as_mut_ptr().add(i).cast(), _mm256_xor_si256(o, _mm256_xor_si256(l, h)));
        i += 32;
    }
    n
}

/// 4-output tiled AVX2 kernel: loads `src` once, computes `s_lo`/`s_hi` once,
/// and accumulates `o_r ^= c_r * src` into four parity shards simultaneously.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
unsafe fn mul_add_4_avx2(
    o0: &mut [u8],
    o1: &mut [u8],
    o2: &mut [u8],
    o3: &mut [u8],
    src: &[u8],
    c0: u8,
    c1: u8,
    c2: u8,
    c3: u8,
) -> usize {
    use std::arch::x86_64::*;
    let n = src.len().min(o0.len()).min(o1.len()).min(o2.len()).min(o3.len()) & !31;
    let l0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c0 as usize][0].as_ptr().cast()));
    let h0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c0 as usize][1].as_ptr().cast()));
    let l1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c1 as usize][0].as_ptr().cast()));
    let h1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c1 as usize][1].as_ptr().cast()));
    let l2 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c2 as usize][0].as_ptr().cast()));
    let h2 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c2 as usize][1].as_ptr().cast()));
    let l3 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c3 as usize][0].as_ptr().cast()));
    let h3 = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL_TABLE[c3 as usize][1].as_ptr().cast()));
    let mask = _mm256_set1_epi8(0x0F);
    let mut i = 0;
    while i < n {
        let s = _mm256_loadu_si256(src.as_ptr().add(i).cast());
        let slo = _mm256_and_si256(s, mask);
        let shi = _mm256_and_si256(_mm256_srli_epi64(s, 4), mask);

        let r0 = _mm256_xor_si256(_mm256_shuffle_epi8(l0, slo), _mm256_shuffle_epi8(h0, shi));
        let p0 = _mm256_loadu_si256(o0.as_ptr().add(i).cast());
        _mm256_storeu_si256(o0.as_mut_ptr().add(i).cast(), _mm256_xor_si256(p0, r0));

        let r1 = _mm256_xor_si256(_mm256_shuffle_epi8(l1, slo), _mm256_shuffle_epi8(h1, shi));
        let p1 = _mm256_loadu_si256(o1.as_ptr().add(i).cast());
        _mm256_storeu_si256(o1.as_mut_ptr().add(i).cast(), _mm256_xor_si256(p1, r1));

        let r2 = _mm256_xor_si256(_mm256_shuffle_epi8(l2, slo), _mm256_shuffle_epi8(h2, shi));
        let p2 = _mm256_loadu_si256(o2.as_ptr().add(i).cast());
        _mm256_storeu_si256(o2.as_mut_ptr().add(i).cast(), _mm256_xor_si256(p2, r2));

        let r3 = _mm256_xor_si256(_mm256_shuffle_epi8(l3, slo), _mm256_shuffle_epi8(h3, shi));
        let p3 = _mm256_loadu_si256(o3.as_ptr().add(i).cast());
        _mm256_storeu_si256(o3.as_mut_ptr().add(i).cast(), _mm256_xor_si256(p3, r3));

        i += 32;
    }
    n
}

/// The NEON body of [`mul_add`]; returns how many bytes it did (a multiple
/// of 16 — the caller finishes the tail).
#[cfg(target_arch = "aarch64")]
unsafe fn mul_add_neon(out: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
    use std::arch::aarch64::*;
    let n = out.len().min(src.len()) & !15;
    let lo_t = vld1q_u8(lo.as_ptr());
    let hi_t = vld1q_u8(hi.as_ptr());
    let mask = vdupq_n_u8(0x0F);
    let mut i = 0;
    while i < n {
        let s = vld1q_u8(src.as_ptr().add(i));
        let l = vqtbl1q_u8(lo_t, vandq_u8(s, mask));
        let h = vqtbl1q_u8(hi_t, vshrq_n_u8::<4>(s));
        let o = vld1q_u8(out.as_ptr().add(i));
        vst1q_u8(out.as_mut_ptr().add(i), veorq_u8(o, veorq_u8(l, h)));
        i += 16;
    }
    n
}

/// Coefficient of data shard `j` in parity shard `i` (block of `k` data shards).
#[inline(always)]
fn cauchy(k: usize, i: usize, j: usize) -> u8 {
    inv(((k + i) as u8) ^ (j as u8))
}

/// Zero-allocation RS encoder: writes `parity_out.len()` parity shards directly
/// into caller-owned slices (each slice is cleared and filled to `data[0].len()`).
pub fn encode_into(data: &[&[u8]], parity_out: &mut [&mut [u8]]) {
    let k = data.len();
    let m = parity_out.len();
    assert!(k > 0 && k + m <= MAX_SHARDS, "bad shard counts k={k} m={m}");
    if m == 0 {
        return;
    }
    for p in parity_out.iter_mut() {
        p.fill(0);
    }
    #[cfg(target_arch = "x86_64")]
    let avx2 = has_avx2();
    #[cfg(not(target_arch = "x86_64"))]
    let avx2 = false;

    let mut base = 0usize;
    #[cfg(target_arch = "x86_64")]
    if avx2 {
        while base + 4 <= m {
            let (p0, rest) = parity_out[base..base + 4].split_first_mut().unwrap();
            let (p1, rest) = rest.split_first_mut().unwrap();
            let (p2, rest) = rest.split_first_mut().unwrap();
            let p3 = &mut rest[0];
            for (j, d) in data.iter().enumerate() {
                let c0 = cauchy(k, base, j);
                let c1 = cauchy(k, base + 1, j);
                let c2 = cauchy(k, base + 2, j);
                let c3 = cauchy(k, base + 3, j);
                // SAFETY: AVX2 checked above.
                let done = unsafe { mul_add_4_avx2(p0, p1, p2, p3, d, c0, c1, c2, c3) };
                if done < d.len() {
                    let tail = &d[done..];
                    mul_add_inner(&mut p0[done..], tail, c0, false);
                    mul_add_inner(&mut p1[done..], tail, c1, false);
                    mul_add_inner(&mut p2[done..], tail, c2, false);
                    mul_add_inner(&mut p3[done..], tail, c3, false);
                }
            }
            base += 4;
        }
    }
    for (offset, p) in parity_out[base..].iter_mut().enumerate() {
        let i = base + offset;
        for (j, d) in data.iter().enumerate() {
            mul_add_inner(p, d, cauchy(k, i, j), avx2);
        }
    }
}

/// Parity shards for `data` (all the same length). `m` may be 0.
pub fn encode(data: &[&[u8]], m: usize) -> Vec<Vec<u8>> {
    let k = data.len();
    assert!(k > 0 && k + m <= MAX_SHARDS, "bad shard counts k={k} m={m}");
    let len = data[0].len();
    let mut out: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; len]).collect();
    let mut slices: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
    encode_into(data, &mut slices);
    out
}

/// Invert an `e x e` flat row-major GF(2^8) matrix `a` into `b` (initialized to I).
fn invert_flat(a: &mut [u8], b: &mut [u8], e: usize) -> bool {
    for r in 0..e {
        for c in 0..e {
            b[r * e + c] = (r == c) as u8;
        }
    }
    for col in 0..e {
        let Some(pivot) = (col..e).find(|&r| a[r * e + col] != 0) else {
            return false;
        };
        if pivot != col {
            for c in 0..e {
                a.swap(col * e + c, pivot * e + c);
                b.swap(col * e + c, pivot * e + c);
            }
        }
        let f = inv(a[col * e + col]);
        for c in 0..e {
            a[col * e + c] = mul(a[col * e + c], f);
            b[col * e + c] = mul(b[col * e + c], f);
        }
        for r in 0..e {
            if r != col && a[r * e + col] != 0 {
                let f = a[r * e + col];
                for c in 0..e {
                    let ac = a[col * e + c];
                    let bc = b[col * e + c];
                    a[r * e + c] ^= mul(f, ac);
                    b[r * e + c] ^= mul(f, bc);
                }
            }
        }
    }
    true
}

/// Zero-copy in-place RS reconstruction.
/// - `data`: length `k`; `Some(slice)` for arrived data shards (a short final shard
///   is treated as zero-padded since XOR with `c * 0` is a no-op), `None` for missing.
/// - `parity`: length `m`; arrived parity shards (mutated in-place into residuals).
/// - `missing_out`: one output slice (of full shard length) per `None` in `data`,
///   in ascending index order.
pub fn reconstruct_into(
    data: &[Option<&[u8]>],
    parity: &mut [Option<&mut [u8]>],
    missing_out: &mut [&mut [u8]],
) -> bool {
    let k = data.len();
    let e = missing_out.len();
    if e == 0 {
        return true;
    }
    let mut missing_idx = [0usize; MAX_SHARDS];
    let mut mi = 0usize;
    for (j, slot) in data.iter().enumerate() {
        if slot.is_none() {
            missing_idx[mi] = j;
            mi += 1;
        }
    }
    debug_assert_eq!(mi, e);

    let mut parity_idx = [0usize; MAX_SHARDS];
    let mut pi = 0usize;
    for (i, slot) in parity.iter().enumerate() {
        if slot.is_some() {
            parity_idx[pi] = i;
            pi += 1;
            if pi == e {
                break;
            }
        }
    }
    if pi < e {
        return false;
    }

    #[cfg(target_arch = "x86_64")]
    let avx2 = has_avx2();
    #[cfg(not(target_arch = "x86_64"))]
    let avx2 = false;

    // Compute residuals directly inside the used parity buffers (zero clones!).
    for &p_i in &parity_idx[..e] {
        let res = parity[p_i].as_deref_mut().unwrap();
        for (j, slot) in data.iter().enumerate() {
            if let Some(d) = slot {
                mul_add_inner(res, d, cauchy(k, p_i, j), avx2);
            }
        }
    }

    // Solve e x e Cauchy system on stack for e <= 16 (covers >99.9% of recoveries).
    if e == 1 {
        let factor = inv(cauchy(k, parity_idx[0], missing_idx[0]));
        let res = parity[parity_idx[0]].as_deref_mut().unwrap();
        mul_in_place(res, factor, avx2);
        let out = &mut missing_out[0];
        let copy_len = out.len().min(res.len());
        out[..copy_len].copy_from_slice(&res[..copy_len]);
        return true;
    }

    let mut stack_a = [0u8; 16 * 16];
    let mut stack_b = [0u8; 16 * 16];
    let mut heap_a = Vec::new();
    let mut heap_b = Vec::new();
    let (a, b): (&mut [u8], &mut [u8]) = if e <= 16 {
        (&mut stack_a[..e * e], &mut stack_b[..e * e])
    } else {
        heap_a.resize(e * e, 0);
        heap_b.resize(e * e, 0);
        (&mut heap_a, &mut heap_b)
    };
    for r in 0..e {
        let p_i = parity_idx[r];
        for c in 0..e {
            a[r * e + c] = cauchy(k, p_i, missing_idx[c]);
        }
    }
    if !invert_flat(a, b, e) {
        return false;
    }

    for (x, out) in missing_out.iter_mut().enumerate() {
        out.fill(0);
        for r in 0..e {
            let res = parity[parity_idx[r]].as_deref().unwrap();
            mul_add_inner(out, res, b[x * e + r], avx2);
        }
    }
    true
}

/// Rebuild missing data shards in place. `shards` holds the `k` data shards
/// then the `m` parity shards, `None` where lost. Returns `false` if fewer
/// than `k` shards arrived (unrecoverable). Parity shards are not rebuilt.
pub fn reconstruct(shards: &mut [Option<Vec<u8>>], k: usize) -> bool {
    let missing_count = shards[..k].iter().filter(|s| s.is_none()).count();
    if missing_count == 0 {
        return true;
    }
    let Some(len) = shards[k..].iter().flatten().next().map(Vec::len) else {
        return false;
    };
    let mut rebuilt: Vec<Vec<u8>> = (0..missing_count).map(|_| vec![0u8; len]).collect();
    let ok = {
        let (data_part, parity_part) = shards.split_at_mut(k);
        let data_refs: Vec<Option<&[u8]>> = data_part.iter().map(|s| s.as_deref()).collect();
        let mut parity_refs: Vec<Option<&mut [u8]>> = parity_part.iter_mut().map(|s| s.as_deref_mut()).collect();
        let mut out_refs: Vec<&mut [u8]> = rebuilt.iter_mut().map(Vec::as_mut_slice).collect();
        reconstruct_into(&data_refs, &mut parity_refs, &mut out_refs)
    };
    if !ok {
        return false;
    }
    let mut it = rebuilt.into_iter();
    for slot in &mut shards[..k] {
        if slot.is_none() {
            *slot = it.next();
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shards(k: usize, len: usize, seed: u8) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| (0..len).map(|b| (b as u8).wrapping_mul(31).wrapping_add(i as u8 ^ seed)).collect())
            .collect()
    }

    #[test]
    fn the_fast_kernel_matches_plain_multiplication() {
        for c in [0u8, 1, 2, 3, 0x53, 0x8e, 0xff] {
            for len in [0usize, 1, 31, 32, 33, 64, 1146] {
                let src: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
                let mut out: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                let want: Vec<u8> = out.iter().zip(&src).map(|(o, s)| o ^ mul(c, *s)).collect();
                mul_add(&mut out, &src, c);
                assert_eq!(out, want, "c={c} len={len}");
            }
        }
    }

    #[test]
    fn field_inverse_is_inverse() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a={a}");
        }
    }

    #[test]
    fn any_k_of_k_plus_m_rebuild_the_data() {
        let (k, m, len) = (10, 4, 97);
        let data = shards(k, len, 7);
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode(&refs, m);
        // Lose every combination of up to m shards from a sliding window.
        for start in 0..k + m {
            for lost in 1..=m {
                let mut all: Vec<Option<Vec<u8>>> =
                    data.iter().cloned().chain(parity.iter().cloned()).map(Some).collect();
                for x in 0..lost {
                    all[(start + x * 3) % (k + m)] = None;
                }
                assert!(reconstruct(&mut all, k), "start={start} lost={lost}");
                for j in 0..k {
                    assert_eq!(all[j].as_deref(), Some(data[j].as_slice()), "shard {j}");
                }
            }
        }
    }

    #[test]
    fn more_losses_than_parity_fail_cleanly() {
        let data = shards(4, 16, 1);
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode(&refs, 2);
        let mut all: Vec<Option<Vec<u8>>> = data.into_iter().chain(parity).map(Some).collect();
        all[0] = None;
        all[1] = None;
        all[5] = None;
        assert!(!reconstruct(&mut all, 4));
    }

    #[test]
    fn large_blocks_work() {
        let (k, m) = (200, 55);
        let data = shards(k, 64, 3);
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode(&refs, m);
        let mut all: Vec<Option<Vec<u8>>> = data.iter().cloned().chain(parity).map(Some).collect();
        for j in (0..k).step_by(4).take(m) {
            all[j] = None;
        }
        assert!(reconstruct(&mut all, k));
        assert_eq!(all[8].as_deref(), Some(data[8].as_slice()));
    }
}
