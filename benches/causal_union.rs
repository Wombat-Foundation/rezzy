//! Baseline for fixed-depth causal-set union.
//!
//! Run with `cargo bench --manifest-path benches/Cargo.toml --bench causal_union`.
//! Set construction is outside the timed region. At 65k keys this takes one
//! timed sample per case to avoid repeated multi-gigabyte cache clones.

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;

use rezzy::merkle::causal::CausalSet;

type Key = [u8; 32];

fn keys(count: usize, seed: u64) -> Vec<Key> {
    // xorshift64 is stuck at zero forever if it ever enters the all-zero
    // state, so never let a caller supply zero as the initial state.
    let mut state = if seed == 0 { 1 } else { seed };
    (0..count)
        .map(|_| {
            let mut key = [0_u8; 32];
            for chunk in key.as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_be_bytes());
            }
            key
        })
        .collect()
}

fn next_seed(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(1);
    if *seed == 0 {
        *seed = 1;
    }
    *seed
}

fn fresh_keys(count: usize, seed: u64, occupied: &mut BTreeSet<Key>) -> Vec<Key> {
    let mut result = Vec::with_capacity(count);
    let mut seed = seed;
    while result.len() < count {
        let candidate = keys(1, seed.max(1))[0];
        if occupied.insert(candidate) {
            result.push(candidate);
        }
        next_seed(&mut seed);
    }
    result
}

fn build(keys: &[Key]) -> CausalSet {
    let mut set = CausalSet::empty();
    set.extend(keys.iter().copied());
    set
}

fn bench_union(label: &str, left: &CausalSet, right: &CausalSet, expected_count: usize) {
    // The 65k case is memory intensive on v1: do not warm up by materializing
    // a second full union result before the timed sample.
    let samples = if left.count() >= 65_000 { 1 } else { 3 };
    let mut elapsed_samples = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let merged = black_box(left).union(black_box(right));
        let elapsed = start.elapsed();
        assert_eq!(merged.count(), expected_count as u64);
        black_box(merged.root());
        elapsed_samples.push(elapsed);
        drop(merged);
    }
    elapsed_samples.sort_unstable();
    println!(
        "{label}: n_left={} n_right={} union_count={} median={:?} samples={:?}",
        left.count(),
        right.count(),
        expected_count,
        elapsed_samples[elapsed_samples.len() / 2],
        elapsed_samples
    );
}

fn measure_independent_overlap(n: usize, seed: u64) {
    let common = keys(n.saturating_sub(1), seed);
    let mut occupied: BTreeSet<Key> = common.iter().copied().collect();
    let extras = fresh_keys(2, seed ^ 0xD1B5_4A32_D192_ED03, &mut occupied);
    let mut left_keys = common.clone();
    let mut right_keys = common;
    left_keys.push(extras[0]);
    right_keys.push(extras[1]);
    let left = build(&left_keys);
    let right = build(&right_keys);
    bench_union("independent-near-identical", &left, &right, n + 1);
}

fn measure_shared_ancestor(n: usize, unique_per_side: usize, seed: u64) {
    let common_count = n.saturating_sub(unique_per_side);
    let common = keys(common_count, seed);
    let mut occupied: BTreeSet<Key> = common.iter().copied().collect();
    let extras = fresh_keys(
        unique_per_side.saturating_mul(2),
        seed ^ 0x94D0_49BB_1331_11EB,
        &mut occupied,
    );

    let base = build(&common);
    let mut left = base.clone();
    let mut right = base.clone();
    left.extend(extras[..unique_per_side].iter().copied());
    right.extend(extras[unique_per_side..].iter().copied());
    drop(base);

    let label = if unique_per_side == 1 {
        "shared-ancestor-near-identical"
    } else {
        "shared-ancestor-moderate-divergence"
    };
    bench_union(label, &left, &right, n + unique_per_side);
}

fn measure_disjoint(n: usize, seed: u64) {
    let left_keys = keys(n, seed);
    let mut occupied: BTreeSet<Key> = left_keys.iter().copied().collect();
    let right_keys = fresh_keys(n, seed ^ 0x9E37_79B9_7F4A_7C15, &mut occupied);
    let left = build(&left_keys);
    let right = build(&right_keys);
    bench_union("independent-disjoint", &left, &right, n.saturating_mul(2));
}

fn main() {
    println!("fixed-depth causal union baseline (median; one sample at 65k)");
    for n in [10_000, 65_000] {
        let seed = 0x4511_CAFE_2026_1202 ^ n as u64;
        measure_independent_overlap(n, seed);
        measure_shared_ancestor(n, 1, seed ^ 0xC6BC_2796_92B5_C323);
        measure_shared_ancestor(n, 64, seed ^ 0xA076_1D64_78BD_642F);
        if n == 65_000 {
            println!(
                "independent-disjoint: skipped at n=65,000; v1 peak would include a 130k-key merged trie"
            );
        } else {
            measure_disjoint(n, seed ^ 0xE703_7ED1_A0B4_28DB);
        }
    }
}
