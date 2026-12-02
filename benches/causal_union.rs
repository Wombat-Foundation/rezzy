//! Baseline for fixed-depth causal-set union.
//!
//! Run with `cargo bench --manifest-path benches/Cargo.toml --bench causal_union`.
//! Set construction is outside the timed region. Each sample includes the
//! current implementation's full cache clone and merge.

use std::hint::black_box;
use std::time::Instant;

use rezzy::merkle::causal::CausalSet;

fn keys(count: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            let mut key = [0_u8; 32];
            for chunk in key.chunks_exact_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_be_bytes());
            }
            key
        })
        .collect()
}

fn build(keys: &[[u8; 32]]) -> CausalSet {
    let mut set = CausalSet::empty();
    set.extend(keys.iter().copied());
    set
}

fn measure_union(label: &str, left_keys: &[[u8; 32]], right_keys: &[[u8; 32]]) {
    let left = build(left_keys);
    let right = build(right_keys);
    let expected_count = left_keys
        .iter()
        .chain(right_keys)
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    // One warm-up lets allocator and page mappings settle before timing.
    let warm = left.union(&right);
    assert_eq!(warm.count(), expected_count as u64);
    drop(warm);

    let mut samples = Vec::with_capacity(3);
    for _ in 0..3 {
        let start = Instant::now();
        let merged = black_box(&left).union(black_box(&right));
        let elapsed = start.elapsed();
        assert_eq!(merged.count(), expected_count as u64);
        black_box(merged.root());
        samples.push(elapsed);
        drop(merged);
    }
    samples.sort_unstable();
    println!(
        "{label}: n_left={} n_right={} union_count={} median={:?} samples={:?}",
        left_keys.len(),
        right_keys.len(),
        expected_count,
        samples[1],
        samples
    );
}

fn near_identical_case(n: usize, seed: u64) {
    let common = keys(n.saturating_sub(1), seed);
    let mut left = common.clone();
    let mut right = common.clone();
    let mut extras = keys(2, seed ^ 0xD1B5_4A32_D192_ED03);
    // Ensure the unique keys do not accidentally collide with the shared set.
    let shared: std::collections::BTreeSet<_> = common.iter().copied().collect();
    while shared.contains(&extras[0]) || shared.contains(&extras[1]) || extras[0] == extras[1] {
        extras = keys(2, extras[0][0] as u64 ^ seed.rotate_left(17));
    }
    left.push(extras[0]);
    right.push(extras[1]);
    measure_union("near-identical", &left, &right);
}

fn disjoint_case(n: usize, seed: u64) {
    let left = keys(n, seed);
    let mut right = keys(n, seed ^ 0x9E37_79B9_7F4A_7C15);
    let left_set: std::collections::BTreeSet<_> = left.iter().copied().collect();
    let mut next_seed = seed ^ 0xA076_1D64_78BD_642F;
    while right.iter().any(|key| left_set.contains(key)) {
        right = keys(n, next_seed);
        next_seed = next_seed.wrapping_add(1);
    }
    measure_union("disjoint", &left, &right);
}

fn main() {
    println!("fixed-depth causal union baseline (3 samples; median reported)");
    for n in [10_000, 65_000] {
        let seed = 0x4511_CAFE_2026_1202 ^ n as u64;
        near_identical_case(n, seed);
        disjoint_case(n, seed ^ 0xC6BC_2796_92B5_C323);
    }
}
