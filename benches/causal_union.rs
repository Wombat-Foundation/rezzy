//! Baseline for fixed-depth causal-set union.
//!
//! Run with `cargo bench --manifest-path benches/Cargo.toml --bench causal_union`.
//! Set construction is outside the timed region. Each sample includes the
//! current implementation's full cache clone and merge.

use std::hint::black_box;
use std::time::Instant;

use rezzy::merkle::causal::CausalSet;

fn nonzero_seed(seed: u64) -> u64 {
    if seed == 0 {
        1
    } else {
        seed
    }
}

fn keys(count: usize, seed: u64) -> Vec<[u8; 32]> {
    // xorshift64 is stuck at zero forever if it ever enters the all-zero
    // state, so never let a caller supply zero as the initial state.
    let mut state = nonzero_seed(seed);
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

fn bench_union(label: &str, left: &CausalSet, right: &CausalSet, expected_count: usize) {
    // One warm-up lets allocator and page mappings settle before timing.
    let warm = left.union(right);
    assert_eq!(warm.count(), expected_count as u64);
    drop(warm);

    let mut samples = Vec::with_capacity(3);
    for _ in 0..3 {
        let start = Instant::now();
        let merged = black_box(left).union(black_box(right));
        let elapsed = start.elapsed();
        assert_eq!(merged.count(), expected_count as u64);
        black_box(merged.root());
        samples.push(elapsed);
        drop(merged);
    }
    samples.sort_unstable();
    println!(
        "{label}: n_left={} n_right={} union_count={} median={:?} samples={:?}",
        left.count(),
        right.count(),
        expected_count,
        samples[1],
        samples
    );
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
    bench_union(label, &left, &right, expected_count);
}

fn near_identical_case(n: usize, seed: u64) {
    let common = keys(n.saturating_sub(1), seed);
    let mut left = common.clone();
    let mut right = common.clone();
    let shared: std::collections::BTreeSet<_> = common.iter().copied().collect();
    let mut next_seed = nonzero_seed(seed ^ 0xD1B5_4A32_D192_ED03);
    // Ensure the unique keys do not accidentally collide with the shared set
    // or with each other.
    let extras = loop {
        let candidate = keys(2, next_seed);
        next_seed = nonzero_seed(next_seed.wrapping_add(1));
        if candidate[0] != candidate[1]
            && !shared.contains(&candidate[0])
            && !shared.contains(&candidate[1])
        {
            break candidate;
        }
    };
    left.push(extras[0]);
    right.push(extras[1]);
    measure_union("near-identical", &left, &right);
}

fn disjoint_case(n: usize, seed: u64) {
    // On the v1 baseline, n = 65_000 holds left (~1.7 GiB), right (~1.7 GiB)
    // and the merged set (~3.4 GiB) at once, about 6.8 GiB peak. Avoid swap
    // noise when running that point.
    let left = keys(n, seed);
    let mut right = keys(n, seed ^ 0x9E37_79B9_7F4A_7C15);
    let left_set: std::collections::BTreeSet<_> = left.iter().copied().collect();
    let mut next_seed = nonzero_seed(seed ^ 0xA076_1D64_78BD_642F);
    while right.iter().any(|key| left_set.contains(key)) {
        right = keys(n, next_seed);
        next_seed = nonzero_seed(next_seed.wrapping_add(1));
    }
    measure_union("disjoint", &left, &right);
}

/// Two branches forked from one retained base root. This is the Matrix merge
/// shape: on the persistent Patricia trie, `left` and `right` share the base
/// subtrees by pointer, so this exercises `Arc::ptr_eq` rather than only the
/// hash/count fallback.
fn shared_ancestor_case(label: &str, n: usize, unique_per_side: usize, seed: u64) {
    let shared_n = n.saturating_sub(unique_per_side);
    let common = keys(shared_n, seed);
    let base = build(&common);

    let mut next_seed = nonzero_seed(seed ^ 0xE703_7ED1_A0B4_28DB);
    let mut used: std::collections::BTreeSet<_> = common.iter().copied().collect();
    let mut fresh = || loop {
        let candidate = keys(1, next_seed)[0];
        next_seed = nonzero_seed(next_seed.wrapping_add(1));
        if used.insert(candidate) {
            break candidate;
        }
    };

    let mut left = base.clone();
    let mut right = base.clone();
    for _ in 0..unique_per_side {
        left = left.insert(fresh());
    }
    for _ in 0..unique_per_side {
        right = right.insert(fresh());
    }

    let expected = shared_n + 2 * unique_per_side;
    bench_union(label, &left, &right, expected);
}

fn main() {
    println!("fixed-depth causal union baseline (3 samples; median reported)");
    for n in [10_000, 65_000] {
        let seed = 0x4511_CAFE_2026_1202 ^ n as u64;
        near_identical_case(n, seed);
        disjoint_case(n, seed ^ 0xC6BC_2796_92B5_C323);
    }

    // Shared-ancestor forks: only at 10k, because the v1 baseline clones the
    // whole cache for every `insert(&self)` and would multiply the 65k RSS.
    let n = 10_000;
    let seed = 0x4511_CAFE_2026_1202 ^ n as u64;
    shared_ancestor_case("shared-ancestor-near-identical", n, 1, seed);
    shared_ancestor_case(
        "shared-ancestor-moderate-divergence",
        n,
        64,
        seed ^ 0x5DEE_CE66_D1A4_F2B7,
    );
}
