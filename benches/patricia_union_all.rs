//! Compare multiway Patricia union with a pairwise fold over shared parents.
//!
//! Run with `cargo bench --manifest-path benches/Cargo.toml --bench patricia_union_all`.
//! Inputs are built outside the timed region. Each parent shares a common
//! base and contributes one unique key, matching a merge event with multiple
//! predecessor histories.

use std::hint::black_box;
use std::time::Instant;

use rezzy::merkle::patricia::PatriciaCausalSet;

type Key = [u8; 32];

fn keys(count: usize, seed: u64) -> Vec<Key> {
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

fn timed_union(sets: &[PatriciaCausalSet], multiway: bool) -> (std::time::Duration, u64) {
    let start = Instant::now();
    let result = if multiway {
        PatriciaCausalSet::union_all(black_box(sets))
    } else {
        sets.iter()
            .skip(1)
            .fold(sets[0].clone(), |acc, set| acc.union(black_box(set)))
    };
    let elapsed = start.elapsed();
    let count = result.count();
    black_box(result.root());
    (elapsed, count)
}

fn measure(n: usize, seed: u64) {
    let max_parents = 8;
    let generated = keys(n.saturating_add(max_parents), seed);
    let base = PatriciaCausalSet::from_keys(generated[..n].iter().copied());

    for parent_count in [2, 4, 8] {
        let parents: Vec<_> = generated[n..n + parent_count]
            .iter()
            .copied()
            .map(|key| base.insert(key))
            .collect();
        let expected_count = n.saturating_add(parent_count) as u64;
        let samples = if n >= 1_000_000 { 1 } else { 3 };

        for (label, multiway) in [("pairwise", false), ("union_all", true)] {
            let mut durations = Vec::with_capacity(samples);
            for _ in 0..samples {
                let (duration, count) = timed_union(&parents, multiway);
                assert_eq!(count, expected_count);
                durations.push(duration);
            }
            durations.sort_unstable();
            println!(
                "n={n} parents={parent_count} {label}: median={:?} samples={durations:?}",
                durations[durations.len() / 2]
            );
        }
    }
}

fn measure_disjoint(n: usize, parent_count: usize, seed: u64) {
    let generated = keys(n, seed);
    let parents: Vec<_> = generated
        .chunks(n.div_ceil(parent_count))
        .map(|chunk| PatriciaCausalSet::from_keys(chunk.iter().copied()))
        .collect();
    let samples = if n >= 1_000_000 { 1 } else { 3 };
    for (label, multiway) in [("pairwise-disjoint", false), ("union_all-disjoint", true)] {
        let mut durations = Vec::with_capacity(samples);
        for _ in 0..samples {
            let (duration, count) = timed_union(&parents, multiway);
            assert_eq!(count, n as u64);
            durations.push(duration);
        }
        durations.sort_unstable();
        println!(
            "n={n} parents={parent_count} {label}: median={:?} samples={durations:?}",
            durations[durations.len() / 2]
        );
    }
}

fn main() {
    println!("persistent Patricia union: shared base + one unique key per parent");
    for n in [10_000, 65_000, 1_000_000] {
        measure(n, 0x4511_CAFE_2026_1202 ^ n as u64);
        measure_disjoint(n, 4, 0x94D0_49BB_1331_11EB ^ n as u64);
        measure_disjoint(n, 8, 0xBF58_476D_1CE4_E5B9 ^ n as u64);
    }
}
