//! Measure Patricia insert, single-key proofs, multiproofs, and peak RSS.
//!
//! Run with `cargo bench --bench patricia_ops` from `benches/`. Keys are
//! generated outside the timed region; each insert starts from the same base
//! set so the reported cost is one persistent path copy.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rezzy::merkle::causal::CausalQueryKind;
use rezzy::merkle::patricia::{verify_multiproof_for_keys, verify_proof, PatriciaCausalSet};

extern crate alloc;

#[path = "../support/merkle_keys.rs"]
mod merkle;

use merkle::keys;

type Key = [u8; 32];

fn median(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let rest = line.strip_prefix("VmHWM:")?;
                rest.split_whitespace().next()?.parse().ok()
            })
        })
        .unwrap_or(0)
}

fn measure(n: usize, seed: u64) {
    let generated = keys(seed, n.saturating_add(64));

    let start = Instant::now();
    let set = PatriciaCausalSet::from_keys(generated[..n].iter().copied());
    let build = start.elapsed();
    assert_eq!(set.count(), n as u64);

    // Insert 64 fresh keys, each from the same base, so every sample is one
    // path copy rather than a growing in-place build.
    let mut insert_samples = Vec::with_capacity(64);
    for key in &generated[n..] {
        let start = Instant::now();
        let next = set.insert(*key);
        insert_samples.push(start.elapsed());
        black_box(next.root());
    }
    let insert = median(&mut insert_samples);

    // 32 present and 32 absent keys: prove and verify each one.
    let stride = n / 32;
    let members: Vec<Key> = (0..32).map(|i| generated[i * stride]).collect();
    let absent = &generated[n..n + 32];
    let mut single_key_total = Duration::ZERO;
    for key in members.iter().chain(absent.iter()) {
        let kind = if set.contains(key) {
            CausalQueryKind::Inclusion
        } else {
            CausalQueryKind::NonInclusion
        };
        let start = Instant::now();
        let proof = set.prove(key);
        let verified = verify_proof(key, kind, &proof, set.root(), set.count()).unwrap();
        single_key_total += start.elapsed();
        assert!(verified);
    }

    // One multiproof over the same 64 keys.
    let mut queries: Vec<Key> = members.iter().chain(absent.iter()).copied().collect();
    queries.sort_unstable();
    queries.dedup();
    assert_eq!(queries.len(), 64);

    let start = Instant::now();
    let proof = set.multiproof_for_keys(&queries).unwrap();
    let multiproof_build = start.elapsed();
    let encoded = proof.encode().unwrap();

    let start = Instant::now();
    let verified = verify_multiproof_for_keys(&proof, &queries, set.root(), set.count()).unwrap();
    let multiproof_verify = start.elapsed();
    assert!(verified);

    println!(
        "n={n} build={build:?} insert={insert:?} single64={single_key_total:?} \
         multiproof_build={multiproof_build:?} multiproof_verify={multiproof_verify:?} \
         bytes={} peak_rss_kib={}",
        encoded.len(),
        peak_rss_kib(),
    );
}

fn main() {
    println!("persistent Patricia operations: random 256-bit keys");
    for n in [10_000, 65_000, 1_000_000] {
        measure(n, 0x4511_0F5E_2026_1203 ^ n as u64);
    }
}
