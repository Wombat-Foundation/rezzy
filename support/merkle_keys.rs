//! Deterministic Merkle/Patricia key generation.
//!
//! Shared by the standalone benchmarks and the in-crate Patricia tests so the
//! two never drift into subtly different key streams.

use alloc::vec::Vec;

/// Deterministic `[u8; 32]` keys drawn from a single-word `xorshift64`.
///
/// Every byte of each key is populated, exercising the trie's full 256-bit
/// keyspace.
pub fn keys(seed: u64, count: usize) -> Vec<[u8; 32]> {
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
