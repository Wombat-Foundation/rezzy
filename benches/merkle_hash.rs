//! Hash choice for MSC4511 Merkle nodes: BLAKE3 vs SHA-256 vs SHA-512/256-style
//! truncation, on node-sized inputs, hot and under cache pressure.
//!
//! Run with `cargo bench --manifest-path benches/Cargo.toml --bench merkle_hash`.
//!
//! Sections:
//! 1. **Hot:** one buffer hashed in a loop (everything in L1). Sizes match the
//!    causal leaf (62 B), v1 node (111 B) and Patricia branch (113–145 B).
//!    SHA-512 pads with 17 bytes, so 111 B fits one 128-byte block but every
//!    Patricia branch (>= 113 B) needs two.
//! 2. **Dependent DRAM walk:** each hash picks the next random 120 B node in a
//!    256 MiB arena, like a pointer-chasing trie insert/union. The step index
//!    is mixed into the address so the walk cannot fall into a short cycle
//!    that fits in L3.
//! 3. **Fully cold:** a 24 MiB sweep before each hash evicts the node, hash
//!    constant tables, code and stack; only the hash call is timed. A crude
//!    worst case.
//!
//! "load only" rows touch the same bytes without hashing, giving the memory
//! cost to subtract. Results depend heavily on whether the CPU has SHA
//! extensions (SHA-NI / ARMv8 SHA-512); record the CPU with any numbers.

use std::hint::black_box;
use std::time::Instant;

use sha2::{Digest, Sha256, Sha512};

type HashFn = Box<dyn Fn(&[u8]) -> [u8; 32]>;

const ARENA: usize = 256 << 20;
const EVICT: usize = 24 << 20;
const NODE: usize = 120;

fn hashes() -> Vec<(&'static str, HashFn)> {
    vec![
        (
            "blake3::hash",
            Box::new(|b: &[u8]| *blake3::hash(b).as_bytes()),
        ),
        (
            "blake3 Hasher x2",
            Box::new(|b: &[u8]| {
                // hash_parts-style: tag and payload as separate updates.
                let mut h = blake3::Hasher::new();
                h.update(&b[..31]);
                h.update(&b[31..]);
                *h.finalize().as_bytes()
            }),
        ),
        ("sha256", Box::new(|b: &[u8]| Sha256::digest(b).into())),
        (
            "sha512 trunc32",
            Box::new(|b: &[u8]| {
                let d = Sha512::digest(b);
                let mut o = [0_u8; 32];
                o.copy_from_slice(&d[..32]);
                o
            }),
        ),
    ]
}

fn load_only() -> HashFn {
    Box::new(|b: &[u8]| {
        let mut o = [0_u8; 32];
        for chunk in b.chunks(o.len()) {
            for (dst, src) in o.iter_mut().zip(chunk) {
                *dst ^= *src;
            }
        }
        o
    })
}

fn hot(name: &str, len: usize, f: &HashFn) {
    const N: u32 = 2_000_000;
    let mut buf = vec![7_u8; len];
    for _ in 0..N / 10 {
        buf[0] = f(black_box(&buf))[0];
    }
    let t = Instant::now();
    for _ in 0..N {
        buf[0] = f(black_box(&buf))[0];
    }
    let ns = t.elapsed().as_nanos() as f64 / f64::from(N);
    println!("  {name:<18} {len:>4} B {ns:>8.1} ns");
}

fn next_offset(h: &[u8; 32], step: usize) -> usize {
    let word = u64::from_le_bytes(h[..8].try_into().expect("8 bytes"));
    let mixed = word ^ (step as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed as usize) % (ARENA - 256)
}

fn chase(name: &str, arena: &[u8], f: &HashFn) {
    const N: usize = 300_000;
    let mut h = [0_u8; 32];
    let t = Instant::now();
    for step in 0..N {
        let o = next_offset(&h, step);
        h = f(black_box(&arena[o..o + NODE]));
    }
    black_box(h);
    let ns = t.elapsed().as_nanos() as f64 / N as f64;
    println!("  {name:<18} {ns:>8.1} ns");
}

fn cold(name: &str, arena: &[u8], evict: &mut [u8], f: &HashFn) {
    const N: usize = 1_500;
    let mut total = 0_u128;
    let mut h = [3_u8; 32];
    for step in 0..N {
        let mut j = step % 64;
        while j < evict.len() {
            evict[j] = evict[j].wrapping_add(1);
            j += 64;
        }
        let o = next_offset(&h, step);
        let t = Instant::now();
        h = f(black_box(&arena[o..o + NODE]));
        total += t.elapsed().as_nanos();
    }
    let ns = total as f64 / N as f64;
    println!("  {name:<18} {ns:>8.1} ns");
}

fn main() {
    let hashes = hashes();
    let load = load_only();

    println!("1. hot (same buffer, all in L1)");
    for len in [62, 111, 113, 120, 145] {
        for (name, f) in &hashes {
            hot(name, len, f);
        }
        println!();
    }

    let arena: Vec<u8> = (0..ARENA).map(|i| (i as u8).wrapping_mul(31)).collect();
    println!("2. dependent DRAM walk ({NODE} B nodes, 256 MiB arena)");
    chase("load only", &arena, &load);
    for (name, f) in &hashes {
        chase(name, &arena, f);
    }

    let mut evict = vec![1_u8; EVICT];
    println!("\n3. fully cold (24 MiB eviction sweep before each hash)");
    cold("load only", &arena, &mut evict, &load);
    for (name, f) in &hashes {
        cold(name, &arena, &mut evict, f);
    }
}
