//! End-to-end MSC0501/MSC4521 client<->server reconciliation round trips.
//!
//! Unlike `test_reconcile_algebraic.rs` (which exercises the `PinSketch`
//! primitive and `estimate_strata` in isolation), this drives the actual
//! protocol loop: `ReconciliationClient::select_action` -> server-side
//! `build_bucket_sketches` -> client-side XOR+decode -> `BucketExchange`
//! advance -- repeated until `ResolveRoots`/`Synchronized`/`ExtremityDiff`.
//! The loop shape mirrors `benches/reconcile.rs`'s
//! `benchmark_bucket_exchange_from_pool`, but as assertions instead of a
//! timing harness, covering `provision_capacity`'s initial sizing and a
//! `low_confidence` strata estimate that still converges.
//!
//! This file measures **round-trip count**, not round-trip *time* -- the
//! loop runs in-process with no simulated network latency or serialization
//! cost. It also does not (yet) cover the over-capacity bucket-split
//! retry path (`retry_or_split_bucket`'s multi-round escalation): reliably
//! forcing that deterministically, without either flaking on uniform-random
//! skew or hand-tuning a hot-bucket construction that hits the round cap,
//! turned out to need more care than a drive-by add here -- that scenario
//! is better exercised via `benches/reconcile.rs`'s
//! `benchmark_bucket_exchange_from_pool` (which already runs multi-round
//! exchanges at scale) than forced into an always-pass unit test. See
//! `docs/tech_debt.md` for the follow-up.

use rezzy_recon::client::{
    BucketExchange, ClientAction, ReconciliationClient, MAX_BUCKETS_PER_ROUND,
    MAX_RECONCILIATION_ROUNDS,
};
use rezzy_recon::resident::ResidentKernel;
use rezzy_recon::triage::{
    decode_bucket_sketches, estimate_strata, recommended_bucket_decode_budget,
    MAX_BUCKETED_SKETCH_CAPACITY, MAX_BUCKET_SKETCH_CAPACITY, MAX_STRATA_FACTOR_WORK,
};
use rezzy_recon::{
    build_bucket_nodes, decode_gf256_bucket_sketches_with_summaries, should_narrow,
    subtract_gf256_payload, verify_follow_up, BucketRequest, Classified, ElementHash,
    FixedWindowElementHash, FixedWindowPopulation, Gf256Action, Gf256BucketExchange,
    Gf256ClientAction, Gf256Decoder, NodeSummary, SortedPopulation,
};
#[path = "../../support/reconciliation.rs"]
mod reconciliation_support;
use reconciliation_support::{
    build_decode_round_batch, build_remote_digest as remote_digest, Xorshift128Hash as Xorshift128,
};

/// Inserts `count` elements shared by both sides, recording each hash on both
/// sides so the identical base cancels out of reconciliation.
fn insert_shared_base(
    generator: &mut Xorshift128,
    local: &mut ResidentKernel,
    remote: &mut ResidentKernel,
    local_h64: &mut Vec<u64>,
    remote_h64: &mut Vec<u64>,
    count: usize,
) {
    for _ in 0..count {
        let hash = generator.hash();
        local.insert(hash).unwrap();
        remote.insert(hash).unwrap();
        local_h64.push(hash.h64);
        remote_h64.push(hash.h64);
    }
}

/// Builds a local/remote pair sharing `base` elements, with `local_extra`
/// only on the local side and `remote_extra` only on the remote side, so the
/// true symmetric difference is `local_extra + remote_extra`.
fn build_pair(
    seed: u64,
    base: usize,
    local_extra: usize,
    remote_extra: usize,
) -> (ResidentKernel, ResidentKernel, Vec<u64>, Vec<u64>) {
    let mut generator = Xorshift128::new(seed);
    let mut local = ResidentKernel::new();
    let mut remote = ResidentKernel::new();
    let mut local_h64 = Vec::with_capacity(base.saturating_add(local_extra));
    let mut remote_h64 = Vec::with_capacity(base.saturating_add(remote_extra));

    insert_shared_base(
        &mut generator,
        &mut local,
        &mut remote,
        &mut local_h64,
        &mut remote_h64,
        base,
    );
    for _ in 0..local_extra {
        let hash = generator.hash();
        local.insert(hash).unwrap();
        local_h64.push(hash.h64);
    }
    for _ in 0..remote_extra {
        let hash = generator.hash();
        remote.insert(hash).unwrap();
        remote_h64.push(hash.h64);
    }
    local_h64.sort_unstable();
    remote_h64.sort_unstable();
    (local, remote, local_h64, remote_h64)
}

/// The sorted symmetric difference of two sorted `h64` lists.
fn symmetric_difference(local: &[u64], remote: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < local.len() || j < remote.len() {
        match (local.get(i), remote.get(j)) {
            (Some(x), Some(y)) => match x.cmp(y) {
                core::cmp::Ordering::Equal => {
                    i = i.saturating_add(1);
                    j = j.saturating_add(1);
                }
                core::cmp::Ordering::Less => {
                    out.push(*x);
                    i = i.saturating_add(1);
                }
                core::cmp::Ordering::Greater => {
                    out.push(*y);
                    j = j.saturating_add(1);
                }
            },
            (Some(x), None) => {
                out.push(*x);
                i = i.saturating_add(1);
            }
            (None, Some(y)) => {
                out.push(*y);
                j = j.saturating_add(1);
            }
            (None, None) => break,
        }
    }
    out
}

/// Drives the full bucket-exchange loop to completion (or bails to
/// `ExtremityDiff`), returning `(round_trip_count, resolved_roots,
/// terminal_action_kind)`. Resolved roots carry the actual identities, so
/// callers can assert them against the true symmetric difference rather than
/// trusting only a count.
fn run_round_trip(
    local: &ResidentKernel,
    local_h64: &[u64],
    remote_h64: &[u64],
    remote: &ResidentKernel,
) -> (usize, Vec<u64>, &'static str) {
    #[cfg(feature = "logging")]
    rezzy::init_logging();

    let client = ReconciliationClient::default().allow_unlimited_delta();
    let digest = remote_digest(remote);
    let initial = client.select_action(local, digest, 0);

    let (mut current_requests, accumulated_roots) = match initial {
        ClientAction::Synchronized => return (0, Vec::new(), "Synchronized"),
        ClientAction::ExtremityDiff => return (0, Vec::new(), "ExtremityDiff"),
        ClientAction::BucketSketches {
            requests,
            accumulated_roots,
        } => (requests, accumulated_roots),
        ClientAction::ResolveRoots { roots, .. } => return (1, roots, "ResolveRoots"),
    };

    let estimated_delta = estimate_strata(local.strata(), remote.strata(), MAX_STRATA_FACTOR_WORK)
        .ok()
        .map(|estimate| estimate.delta);

    let mut exchange = BucketExchange::new(
        accumulated_roots,
        rezzy_recon::client::MAX_RECONCILIATION_ROUNDS,
        MAX_BUCKETS_PER_ROUND,
        MAX_BUCKETED_SKETCH_CAPACITY,
    );

    let mut round_trips = 1_usize; // the initial select_action round counts as one.
    loop {
        let batch = build_decode_round_batch(local_h64, remote_h64, &current_requests);

        match exchange.advance(batch, &current_requests, estimated_delta) {
            ClientAction::BucketSketches { requests, .. } => {
                current_requests = requests;
                round_trips = round_trips.saturating_add(1);
            }
            ClientAction::ResolveRoots { roots, .. } => {
                return (round_trips, roots, "ResolveRoots");
            }
            ClientAction::ExtremityDiff => return (round_trips, Vec::new(), "ExtremityDiff"),
            ClientAction::Synchronized => return (round_trips, Vec::new(), "Synchronized"),
        }
    }
}

/// Small symmetric difference, comfortably inside the initial
/// `provision_capacity` sizing (`ceil(1.5*delta)+4`): should resolve in a
/// single round trip via the unbucketed/top-level sketch.
#[test]
fn small_delta_resolves_in_one_round_trip() {
    let (local, remote, local_h64, remote_h64) = build_pair(1, 5_000, 6, 6);
    let (round_trips, roots, terminal) = run_round_trip(&local, &local_h64, &remote_h64, &remote);
    assert_eq!(terminal, "ResolveRoots", "expected a clean decode");
    assert_eq!(
        round_trips, 1,
        "well-provisioned delta should not need a retry round"
    );
    assert_eq!(
        roots.len(),
        12,
        "should recover exactly the injected symmetric difference"
    );
    let mut resolved = roots;
    resolved.sort_unstable();
    assert_eq!(
        resolved,
        symmetric_difference(&local_h64, &remote_h64),
        "resolved roots must be exactly the symmetric difference, not just the right count"
    );
}
/// Builds a pair with a large identical shared base plus a small, real
/// difference. The shared base cancels out of `estimate_strata`'s per-stratum
/// residuals entirely; the injected differences concentrate in the low strata
/// (the fixture forces Q3's trailing-zero count to 0), which overflows a
/// stratum and forces the
/// `low_confidence` fallback. Confirms `low_confidence` only degrades the
/// capacity *estimate* rather than blocking convergence: even with a poor
/// first guess the small delta still resolves in a single round (the
/// provisioned buckets hold it), so no escalation round is needed here.
///
/// Genuinely forcing the multi-round `retry_or_split_bucket` escalation (a
/// difference large enough to overflow the *provisioned* capacity, not just a
/// stratum) is deferred to `benches/reconcile.rs` -- see the module docs.
#[test]
fn low_confidence_estimate_still_converges() {
    let mut generator = Xorshift128::new(3);
    let mut local = ResidentKernel::new();
    let mut remote = ResidentKernel::new();
    let mut local_h64 = Vec::new();
    let mut remote_h64 = Vec::new();

    // A large shared base, identical on both sides. These never contribute to
    // the strata residual (they XOR to zero), so they neither saturate a
    // stratum nor distort the estimate -- the estimate sees only the genuine
    // differences injected below.
    insert_shared_base(
        &mut generator,
        &mut local,
        &mut remote,
        &mut local_h64,
        &mut remote_h64,
        200,
    );

    // Now inject a genuine, small, real difference on top.
    for _ in 0..8 {
        let mut hash = generator.hash();
        hash.q3 |= 1;
        local.insert(hash).unwrap();
        local_h64.push(hash.h64);
    }
    for _ in 0..8 {
        let mut hash = generator.hash();
        hash.q3 |= 1;
        remote.insert(hash).unwrap();
        remote_h64.push(hash.h64);
    }
    local_h64.sort_unstable();
    remote_h64.sort_unstable();

    // Force the injected differences into Q3 stratum 0; 16 distinct residual
    // identifiers exceed that stratum's capacity and exercise low confidence.
    let estimate =
        estimate_strata(local.strata(), remote.strata(), MAX_STRATA_FACTOR_WORK).unwrap();
    assert!(
        estimate.low_confidence,
        "a genuine per-stratum difference must force the low_confidence fallback"
    );

    let (round_trips, roots, terminal) = run_round_trip(&local, &local_h64, &remote_h64, &remote);
    assert_eq!(
        terminal, "ResolveRoots",
        "a low-confidence first guess must still converge to the correct roots"
    );
    assert_eq!(
        round_trips, 1,
        "the provisioned buckets hold the small delta, so low_confidence does not force a retry round"
    );
    assert_eq!(
        roots.len(),
        16,
        "should recover exactly the injected symmetric difference"
    );
    let mut resolved = roots;
    resolved.sort_unstable();
    assert_eq!(
        resolved,
        symmetric_difference(&local_h64, &remote_h64),
        "resolved roots must be exactly the symmetric difference, not just the right count"
    );
}

/// Identical sets short-circuit to `Synchronized` with zero round trips --
/// the baseline every other case in this file is contrasted against.
#[test]
fn identical_sets_synchronize_without_a_round_trip() {
    let (local, remote, local_h64, remote_h64) = build_pair(4, 500, 0, 0);
    let (round_trips, roots, terminal) = run_round_trip(&local, &local_h64, &remote_h64, &remote);
    assert_eq!(terminal, "Synchronized");
    assert_eq!(round_trips, 0);
    assert!(roots.is_empty(), "identical sets resolve no roots");
}

/// One side's population: the resident kernel plus the sorted index.
struct Side {
    kernel: ResidentKernel,
    population: SortedPopulation,
}

impl Side {
    fn new(elements: Vec<ElementHash>) -> Self {
        let mut kernel = ResidentKernel::new();
        for element in &elements {
            kernel.insert(*element).unwrap();
        }
        Self {
            kernel,
            population: SortedPopulation::new(elements),
        }
    }

    /// The multi-valued `h64 -> h128` map.
    fn candidates(&self, root: u64) -> Vec<u128> {
        self.population.candidates(root).to_vec()
    }
}

/// A canonical digest whose derived `h64`/`h128` are exactly the element's.
fn digest_of(element: ElementHash) -> [u8; 32] {
    let mut digest = [0_u8; 32];
    digest[..8].copy_from_slice(&element.h64.to_be_bytes());
    digest[16..].copy_from_slice(&element.h128.to_be_bytes());
    digest
}

/// Drives the verified exchange. Returns the terminal action and the exchange.
fn run_verified(local: &Side, remote: &Side) -> (ClientAction, BucketExchange) {
    #[cfg(feature = "logging")]
    rezzy::init_logging();

    let client = ReconciliationClient::default().allow_unlimited_delta();
    let initial = client.select_action(&local.kernel, remote_digest(&remote.kernel), 0);
    let ClientAction::BucketSketches {
        requests,
        accumulated_roots,
    } = initial
    else {
        return (initial, BucketExchange::new(Vec::new(), 1, 1, 1));
    };
    let estimate = estimate_strata(
        local.kernel.strata(),
        remote.kernel.strata(),
        MAX_STRATA_FACTOR_WORK,
    )
    .ok()
    .map(|e| e.delta);
    let exchange = BucketExchange::new(
        accumulated_roots,
        rezzy_recon::client::MAX_RECONCILIATION_ROUNDS,
        MAX_BUCKETS_PER_ROUND,
        MAX_BUCKETED_SKETCH_CAPACITY,
    );
    drive(local, remote, exchange, requests, estimate)
}

/// Runs an exchange to a terminal action from its first round's requests.
fn drive(
    local: &Side,
    remote: &Side,
    mut exchange: BucketExchange,
    mut requests: Vec<BucketRequest>,
    estimate: Option<u64>,
) -> (ClientAction, BucketExchange) {
    loop {
        match drive_round(local, remote, &mut exchange, &requests, estimate) {
            ClientAction::BucketSketches { requests: next, .. } => requests = next,
            terminal => return (terminal, exchange),
        }
    }
}

/// Builds, decodes and advances a single round for `requests`.
fn drive_round(
    local: &Side,
    remote: &Side,
    exchange: &mut BucketExchange,
    requests: &[BucketRequest],
    estimate: Option<u64>,
) -> ClientAction {
    #[cfg(feature = "logging")]
    rezzy::init_logging();

    {
        let remote_nodes = build_bucket_nodes(&remote.population, requests).unwrap();
        let local_nodes = build_bucket_nodes(&local.population, requests).unwrap();
        let mut encoded = Vec::new();
        for ((remote_sketch, _), (local_sketch, _)) in remote_nodes.iter().zip(&local_nodes) {
            let mut xored = remote_sketch.clone();
            xored.xor(local_sketch).unwrap();
            encoded.extend(
                xored
                    .coordinates()
                    .iter()
                    .flat_map(|coordinate| coordinate.to_le_bytes()),
            );
        }
        let budget = recommended_bucket_decode_budget(requests).unwrap();
        let batch = decode_bucket_sketches(&encoded, requests, budget).unwrap();
        let local_summaries: Vec<NodeSummary> = local_nodes.iter().map(|n| n.1).collect();
        let remote_summaries: Vec<NodeSummary> = remote_nodes.iter().map(|n| n.1).collect();
        exchange
            .advance_verified(
                batch,
                requests,
                &local_summaries,
                &remote_summaries,
                estimate,
                |root| local.candidates(root),
            )
            .unwrap()
    }
}

#[test]
fn verified_exchange_resolves_and_passes_phase_two() {
    let mut generator = Xorshift128::new(11);
    let shared: Vec<ElementHash> = (0..300).map(|_| generator.hash()).collect();
    let local_only: Vec<ElementHash> = (0..5).map(|_| generator.hash()).collect();
    let remote_only: Vec<ElementHash> = (0..7).map(|_| generator.hash()).collect();
    let local = Side::new([shared.clone(), local_only.clone()].concat());
    let remote = Side::new([shared, remote_only.clone()].concat());

    let (action, exchange) = run_verified(&local, &remote);
    let ClientAction::ResolveRoots { mut roots, .. } = action else {
        panic!("expected a clean resolve, got {action:?}");
    };
    roots.sort_unstable();
    let mut expected: Vec<u64> = local_only
        .iter()
        .chain(&remote_only)
        .map(|e| e.h64)
        .collect();
    expected.sort_unstable();
    assert_eq!(roots, expected);

    // Phase 2, per node: the peer returns the identifiers for that node's M.
    let mut covered = 0;
    for classified in exchange.classified() {
        let node = classified.node();
        let returned: Vec<[u8; 32]> = remote_only
            .iter()
            .filter(|e| classified.m_roots().contains(&e.h64))
            .map(|e| digest_of(*e))
            .collect();
        covered += returned.len();
        assert_eq!(verify_follow_up(classified, node, &returned), Ok(()));
    }
    assert_eq!(covered, remote_only.len());
}

#[test]
fn verified_exchange_retries_through_overflow_decode_with_batch_budget() {
    let mut generator = Xorshift128::new(18);
    let local = Side::new((0..20).map(|_| generator.hash()).collect());
    let remote = Side::new((0..20).map(|_| generator.hash()).collect());
    let request = BucketRequest::new(0, 0, 32);
    let exchange = BucketExchange::new(
        Vec::new(),
        MAX_RECONCILIATION_ROUNDS,
        MAX_BUCKETS_PER_ROUND,
        MAX_BUCKETED_SKETCH_CAPACITY,
    );

    let mut exchange = exchange;
    let first = drive_round(&local, &remote, &mut exchange, &[request], None);
    let ClientAction::BucketSketches {
        requests: retry, ..
    } = first
    else {
        panic!("expected an overflow retry round, got {first:?}");
    };
    assert_eq!(
        retry,
        [BucketRequest::with_overflow(
            0,
            0,
            MAX_BUCKET_SKETCH_CAPACITY * 8
        )],
        "the retry must be the expected BucketRequest::with_overflow"
    );

    let (action, exchange) = drive(&local, &remote, exchange, retry, None);
    let ClientAction::ResolveRoots { mut roots, .. } = action else {
        panic!("expected overflow retry to resolve, got {action:?}");
    };
    roots.sort_unstable();
    let mut expected: Vec<u64> = local
        .population
        .h64s()
        .iter()
        .chain(remote.population.h64s())
        .copied()
        .collect();
    expected.sort_unstable();
    assert_eq!(roots, expected);
    assert_eq!(
        exchange.rounds_emitted(),
        1,
        "the initial capacity-32 failure should take exactly one overflow retry"
    );
}

/// A shared element whose `h64` collides with a remote-only one (mocked, since
/// no real event ID can be ground to this). The root survives the sketch on
/// the wrong side and the node fails its count identity. A phase-1 failure is
/// split, never given a bigger capacity, so the collision is narrowed to a
/// small prefix instead of costing the whole population: the honest remote-only
/// element (placed in the other half) is still resolved.
#[test]
fn colliding_h64_is_narrowed_not_the_whole_frame() {
    let mut generator = Xorshift128::new(12);
    let shared: Vec<ElementHash> = (0..200).map(|_| generator.hash()).collect();
    let collided = shared[17];
    let twin = ElementHash {
        h128: collided.h128 ^ 0xdead_beef,
        h64: collided.h64,
        q3: collided.q3,
    };
    // In the opposite top-level half, so the first split separates it.
    let extra = ElementHash {
        h128: generator.hash().h128,
        h64: collided.h64 ^ (1_u64 << 63),
        q3: 1,
    };
    let local = Side::new(shared.clone());
    let remote = Side::new([shared, vec![twin, extra]].concat());

    let (roots, failed, exchange) = assert_single_failed_prefix(&local, &remote, collided.h64);
    assert!(
        failed.0 > 0,
        "must be narrower than the whole frame: {failed:?}"
    );
    assert!(roots.contains(&extra.h64), "the honest element is resolved");
    assert_eq!(exchange.ladder_failed(), &[failed]);
    assert!(
        exchange.rounds_emitted() <= 6,
        "a few levels, not the whole ladder: {}",
        exchange.rounds_emitted()
    );
}

/// With several buckets, only the bucket holding the collision is given up on;
/// every sibling still resolves and verifies.
#[test]
fn collision_in_one_bucket_leaves_siblings_resolved() {
    let mut generator = Xorshift128::new(14);
    let shared: Vec<ElementHash> = (0..200).map(|_| generator.hash()).collect();
    let local_extra: Vec<ElementHash> = (0..22).map(|_| generator.hash()).collect();
    let remote_extra: Vec<ElementHash> = (0..22).map(|_| generator.hash()).collect();
    let collided = shared[3];
    let twin = ElementHash {
        h128: collided.h128 ^ 0xdead_beef,
        h64: collided.h64,
        q3: collided.q3,
    };
    let local = Side::new([shared.clone(), local_extra.clone()].concat());
    let remote = Side::new([shared, remote_extra.clone(), vec![twin]].concat());

    let (roots, failed, exchange) = assert_single_failed_prefix(&local, &remote, collided.h64);

    // Every honest root outside the failed prefix was resolved.
    let honest: Vec<u64> = local_extra
        .iter()
        .chain(&remote_extra)
        .map(|e| e.h64)
        .filter(|&h| !in_node(h, failed))
        .collect();
    assert!(!honest.is_empty(), "siblings must hold honest roots");
    for root in &honest {
        assert!(roots.contains(root), "sibling root {root:#x} lost");
    }
    assert_ne!(exchange.classified().len(), 0);
}

fn assert_single_failed_prefix(
    local: &Side,
    remote: &Side,
    collided_h64: u64,
) -> (Vec<u64>, (u8, u64), BucketExchange) {
    let (action, exchange) = run_verified(local, remote);
    let ClientAction::ResolveRoots {
        roots,
        ladder_failed,
    } = action
    else {
        panic!("expected a partial resolve, got {action:?}");
    };
    assert_eq!(ladder_failed.len(), 1);
    let failed = ladder_failed[0];
    assert!(in_node(collided_h64, failed));
    assert!(roots.iter().all(|&r| !in_node(r, failed)));
    (roots, failed, exchange)
}

/// Whether `h64` falls in the node `(depth, prefix)`.
fn in_node(h64: u64, (depth, prefix): (u8, u64)) -> bool {
    depth == 0 || h64.checked_shr(64_u32.saturating_sub(u32::from(depth))) == Some(prefix)
}

fn build_split_pair_sides(
    z_xor: u64,
) -> (
    Side,
    Side,
    Vec<ElementHash>,
    Vec<ElementHash>,
    ElementHash,
    ElementHash,
) {
    let mut generator = Xorshift128::new(13);
    let shared: Vec<ElementHash> = (0..200).map(|_| generator.hash()).collect();
    // Enough honest differences to force several buckets, so siblings exist.
    let local_extra: Vec<ElementHash> = (0..22).map(|_| generator.hash()).collect();
    let mut remote_extra: Vec<ElementHash> = (0..22).map(|_| generator.hash()).collect();

    let x = generator.hash();
    let y = ElementHash {
        h128: x.h128 ^ 0xfeed_face,
        h64: x.h64,
        q3: x.q3,
    };
    let z = ElementHash {
        h128: generator.hash().h128,
        h64: x.h64 ^ z_xor,
        q3: 1,
    };
    remote_extra.push(z);

    let local = Side::new([shared.clone(), local_extra.clone(), vec![x]].concat());
    let remote = Side::new([shared, remote_extra.clone(), vec![y]].concat());
    (local, remote, local_extra, remote_extra, x, y)
}

/// The opposite-sides collision: X is held only locally, Y only remotely, and
/// they share an `h64` (mocked). The pair cancels in the sketch, the counts
/// balance, and an honest remote-only element in the same node keeps the early
/// residual check from running, so phase 1 admits the node. Only phase 2 can
/// catch it -- after the exchange has ended with `ResolveRoots` -- and that
/// failure is the caller's per-prefix fallback, not something the exchange can
/// split or retry. Every other node still verifies.
#[test]
fn split_pair_collision_is_admitted_by_phase_one_and_caught_by_phase_two() {
    let (local, remote, _local_extra, remote_extra, x, _y) = build_split_pair_sides(1);

    let (action, exchange) = run_verified(&local, &remote);
    let ClientAction::ResolveRoots { roots, .. } = action else {
        panic!("phase 1 must admit the split pair, got {action:?}");
    };
    assert!(
        !roots.contains(&x.h64),
        "the pair cancelled, so no root may carry its h64"
    );
    assert!(exchange.classified().len() > 1, "need sibling nodes");

    let mut rejected = Vec::new();
    for classified in exchange.classified() {
        let node = classified.node();
        let returned: Vec<[u8; 32]> = remote_extra
            .iter()
            .filter(|e| classified.m_roots().contains(&e.h64))
            .map(|e| digest_of(*e))
            .collect();
        if verify_follow_up(classified, node, &returned).is_err() {
            rejected.push(classified.node());
        }
    }
    assert_eq!(
        rejected.len(),
        1,
        "only the colliding node may fail phase 2"
    );
    assert!(in_node(x.h64, rejected[0]));
}

/// Splits an exchange's classified nodes into the roots of those that pass
/// phase 2 and the nodes that fail it. `returned` is the peer's identifiers.
fn phase_two<'a>(
    exchange: &'a BucketExchange,
    returned: &[ElementHash],
) -> (Vec<u64>, Vec<&'a Classified>) {
    let (mut good, mut failed) = (Vec::new(), Vec::new());
    for c in exchange.classified() {
        let digests: Vec<[u8; 32]> = returned
            .iter()
            .filter(|e| c.m_roots().contains(&e.h64))
            .map(|e| digest_of(*e))
            .collect();
        if verify_follow_up(c, c.node(), &digests).is_ok() {
            good.extend(c.l_roots().iter().chain(c.m_roots()));
        } else {
            failed.push(c);
        }
    }
    (good, failed)
}

/// A phase-2 failure has no retry inside the exchange, but the caller can
/// narrow it: re-run just the failed node's children, repeating while phase 2
/// keeps failing. The honest roots in the node are recovered; the collision
/// ends up isolated at a prefix deeper than the node.
#[test]
fn phase_two_failure_is_narrowed_by_rerunning_the_children() {
    let (local, remote, local_extra, remote_extra, x, _y) = build_split_pair_sides(1_u64 << 62);
    let (action, exchange) = run_verified(&local, &remote);
    assert!(matches!(action, ClientAction::ResolveRoots { .. }));

    let (mut recovered, failed) = phase_two(&exchange, &remote_extra);
    assert_eq!(failed.len(), 1, "only the colliding node fails phase 2");
    let node = failed[0].node();
    let mut pending: Vec<Classified> = failed.into_iter().cloned().collect();
    let mut lost: Vec<(u8, u64)> = Vec::new();
    let mut passes = 0;
    let mut rounds_left = MAX_RECONCILIATION_ROUNDS;
    while !pending.is_empty() {
        // Same stop rule as phase 1: small or unsplittable nodes go to the
        // caller's per-prefix fallback instead of another pass.
        let (narrowable, fallback): (Vec<_>, Vec<_>) =
            pending.iter().partition(|c| should_narrow(c, rounds_left));
        lost.extend(fallback.iter().map(|c| c.node()));
        if narrowable.is_empty() {
            break;
        }
        passes += 1;
        let nodes: Vec<Classified> = narrowable.into_iter().cloned().collect();
        let (exchange, requests) = BucketExchange::narrow(
            &nodes,
            rounds_left,
            MAX_BUCKETS_PER_ROUND,
            MAX_BUCKETED_SKETCH_CAPACITY,
        )
        .unwrap();
        let (action, exchange) = drive(&local, &remote, exchange, requests, None);
        let ClientAction::ResolveRoots { ladder_failed, .. } = action else {
            panic!("expected a partial resolve, got {action:?}");
        };
        lost.extend(ladder_failed);
        rounds_left = rounds_left.saturating_sub(exchange.rounds_emitted());
        let (good, failed) = phase_two(&exchange, &remote_extra);
        recovered.extend(good);
        pending = failed.into_iter().cloned().collect();
    }
    assert!(
        passes <= 3,
        "phase-2 narrowing must stop under the give-up rule, took {passes} passes"
    );
    assert_ne!(lost.len(), 0);
    assert!(lost.iter().all(|&l| l.0 > node.0), "narrower than {node:?}");
    assert!(lost.iter().any(|&l| in_node(x.h64, l)));

    // Every honest root in the original node outside the lost prefixes was
    // recovered, and nothing inside them was.
    let in_lost = |h: u64| lost.iter().any(|&l| in_node(h, l));
    for e in local_extra.iter().chain(&remote_extra) {
        if in_node(e.h64, node) && !in_lost(e.h64) {
            assert!(recovered.contains(&e.h64), "honest root {:#x} lost", e.h64);
        }
    }
    assert!(recovered.iter().all(|&r| !in_lost(r)));
}

// ---------------------------------------------------------------------------
// Opt-in GF(2^256) full-digest path, driven only through the public API.
// The GF(2^64) tests above are the existing/default path and are unchanged.
// ---------------------------------------------------------------------------

/// Shared decode budget for the GF(2^256) e2e tests, in `WorkModel::GF256`
/// units. Measured by bisecting the 20-each-way scenario below: the exchange
/// completes with at most 1M units (the bisection resolution) and fails below
/// that. A 2M budget therefore leaves at least 2x headroom. This is a fixture
/// for one scenario, not a recommended production default.
const GF256_E2E_BUDGET: usize = 2_000_000;

fn gf256_test_digest(seed: u64) -> [u8; 32] {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = [0_u8; 32];
    for chunk in out.as_chunks_mut::<8>().0 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        chunk.copy_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes());
    }
    out
}

fn gf256_side(seeds: std::ops::Range<u64>) -> (ResidentKernel, FixedWindowPopulation) {
    let mut kernel = ResidentKernel::new();
    let mut elements = Vec::new();
    for seed in seeds {
        let element = FixedWindowElementHash::from_digest32(gf256_test_digest(seed));
        kernel.insert(element).unwrap();
        elements.push(element);
    }
    (kernel, FixedWindowPopulation::new(elements).unwrap())
}

/// Runs the opt-in exchange and returns
/// `(local_only, remote_only, rounds, initial_buckets)`.
fn run_gf256_exchange(
    local: &(ResidentKernel, FixedWindowPopulation),
    local_seeds: std::ops::Range<u64>,
    remote: &(ResidentKernel, FixedWindowPopulation),
    budget: usize,
) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, usize, usize) {
    let client = ReconciliationClient::default().allow_unlimited_delta();
    let Gf256ClientAction::BucketSketches { requests } =
        client.select_gf256_action(&local.0, remote_digest(&remote.0), 0)
    else {
        panic!("differing sides must select a bucket exchange");
    };
    let local_set: std::collections::HashSet<[u8; 32]> =
        local_seeds.map(gf256_test_digest).collect();
    let decoder = Gf256Decoder::build().unwrap();
    let mut exchange = Gf256BucketExchange::default();
    let initial_buckets = requests.len();
    let mut action = exchange.start_with_requests(requests).unwrap();
    let mut rounds = 0_usize;
    loop {
        match action {
            Gf256Action::Request(requests) => {
                rounds = rounds.saturating_add(1);
                let remote_nodes = remote.1.bucket_nodes(&requests).unwrap();
                let (payload, remote_summaries) = remote_nodes.into_iter().fold(
                    (Vec::new(), Vec::new()),
                    |(mut payload, mut summaries), (sketch, summary)| {
                        payload.extend_from_slice(&sketch.to_bytes());
                        summaries.push(summary);
                        (payload, summaries)
                    },
                );
                let (local_sketches, local_summaries): (Vec<_>, Vec<_>) =
                    local.1.bucket_nodes(&requests).unwrap().into_iter().unzip();
                let diff = subtract_gf256_payload(&local_sketches, &payload, &requests).unwrap();
                let batch = decode_gf256_bucket_sketches_with_summaries(
                    &diff,
                    &requests,
                    &local_summaries,
                    &remote_summaries,
                    budget,
                    &decoder,
                )
                .unwrap();
                action = exchange
                    .advance_verified(batch, &requests, &local_summaries, &remote_summaries, |d| {
                        local_set.contains(d)
                    })
                    .unwrap();
            }
            Gf256Action::Complete {
                local_only,
                remote_only,
            } => return (local_only, remote_only, rounds, initial_buckets),
            Gf256Action::Fallback { reason } => panic!("exchange fell back: {reason}"),
        }
    }
}

#[test]
fn gf256_opt_in_exchange_recovers_exact_full_digests() {
    // 20 differences each way: more than one capacity-32 bucket can hold.
    let local = gf256_side(0..120);
    let remote = gf256_side(20..140);
    let (local_only, remote_only, rounds, initial_buckets) =
        run_gf256_exchange(&local, 0..120, &remote, GF256_E2E_BUDGET);
    let mut expect_local: Vec<_> = (0..20).map(gf256_test_digest).collect();
    let mut expect_remote: Vec<_> = (120..140).map(gf256_test_digest).collect();
    expect_local.sort_unstable();
    expect_remote.sort_unstable();
    assert_eq!(local_only, expect_local);
    assert_eq!(remote_only, expect_remote);
    assert!(
        initial_buckets > 1,
        "the 40-element difference must start with multiple buckets, got {initial_buckets}"
    );
    assert_eq!(rounds, 1);
}

#[test]
fn gf256_opt_in_identical_sides_synchronize() {
    let local = gf256_side(0..50);
    let remote = gf256_side(0..50);
    let client = ReconciliationClient::default().allow_unlimited_delta();
    assert_eq!(
        client.select_gf256_action(&local.0, remote_digest(&remote.0), 0),
        Gf256ClientAction::Synchronized
    );
}
