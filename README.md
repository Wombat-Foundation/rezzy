# rezzy

Matrix state resolution engine, in Rust. `no_std` core, synchronous by design,
no I/O.

Reference implementation of state resolution `v2` and `v2.1`. The additional
`v2.1.1`, `v2.2`, and Rezzy `v3` paths are experimental and unstable; their
presence in this crate does not make them supported stable behavior.

[![CI](https://img.shields.io/github/actions/workflow/status/gamesguru/rezzy/rust.yml?branch=master&label=CI)](https://github.com/gamesguru/rezzy/actions/workflows/rust.yml)
[![codecov](https://codecov.io/gh/gamesguru/rezzy/graph/badge.svg)](https://codecov.io/gh/gamesguru/rezzy)
[![crates.io](https://img.shields.io/crates/v/rezzy.svg)](https://crates.io/crates/rezzy)

- Auth check engine and full state resolution pipeline.
- Topological and mainline sorting, `n`-way fork resolution.
- Roaring bitmaps and lazy projection for fast, low-memory graph work.
- Generic over event ID, state key and content types.

## Room versions

<!-- markdownlint-disable MD013 -->

|       Room Version       |  State Resolution   | Notes                                                                                                       |
| :----------------------: | :-----------------: | ----------------------------------------------------------------------------------------------------------- |
|          _1_ \*          |        _V1_         | _Legacy — depth-based ordering_                                                                             |
|          _2_ \*          |        _V2_         | _Mainline sort + iterative auth_                                                                            |
|           3–6            |         V2          | Event ID format changes only                                                                                |
|           7–10           |         V2          | Knocking, restricted joins                                                                                  |
|            11            |         V2          | Redaction rules update                                                                                      |
|          **12**          |      **V2.1**       | [MSC4297] — conflicted subgraph expansion                                                                   |
|        _12.1_ \*         |      _V2.1.1_       | Experimental resolver variant                                                                               |
| _org.matrix.msc4242_ \*  |       _V2.2_        | Unstable — State DAGs ([MSC4242])                                                                           |
| _tk.nutra.cygnus.12_ \*  |  _V2.1_ + overlay   | Unstable MSC00FC overlay (experimental)                                                                     |
| _tk.nutra.msc4511.12_ \* | _V2.1_ + checkpoint | Unstable MSC4511C profile — not a recognized room version; select V2.1 and opt in to the checkpoint helpers |
|   _tk.nutra.cdo.12_ \*   |        _V3_         | Unstable Rezzy-specific experimental path                                                                   |

<!-- markdownlint-enable MD013 -->

> \* Experimental or legacy; not actively supported.

`V2.1.1`, `V2.2`, the Cygnus overlay, and `V3` are unstable development paths.
In particular, `V2.1.1` is not the stable MSC4297 `V2.1` algorithm, `V2.2`
implements a proposed State DAG design, Cygnus is an experimental identity
overlay, and `V3` is specific to the experimental `tk.nutra.cdo.12` room
version. Do not treat these algorithms, room-version admission, or their auth
behavior as supported stable interfaces.

Unstable code is separated by **source location**, not by Cargo features: the V3
resolver and the retired CDO filter live under `src/unstable/v2_1_1/cdo/` and
are reached as `rezzy::unstable::v2_1_1::cdo::…`. `V2.1.1`, `V2.2` and the
Cygnus overlay are not fully separated yet and still have inline branches in
shared modules; that migration is tracked in `docs/tech_debt.md`. See
[`docs/unstable_room_versions.md`](docs/unstable_room_versions.md) for the
status table and review policy.

## Input and trust contract

Rezzy resolves the event graphs it is given using the room-version rules it
implements. Room versions 1 and 2 remain experimental or legacy. Before passing
events to Rezzy, the caller must verify signatures and content hashes, verify
event reference hashes where the room version requires them, and apply the
specification's redaction handling when a content hash fails. For v1/v2, a
reference hash in a `prev_events` or `auth_events` tuple must be checked against
the referenced event; the event's own ID is opaque and is not derived from that
hash.

Rezzy provides room authorization checks through `auth::check_auth`,
`auth::check_auth_with_context`, and `auth::check_auth_chain`. These checks do
not run automatically for every state-resolution call. The caller must invoke
the appropriate authorization checks at event receipt and provide the correct
auth-event context. Cryptographic/signature and event-hash verification is a
separate step. `check_auth` calls an `EventVerifier` when one is supplied, but
the trait's methods default to no-op, so the caller must use an implementation
that performs the required checks or verify them independently.

Within the supplied graph and any stored state used with it, each event ID must
identify one event consistently. Rezzy does not detect or resolve event-ID
collisions. In particular, it does not guarantee that two events with the same
v1/v2 event ID refer to the same event body. The caller must enforce this input
contract before resolving or persisting state.

## Usage

```rust
use rezzy::*; // resolve_iterative_sort, LeanEvent, SharedState, StateResVersion, ...
```

## Documentation

Design notes live in the `docs` submodule. A default clone leaves it empty; to
populate it, run:

```sh
git submodule update --init --checkout docs
```

Then see [`docs/design_notes.md`](docs/design_notes.md) for the API overview and
[`docs/architecture.md`](docs/architecture.md) for the design. Source comments
that cite paths under `docs/` refer to the submodule.

## Development

Development is test-first: write the failing test, then the fix.

For maximum speed, build with the `release-max-perf` profile (see `Cargo.toml`)
and `RUSTFLAGS="-C target-cpu=native"`.

[MSC4242]: https://github.com/matrix-org/matrix-spec-proposals/pull/4242
[MSC4297]: https://github.com/matrix-org/matrix-spec-proposals/pull/4297
