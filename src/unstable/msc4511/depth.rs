// Copyright 2026 Shane Jaroch
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! MSC4511C depth rule: `depth == 1 + max(prev depth)`.
//!
//! Current Matrix room versions do not check an event's `depth` against its
//! `prev_events`, and base auth does not call this. A room version that adopts
//! MSC4511C MUST reject an event that fails it. The check is a single hop:
//! parents must already have passed it, so by induction every accepted depth
//! equals the longest path back to `m.room.create`, which has depth 1.

use core::fmt;

use crate::basespec::event_types::MAX_SAFE_JSON_INTEGER;
use crate::basespec::rezzy_types::{DagNode, EventContent, EventId, EventLike, EventProvider};

/// Why an event failed the MSC4511C depth rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepthError<Id> {
    /// A `prev_events` entry's depth is not known locally. Validation is
    /// deferred until the parent is fetched and validated; this is not a
    /// rejection.
    MissingPrev(Id),
    /// The claimed depth differs from `1 + max(prev depth)`.
    Mismatch { expected: u64, actual: u64 },
    /// The event's own depth is outside `1..=2^53 - 1`.
    InvalidDepth { actual: u64 },
    /// A parent's depth is outside `1..=2^53 - 1`.
    InvalidPrevDepth { id: Id, actual: u64 },
    /// `depth > count + 1`, where `count` is the validated causal-set count.
    CountBound { depth: u64, count: u64 },
    /// An `m.room.create` event carries `prev_events`.
    CreateWithPrevEvents,
    /// A non-create event has no `prev_events`.
    EmptyPrevEvents,
    /// `1 + max(prev depth)` exceeds `2^53 - 1`, the largest canonical JSON
    /// integer. The event is rejected; depth is never clamped.
    Overflow,
}

impl<Id: fmt::Debug> core::error::Error for DepthError<Id> {}

impl<Id: fmt::Debug> fmt::Display for DepthError<Id> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrev(id) => write!(f, "depth of prev event {id:?} is unknown"),
            Self::Mismatch { expected, actual } => {
                write!(f, "depth {actual} != 1 + max(prev depth) = {expected}")
            }
            Self::InvalidDepth { actual } => {
                write!(f, "depth {actual} is outside 1..=2^53 - 1")
            }
            Self::InvalidPrevDepth { id, actual } => {
                write!(
                    f,
                    "prev event {id:?} has depth {actual}, outside 1..=2^53 - 1"
                )
            }
            Self::CountBound { depth, count } => {
                write!(f, "depth {depth} exceeds causal count {count} + 1")
            }
            Self::CreateWithPrevEvents => f.write_str("m.room.create has prev_events"),
            Self::EmptyPrevEvents => f.write_str("non-create event has no prev_events"),
            Self::Overflow => f.write_str("depth exceeds 2^53 - 1"),
        }
    }
}

/// The depth an event with these parents must claim: `1 + max(prev depth)`,
/// or `1` with no parents (`m.room.create`).
///
/// An empty predecessor list returns `Ok(1)`; callers must separately check
/// that the event is `m.room.create` with the required empty state key.
///
/// # Errors
///
/// [`DepthError::MissingPrev`] if `prev_depth` returns `None` for a parent;
/// [`DepthError::Overflow`] if the result exceeds `2^53 - 1`.
pub fn expected_depth<'a, Id: 'a + Clone>(
    prev_events: impl IntoIterator<Item = &'a Id>,
    mut prev_depth: impl FnMut(&Id) -> Option<u64>,
) -> Result<u64, DepthError<Id>> {
    let mut max = 0_u64;
    for id in prev_events {
        let d = prev_depth(id).ok_or_else(|| DepthError::MissingPrev(id.clone()))?;
        if d == 0 || d > MAX_SAFE_JSON_INTEGER {
            return Err(DepthError::InvalidPrevDepth {
                id: id.clone(),
                actual: d,
            });
        }
        max = max.max(d);
    }
    match max.checked_add(1) {
        Some(d) if d <= MAX_SAFE_JSON_INTEGER => Ok(d),
        _ => Err(DepthError::Overflow),
    }
}

/// Applies the fail-fast invariant `depth - 1 <= count`.
///
/// Valid events satisfy this as a consequence of the depth rule and causal-set
/// recurrence. The check may reject an event before fetching predecessors,
/// even when `count` is unvalidated; passing the check proves nothing.
///
/// # Errors
///
/// [`DepthError::InvalidDepth`] when `depth` is outside the allowed range, or
/// [`DepthError::CountBound`] when the claimed depth exceeds the bound.
pub fn check_depth_bound<Id>(depth: u64, count: u64) -> Result<(), DepthError<Id>> {
    if depth == 0 || depth > MAX_SAFE_JSON_INTEGER {
        return Err(DepthError::InvalidDepth { actual: depth });
    }
    if depth.saturating_sub(1) > count {
        return Err(DepthError::CountBound { depth, count });
    }
    Ok(())
}

/// Checks `event.depth() == 1 + max(prev depth)`.
///
/// `prev_depth` returns the depth of an already validated parent, or `None`
/// if it is not held locally.
///
/// # Errors
///
/// See [`DepthError`].
pub fn check_depth<E: DagNode>(
    event: &E,
    is_create: bool,
    prev_depth: impl FnMut(&E::Id) -> Option<u64>,
) -> Result<(), DepthError<E::Id>> {
    let actual = event.depth();
    if actual == 0 || actual > MAX_SAFE_JSON_INTEGER {
        return Err(DepthError::InvalidDepth { actual });
    }
    if is_create {
        if !event.prev_events().is_empty() {
            return Err(DepthError::CreateWithPrevEvents);
        }
        return if actual == 1 {
            Ok(())
        } else {
            Err(DepthError::Mismatch {
                expected: 1,
                actual,
            })
        };
    }
    if event.prev_events().is_empty() {
        return Err(DepthError::EmptyPrevEvents);
    }
    let expected = expected_depth(event.prev_events(), prev_depth)?;
    if actual == expected {
        Ok(())
    } else {
        Err(DepthError::Mismatch { expected, actual })
    }
}

/// Checks the depth rule against an [`EventProvider`] of validated parents.
///
/// This is the homeserver-facing wrapper around [`check_depth`]. A parent that
/// is absent from the provider yields [`DepthError::MissingPrev`], which means
/// defer and fetch, not reject. A parent whose depth is `u64::MAX` yields
/// [`DepthError::Overflow`] and the event is rejected.
///
/// # Errors
///
/// See [`DepthError`].
pub fn check_event_depth<Id, C, E>(
    event: &E,
    events: &impl EventProvider<Id, C, E>,
) -> Result<(), DepthError<Id>>
where
    Id: EventId,
    C: EventContent,
    E: EventLike<Id = Id, Content = C>,
{
    let event_type = event.event_type();
    check_depth(
        event,
        is_msc4511_create(&event_type, event.state_key()),
        |id| events.get_event(id).map(DagNode::depth),
    )
}

fn is_msc4511_create(event_type: &str, state_key: Option<&str>) -> bool {
    event_type == "m.room.create" && state_key == Some("")
}

/// Checks the single-hop depth rule and the causal-count bound together.
///
/// This is the acceptance-time helper for a room version that adopts MSC4511C:
/// pass the validated parent events and the event's validated causal-set count.
///
/// # Errors
///
/// Returns the [`DepthError`] from [`check_event_depth`] or
/// [`check_depth_bound`].
pub fn check_event_depth_with_count<Id, C, E>(
    event: &E,
    events: &impl EventProvider<Id, C, E>,
    causal_count: u64,
) -> Result<(), DepthError<Id>>
where
    Id: EventId,
    C: EventContent,
    E: EventLike<Id = Id, Content = C>,
{
    check_depth_bound(event.depth(), causal_count)?;
    check_event_depth(event, events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    fn depths(pairs: &[(&'static str, u64)]) -> BTreeMap<&'static str, u64> {
        pairs.iter().copied().collect()
    }

    fn exp(
        prevs: &[&'static str],
        m: &BTreeMap<&'static str, u64>,
    ) -> Result<u64, DepthError<&'static str>> {
        expected_depth(prevs, |id| m.get(id).copied())
    }

    #[test]
    fn create_is_one() {
        assert_eq!(exp(&[], &depths(&[])), Ok(1));
    }

    #[test]
    fn one_plus_max_of_parents() {
        let m = depths(&[("a", 3), ("b", 9), ("c", 5)]);
        assert_eq!(exp(&["a", "b", "c"], &m), Ok(10));
    }

    #[test]
    fn missing_parent_defers() {
        let m = depths(&[("a", 3)]);
        assert_eq!(exp(&["a", "x"], &m), Err(DepthError::MissingPrev("x")));
    }

    #[test]
    fn overflow_is_rejected_not_clamped() {
        let m = depths(&[
            ("a", MAX_SAFE_JSON_INTEGER - 1),
            ("b", MAX_SAFE_JSON_INTEGER),
        ]);
        assert_eq!(exp(&["a"], &m), Ok(MAX_SAFE_JSON_INTEGER));
        assert_eq!(exp(&["b"], &m), Err(DepthError::Overflow));
        let m = depths(&[("c", u64::MAX)]);
        assert_eq!(
            exp(&["c"], &m),
            Err(DepthError::InvalidPrevDepth {
                id: "c",
                actual: u64::MAX,
            })
        );
    }

    struct Ev {
        id: &'static str,
        depth: u64,
        prev: alloc::vec::Vec<&'static str>,
    }

    impl DagNode for Ev {
        type Id = &'static str;
        fn event_id(&self) -> &Self::Id {
            &self.id
        }
        fn depth(&self) -> u64 {
            self.depth
        }
        fn prev_events(&self) -> &[Self::Id] {
            &self.prev
        }
        fn auth_events(&self) -> &[Self::Id] {
            &[]
        }
    }

    #[test]
    fn create_and_empty_prev_events_are_gated() {
        let empty = alloc::vec::Vec::new();
        let create = Ev {
            id: "c",
            depth: 1,
            prev: empty.clone(),
        };
        assert_eq!(check_depth(&create, true, |_| None), Ok(()));
        let zero = Ev {
            id: "c",
            depth: 0,
            prev: empty.clone(),
        };
        assert_eq!(
            check_depth(&zero, true, |_| None),
            Err(DepthError::InvalidDepth { actual: 0 })
        );
        let create_with_prev = Ev {
            id: "c",
            depth: 1,
            prev: alloc::vec!["p"],
        };
        assert_eq!(
            check_depth(&create_with_prev, true, |_| Some(1)),
            Err(DepthError::CreateWithPrevEvents)
        );
        let non_create_empty = Ev {
            id: "e",
            depth: 1,
            prev: empty,
        };
        assert_eq!(
            check_depth(&non_create_empty, false, |_| None),
            Err(DepthError::EmptyPrevEvents)
        );
        let create_depth_two = Ev {
            id: "c",
            depth: 2,
            prev: alloc::vec::Vec::new(),
        };
        assert_eq!(
            check_depth(&create_depth_two, true, |_| None),
            Err(DepthError::Mismatch {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(
            check_depth(
                &Ev {
                    id: "c",
                    depth: MAX_SAFE_JSON_INTEGER + 1,
                    prev: alloc::vec::Vec::new(),
                },
                true,
                |_| None,
            ),
            Err(DepthError::InvalidDepth {
                actual: MAX_SAFE_JSON_INTEGER + 1,
            })
        );
    }

    #[test]
    fn create_requires_the_empty_state_key() {
        assert!(is_msc4511_create("m.room.create", Some("")));
        assert!(!is_msc4511_create("m.room.create", None));
        assert!(!is_msc4511_create("m.room.create", Some("not-empty")));
        assert!(!is_msc4511_create("m.room.message", Some("")));
    }

    #[test]
    fn invalid_actual_depth_is_rejected() {
        let m = depths(&[("a", 1)]);
        let too_large = Ev {
            id: "e",
            depth: MAX_SAFE_JSON_INTEGER + 1,
            prev: alloc::vec!["a"],
        };
        assert_eq!(
            check_depth(&too_large, false, |id| m.get(id).copied()),
            Err(DepthError::InvalidDepth {
                actual: MAX_SAFE_JSON_INTEGER + 1,
            })
        );
    }

    #[test]
    fn invalid_parent_depth_is_named() {
        let m = depths(&[
            ("zero", 0),
            ("max", MAX_SAFE_JSON_INTEGER),
            ("over", MAX_SAFE_JSON_INTEGER + 1),
        ]);
        let child = Ev {
            id: "e",
            depth: 2,
            prev: alloc::vec!["zero"],
        };
        assert_eq!(
            check_depth(&child, false, |id| m.get(id).copied()),
            Err(DepthError::InvalidPrevDepth {
                id: "zero",
                actual: 0,
            })
        );
        let child = Ev {
            id: "e",
            depth: MAX_SAFE_JSON_INTEGER,
            prev: alloc::vec!["max"],
        };
        assert_eq!(
            check_depth(&child, false, |id| m.get(id).copied()),
            Err(DepthError::Overflow)
        );
        let child = Ev {
            id: "e",
            depth: 2,
            prev: alloc::vec!["over"],
        };
        assert_eq!(
            check_depth(&child, false, |id| m.get(id).copied()),
            Err(DepthError::InvalidPrevDepth {
                id: "over",
                actual: MAX_SAFE_JSON_INTEGER + 1,
            })
        );
    }

    #[test]
    fn causal_count_bounds_depth() {
        assert_eq!(check_depth_bound::<()>(1, 0), Ok(()));
        assert_eq!(check_depth_bound::<()>(2, 1), Ok(()));
        assert_eq!(
            check_depth_bound::<()>(MAX_SAFE_JSON_INTEGER + 1, 0),
            Err(DepthError::InvalidDepth {
                actual: MAX_SAFE_JSON_INTEGER + 1
            })
        );
        assert_eq!(
            check_depth_bound::<()>(0, 0),
            Err(DepthError::InvalidDepth { actual: 0 })
        );
        assert_eq!(
            check_depth_bound::<()>(3, 1),
            Err(DepthError::CountBound { depth: 3, count: 1 })
        );
    }

    #[test]
    fn check_depth_accepts_and_rejects() {
        let m = depths(&[("a", 4), ("b", 7)]);
        let ok = Ev {
            id: "e",
            depth: 8,
            prev: alloc::vec!["a", "b"],
        };
        assert_eq!(check_depth(&ok, false, |id| m.get(id).copied()), Ok(()));
        for depth in [7, 9, 1] {
            let bad = Ev {
                id: "e",
                depth,
                prev: alloc::vec!["a", "b"],
            };
            assert_eq!(
                check_depth(&bad, false, |id| m.get(id).copied()),
                Err(DepthError::Mismatch {
                    expected: 8,
                    actual: depth
                })
            );
        }
    }
}
