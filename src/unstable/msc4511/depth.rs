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
    /// An `m.room.create` event's state key is absent or not empty.
    InvalidCreateStateKey,
    /// A non-create event has no `prev_events`.
    EmptyPrevEvents,
    /// An `m.room.create` event carries `prev_state_events` in a State-DAG room.
    CreateWithPrevStateEvents,
    /// A non-create event has no `prev_state_events` in a State-DAG room.
    EmptyPrevStateEvents,
    /// A non-State-DAG event carries `prev_state_events`.
    UnexpectedPrevStateEvents,
    /// A State-DAG event omitted its required `depth_state` field.
    MissingDepthState,
    /// A non-State-DAG event carried the forbidden `depth_state` field.
    UnexpectedDepthState { actual: u64 },
    /// `1 + max(prev depth)` exceeds `2^53 - 1`, the largest canonical JSON
    /// integer. The event is rejected; depth is never clamped.
    Overflow,
}

/// Outcome of checking an event against locally available predecessors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepthCheck<Id> {
    /// The event satisfies the depth rule.
    Valid,
    /// Validation must wait until this parent is fetched and validated.
    Deferred(Id),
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
            Self::InvalidCreateStateKey => {
                f.write_str("m.room.create state key is not the empty string")
            }
            Self::EmptyPrevEvents => f.write_str("non-create event has no prev_events"),
            Self::CreateWithPrevStateEvents => f.write_str("m.room.create has prev_state_events"),
            Self::EmptyPrevStateEvents => {
                f.write_str("non-create State-DAG event has no prev_state_events")
            }
            Self::UnexpectedPrevStateEvents => {
                f.write_str("non-State-DAG event carries prev_state_events")
            }
            Self::MissingDepthState => f.write_str("State-DAG event has no depth_state"),
            Self::UnexpectedDepthState { actual } => {
                write!(f, "non-State-DAG event carries depth_state {actual}")
            }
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

/// Checks `depth_state` for a State-DAG event, or enforces its omission in a
/// room without State DAGs. In non-State-DAG rooms, callers pass `None` and
/// commit `u64be(0)` in `sdag`; an explicitly present field is rejected.
///
/// # Errors
///
/// Returns [`DepthError::MissingDepthState`] or
/// [`DepthError::UnexpectedDepthState`] for a field-presence mismatch,
/// [`DepthError::InvalidDepth`] for an out-of-range claim,
/// [`DepthError::CreateWithPrevStateEvents`] or
/// [`DepthError::EmptyPrevStateEvents`] or
/// [`DepthError::UnexpectedPrevStateEvents`] for invalid predecessor shape,
/// [`DepthError::MissingPrev`] if a parent is unavailable, or
/// [`DepthError::Overflow`] if the recurrence exceeds the canonical JSON
/// integer limit.
pub fn check_state_depth<Id: Clone>(
    actual: Option<u64>,
    state_dag: bool,
    is_create: bool,
    prev_state_events: &[Id],
    prev_depth: impl FnMut(&Id) -> Option<u64>,
) -> Result<(), DepthError<Id>> {
    if !state_dag {
        return match actual {
            Some(actual) => Err(DepthError::UnexpectedDepthState { actual }),
            None if prev_state_events.is_empty() => Ok(()),
            None => Err(DepthError::UnexpectedPrevStateEvents),
        };
    }

    let actual = actual.ok_or(DepthError::MissingDepthState)?;
    if actual == 0 || actual > MAX_SAFE_JSON_INTEGER {
        return Err(DepthError::InvalidDepth { actual });
    }
    if is_create {
        if !prev_state_events.is_empty() {
            return Err(DepthError::CreateWithPrevStateEvents);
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
    if prev_state_events.is_empty() {
        return Err(DepthError::EmptyPrevStateEvents);
    }
    let expected = expected_depth(prev_state_events, prev_depth)?;
    if actual == expected {
        Ok(())
    } else {
        Err(DepthError::Mismatch { expected, actual })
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
/// is absent from the provider yields [`DepthCheck::Deferred`], which means
/// fetch and validate the parent before deciding. A parent whose depth is outside `1..=2^53 - 1`
/// yields [`DepthError::InvalidPrevDepth`], and a parent at `2^53 - 1` yields
/// [`DepthError::Overflow`]; either rejects the event. An `m.room.create`
/// event takes the create rule by type alone; a state key other than `""`
/// yields [`DepthError::InvalidCreateStateKey`].
///
/// # Errors
///
/// Returns [`DepthError`] for a rejection, or [`DepthCheck::Deferred`] when a
/// parent is missing.
pub fn check_event_depth<Id, C, E>(
    event: &E,
    events: &impl EventProvider<Id, C, E>,
) -> Result<DepthCheck<Id>, DepthError<Id>>
where
    Id: EventId,
    C: EventContent,
    E: EventLike<Id = Id, Content = C>,
{
    let is_create = event.event_type() == "m.room.create";
    if is_create && event.state_key() != Some("") {
        return Err(DepthError::InvalidCreateStateKey);
    }
    match check_depth(event, is_create, |id| {
        events.get_event(id).map(DagNode::depth)
    }) {
        Ok(()) => Ok(DepthCheck::Valid),
        Err(DepthError::MissingPrev(id)) => Ok(DepthCheck::Deferred(id)),
        Err(error) => Err(error),
    }
}

/// Checks the single-hop depth rule and the causal-count bound together.
///
/// This is the acceptance-time helper for a room version that adopts MSC4511C:
/// pass the validated parent events and the event's validated causal-set count.
///
/// # Errors
///
/// Returns the [`DepthError`] from [`check_depth_bound`] or a depth rejection;
/// returns [`DepthCheck::Deferred`] when a parent is missing.
pub fn check_event_depth_with_count<Id, C, E>(
    event: &E,
    events: &impl EventProvider<Id, C, E>,
    causal_count: u64,
) -> Result<DepthCheck<Id>, DepthError<Id>>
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
    fn state_depth_checks_both_room_shapes() {
        let empty: [&str; 0] = [];
        assert_eq!(
            check_state_depth(None, false, true, &empty, |_| None),
            Ok(())
        );
        assert_eq!(
            check_state_depth(Some(1), false, false, &empty, |_| None),
            Err(DepthError::UnexpectedDepthState { actual: 1 })
        );
        assert_eq!(
            check_state_depth(None, false, false, &["p"], |_| Some(1)),
            Err(DepthError::UnexpectedPrevStateEvents)
        );

        assert_eq!(
            check_state_depth(Some(1), true, true, &empty, |_| None),
            Ok(())
        );
        assert_eq!(
            check_state_depth(None, true, true, &empty, |_| None),
            Err(DepthError::MissingDepthState)
        );
        assert_eq!(
            check_state_depth(Some(2), true, true, &empty, |_| None),
            Err(DepthError::Mismatch {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(
            check_state_depth(Some(1), true, true, &["p"], |_| Some(1)),
            Err(DepthError::CreateWithPrevStateEvents)
        );
        assert_eq!(
            check_state_depth(Some(1), true, false, &empty, |_| None),
            Err(DepthError::EmptyPrevStateEvents)
        );

        let parents = depths(&[("p", 2), ("q", 6)]);
        assert_eq!(
            check_state_depth(Some(7), true, false, &["p", "q"], |id| {
                parents.get(id).copied()
            }),
            Ok(())
        );
        assert_eq!(
            check_state_depth(Some(6), true, false, &["p", "q"], |id| {
                parents.get(id).copied()
            }),
            Err(DepthError::Mismatch {
                expected: 7,
                actual: 6,
            })
        );
        assert_eq!(
            check_state_depth(Some(0), true, false, &["p"], |_| Some(1)),
            Err(DepthError::InvalidDepth { actual: 0 })
        );
        assert_eq!(
            check_state_depth(Some(MAX_SAFE_JSON_INTEGER + 1), true, false, &["p"], |_| {
                Some(1)
            },),
            Err(DepthError::InvalidDepth {
                actual: MAX_SAFE_JSON_INTEGER + 1,
            })
        );
        assert_eq!(
            check_state_depth(Some(3), true, false, &["missing"], |_| None),
            Err(DepthError::MissingPrev("missing"))
        );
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

    fn lean(
        id: &str,
        event_type: &str,
        state_key: Option<&str>,
        depth: u64,
        prev: &[&str],
    ) -> crate::LeanEvent {
        crate::LeanEvent {
            event_id: id.into(),
            event_type: event_type.into(),
            state_key: state_key.map(Into::into),
            depth,
            prev_events: prev.iter().map(|p| (*p).into()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn provider_wrappers_classify_create_and_defer_missing_parents() {
        let mut events: crate::HashMap<alloc::string::String, crate::LeanEvent> =
            crate::HashMap::default();
        let create = lean("c", "m.room.create", Some(""), 1, &[]);
        assert_eq!(check_event_depth(&create, &events), Ok(DepthCheck::Valid));
        events.insert("c".into(), create);

        for key in [None, Some("x")] {
            let bad = lean("b", "m.room.create", key, 1, &[]);
            assert_eq!(
                check_event_depth(&bad, &events),
                Err(DepthError::InvalidCreateStateKey)
            );
        }
        let not_create = lean("n", "m.room.message", Some(""), 1, &[]);
        assert_eq!(
            check_event_depth(&not_create, &events),
            Err(DepthError::EmptyPrevEvents)
        );

        let child = lean("e", "m.room.message", None, 2, &["c"]);
        assert_eq!(check_event_depth(&child, &events), Ok(DepthCheck::Valid));
        assert_eq!(
            check_event_depth_with_count(&child, &events, 1),
            Ok(DepthCheck::Valid)
        );
        assert_eq!(
            check_event_depth_with_count(&child, &events, 0),
            Err(DepthError::CountBound { depth: 2, count: 0 })
        );
        let orphan = lean("o", "m.room.message", None, 2, &["gone"]);
        assert_eq!(
            check_event_depth_with_count(&orphan, &events, 1),
            Ok(DepthCheck::Deferred("gone".into()))
        );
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
