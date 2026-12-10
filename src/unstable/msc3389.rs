//! MSC3389 relation-preserving redaction (`org.matrix.msc3389.10`).
//!
//! [`Msc3389`] is the version-owned rules type: it overrides the whole
//! redaction-table operation with [`msc3389_redaction_rule`], so the stock
//! redaction code never names or branches on this format. The registry row
//! only records the declarative v10 profile.

use crate::basespec::rezzy_types::RedactionRule;

/// The MSC3389 rules type. It sees this format's registry row and owns its
/// relation-preserving redaction table.
#[derive(Clone, Copy, Debug, Default)]
pub struct Msc3389;

impl crate::basespec::rules::Rules for Msc3389 {
    fn lookup(
        room_version: &str,
    ) -> Option<&'static crate::basespec::room_versions::RoomVersionSpec> {
        crate::unstable::room_versions::lookup_any(room_version)
            .filter(|s| s.id == "org.matrix.msc3389.10")
    }

    fn redaction_rule(
        _spec: &crate::basespec::room_versions::RoomVersionSpec,
        event_type: &str,
    ) -> RedactionRule {
        msc3389_redaction_rule(event_type)
    }
}

/// Redaction rules for `org.matrix.msc3389.10`: exactly room v10's per-type
/// tables, each extended with `m.relates_to.rel_type` and
/// `m.relates_to.event_id` (MSC3389). Spelled out as static slices because
/// [`RedactionRule::Keys`] borrows `'static` data.
#[must_use]
pub fn msc3389_redaction_rule(event_type: &str) -> RedactionRule {
    use crate::basespec::event_types::{
        M_ROOM_CREATE, M_ROOM_HISTORY_VISIBILITY, M_ROOM_JOIN_RULES, M_ROOM_MEMBER,
        M_ROOM_POWER_LEVELS,
    };
    match event_type {
        M_ROOM_CREATE => {
            RedactionRule::Keys(&["creator", "m.relates_to.rel_type", "m.relates_to.event_id"])
        }
        M_ROOM_MEMBER => RedactionRule::Keys(&[
            "membership",
            "join_authorised_via_users_server",
            "m.relates_to.rel_type",
            "m.relates_to.event_id",
        ]),
        M_ROOM_POWER_LEVELS => RedactionRule::Keys(&[
            "ban",
            "events",
            "events_default",
            "kick",
            "redact",
            "state_default",
            "users",
            "users_default",
            "m.relates_to.rel_type",
            "m.relates_to.event_id",
        ]),
        M_ROOM_JOIN_RULES => RedactionRule::Keys(&[
            "join_rule",
            "allow",
            "m.relates_to.rel_type",
            "m.relates_to.event_id",
        ]),
        M_ROOM_HISTORY_VISIBILITY => RedactionRule::Keys(&[
            "history_visibility",
            "m.relates_to.rel_type",
            "m.relates_to.event_id",
        ]),
        // Every other type (including aliases and redactions) preserves no
        // content in v10; the relation keys are the only survivors.
        _ => RedactionRule::Keys(&["m.relates_to.rel_type", "m.relates_to.event_id"]),
    }
}

/// The MSC3389 wire room-version id.
pub const VERSION: &str = "org.matrix.msc3389.10";

/// Applies MSC3389 redaction to a raw PDU `Value`.
#[must_use]
pub fn redact_json(value: &crate::json::Value) -> crate::json::Value {
    crate::basespec::rezzy_types::redact_json_with_rules::<Msc3389>(value, VERSION)
}

/// Splits content into the MSC3389-redacted and redactable halves.
#[must_use]
pub fn split_redaction_content(
    content: &crate::json::Value,
    event_type: &str,
) -> (crate::json::Value, crate::json::Value) {
    crate::basespec::rezzy_types::split_redaction_content_with_rules::<Msc3389>(
        content, event_type, VERSION,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{msc3389_redaction_rule, redact_json, split_redaction_content};
    use crate::basespec::rezzy_types::{
        redaction_preserved_keys_with_rules, RedactionRule, StateResVersion,
    };
    use crate::json::json;

    const V: &str = "org.matrix.msc3389.10";

    fn spec() -> &'static crate::basespec::room_versions::RoomVersionSpec {
        crate::unstable::room_versions::lookup_any(V).expect("msc3389 row")
    }

    #[test]
    fn preserves_only_relation_rel_type_and_event_id() {
        let content = json!({
            "body": "hi",
            "m.relates_to": {"rel_type": "m.annotation", "event_id": "$t", "key": "x"}
        });
        let (kept, rest) = split_redaction_content(&content, "m.room.message");
        assert_eq!(
            kept,
            json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": "$t"}})
        );
        assert_eq!(rest, json!({"body": "hi", "m.relates_to": {"key": "x"}}));
    }

    #[test]
    fn plain_event_without_relation_redacts_to_empty() {
        let (kept, _) = split_redaction_content(&json!({"body": "hi"}), "m.room.message");
        assert_eq!(kept, json!({}));
    }

    #[test]
    fn keeps_v10_state_keys_not_v11() {
        let content = json!({
            "membership": "join",
            "third_party_invite": {"signed": {"a": 1}},
            "m.relates_to": {"rel_type": "r", "event_id": "$e"}
        });
        let (kept, _) = split_redaction_content(&content, "m.room.member");
        assert_eq!(
            kept,
            json!({"membership": "join", "m.relates_to": {"rel_type": "r", "event_id": "$e"}})
        );
    }

    #[test]
    fn older_versions_do_not_preserve_relations() {
        for v in ["10", "11"] {
            assert_eq!(
                crate::basespec::rezzy_types::redaction_preserved_keys("m.room.message", v),
                RedactionRule::None
            );
            assert_eq!(
                crate::basespec::rezzy_types::redact_json(
                    &json!({"type":"m.room.message","content":{"m.relates_to":{"rel_type":"r","event_id":"$e"}}}),
                    v
                )["content"],
                json!({})
            );
        }
    }

    #[test]
    fn uses_v2_state_res_and_v10_top_level() {
        assert_eq!(spec().resolver, StateResVersion::V2);
        let ev = json!({"type":"m.room.message","origin":"o","content":{}});
        assert!(redact_json(&ev).get("origin").is_some());
    }

    #[test]
    fn rules_own_the_redaction_table() {
        assert_eq!(
            redaction_preserved_keys_with_rules::<super::Msc3389>("m.room.message", V),
            msc3389_redaction_rule("m.room.message")
        );
    }
}
