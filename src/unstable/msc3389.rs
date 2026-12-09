//! MSC3389 relation-preserving redaction (`org.matrix.msc3389.10`).
//!
//! The registry row installs [`msc3389_redaction_rule`] as its redaction hook,
//! so the stable redaction table never names or branches on this format.

use crate::basespec::rezzy_types::RedactionRule;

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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::msc3389_redaction_rule;
    use crate::basespec::rezzy_types::{
        redact_json_for_spec, redaction_rule_for_spec, split_redaction_content_for_spec,
        RedactionRule, StateResVersion,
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
        let (kept, rest) = split_redaction_content_for_spec(&content, "m.room.message", spec());
        assert_eq!(
            kept,
            json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": "$t"}})
        );
        assert_eq!(rest, json!({"body": "hi", "m.relates_to": {"key": "x"}}));
    }

    #[test]
    fn plain_event_without_relation_redacts_to_empty() {
        let (kept, _) =
            split_redaction_content_for_spec(&json!({"body": "hi"}), "m.room.message", spec());
        assert_eq!(kept, json!({}));
    }

    #[test]
    fn keeps_v10_state_keys_not_v11() {
        let content = json!({
            "membership": "join",
            "third_party_invite": {"signed": {"a": 1}},
            "m.relates_to": {"rel_type": "r", "event_id": "$e"}
        });
        let (kept, _) = split_redaction_content_for_spec(&content, "m.room.member", spec());
        assert_eq!(
            kept,
            json!({"membership": "join", "m.relates_to": {"rel_type": "r", "event_id": "$e"}})
        );
    }

    #[test]
    fn older_versions_do_not_preserve_relations() {
        let content = json!({"m.relates_to": {"rel_type": "r", "event_id": "$e"}});
        for v in ["10", "11"] {
            assert_eq!(
                crate::basespec::rezzy_types::redaction_preserved_keys("m.room.message", v),
                RedactionRule::None
            );
            assert_eq!(
                crate::basespec::rezzy_types::redact_json(
                    &json!({"type":"m.room.message","content":content.clone()}),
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
        assert!(redact_json_for_spec(&ev, spec()).get("origin").is_some());
    }

    #[test]
    fn hook_is_installed_on_the_row() {
        let rule = redaction_rule_for_spec(spec(), "m.room.message");
        assert_eq!(rule, msc3389_redaction_rule("m.room.message"));
    }
}
