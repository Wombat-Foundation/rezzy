//! Integration tests for experimental room-version authorization rules.

use rezzy::auth::{AuthError, RoomState, StateProvider};
use rezzy::basespec::event_types::M_ROOM_CREATE;
use rezzy::basespec::rezzy_types::{DagNode, EventLike, LeanEvent};
use rezzy::json;
use std::borrow::Cow;

fn create_event(id: &str, sender: &str, room_version: &str) -> LeanEvent {
    LeanEvent {
        event_id: id.into(),
        event_type: M_ROOM_CREATE.into(),
        state_key: Some(String::new()),
        sender: sender.into(),
        content: json!({"room_version": room_version}),
        ..Default::default()
    }
}

fn event(id: &str, event_type: &str, sender: &str) -> LeanEvent {
    LeanEvent {
        event_id: id.into(),
        event_type: event_type.into(),
        sender: sender.into(),
        content: json!({}),
        ..Default::default()
    }
}

#[test]
fn cygnus_create_sender_must_be_a_principal_identifier_and_overlay_declared() {
    let state = RoomState::new();
    let version = rezzy::basespec::rezzy_types::StateResVersion::V2_1;
    let room_version = "tk.nutra.cygnus.12";

    let mxid_sender = create_event("$create", "@alice:example.com", room_version);
    assert!(
        rezzy::auth::check_auth_with_rules::<rezzy::unstable::cygnus::Cygnus, _>(
            &mxid_sender,
            &state,
            version,
            None,
        )
        .is_err()
    );

    let principal_sender = create_event("$create", "@alice", room_version);
    assert!(matches!(
        rezzy::auth::check_auth_with_overlays_with_rules::<rezzy::unstable::cygnus::Cygnus, _>(
            &principal_sender,
            &state,
            version,
            None,
            rezzy::basespec::room_versions::Overlays::NONE,
        ),
        Err(rezzy::auth::AuthError::UnsupportedOverlays { .. })
    ));
    assert!(
        rezzy::auth::check_auth_with_overlays_with_rules::<rezzy::unstable::cygnus::Cygnus, _>(
            &principal_sender,
            &state,
            version,
            None,
            rezzy::basespec::room_versions::Overlays::CYGNUS_IDENTITY,
        )
        .is_ok()
    );
}

struct EventWithSeparateStateEdges {
    event_id: String,
    auth_events: Vec<String>,
    prev_state_events: Vec<String>,
    content: rezzy::JsonValue,
}

impl DagNode for EventWithSeparateStateEdges {
    type Id = String;

    fn event_id(&self) -> &Self::Id {
        &self.event_id
    }

    fn depth(&self) -> u64 {
        0
    }

    fn prev_events(&self) -> &[Self::Id] {
        &[]
    }

    fn auth_events(&self) -> &[Self::Id] {
        &self.auth_events
    }

    fn prev_state_events(&self) -> &[Self::Id] {
        &self.prev_state_events
    }
}

impl EventLike for EventWithSeparateStateEdges {
    type Content = rezzy::JsonValue;

    fn event_type(&self) -> Cow<'_, str> {
        Cow::Borrowed("m.room.message")
    }

    fn sender(&self) -> &'static str {
        "@alice:example.com"
    }

    fn state_key(&self) -> Option<&str> {
        None
    }

    fn power_level(&self) -> i64 {
        0
    }

    fn origin_server_ts(&self) -> u64 {
        0
    }

    fn content(&self) -> &Self::Content {
        &self.content
    }
}

struct EmptyState;

impl StateProvider<String, rezzy::JsonValue, EventWithSeparateStateEdges> for EmptyState {
    fn get_event(
        &self,
        _event_type: &str,
        _state_key: &str,
    ) -> Option<&EventWithSeparateStateEdges> {
        None
    }
}

#[test]
fn msc4242_prev_state_events_limit_in_check_auth() {
    let event = EventWithSeparateStateEdges {
        event_id: "$ev:example.com".into(),
        auth_events: Vec::new(),
        prev_state_events: (0..21).map(|i| format!("$state{i}")).collect(),
        content: json!({}),
    };
    let result = rezzy::auth::check_auth_with_rules::<rezzy::unstable::msc4242::V2_2, _>(
        &event,
        &EmptyState,
        rezzy::unstable::msc4242::VERSION,
        None,
    );
    assert!(matches!(
        result,
        Err(AuthError::InvalidSyntax(ref msg))
            if msg.contains("prev_state_events exceeds maximum allowed length of 20")
    ));
}

#[test]
fn v2_2_auth_context_skips_auth_events_selection_rules() {
    let mut provider: rezzy::HashMap<String, LeanEvent> = rezzy::HashMap::new();
    let prev_state: Vec<String> = (0..15)
        .map(|i| {
            let id = format!("$state{i}:example.com");
            provider.insert(id.clone(), event(&id, "m.room.topic", "@admin:example.com"));
            id
        })
        .collect();

    let create = create_event(
        "$create:example.com",
        "@admin:example.com",
        "org.matrix.msc4242.12",
    );
    let mut state = RoomState::new();
    state.insert((M_ROOM_CREATE.to_string(), String::new()), create);
    state.insert(
        (
            rezzy::basespec::event_types::M_ROOM_MEMBER.to_string(),
            "@admin:example.com".to_string(),
        ),
        LeanEvent {
            event_id: "$admin_join:example.com".into(),
            event_type: rezzy::basespec::event_types::M_ROOM_MEMBER.into(),
            state_key: Some("@admin:example.com".into()),
            sender: "@admin:example.com".into(),
            content: json!({"membership": "join"}),
            ..Default::default()
        },
    );

    let message = LeanEvent {
        event_id: "$msg:example.com".into(),
        event_type: "m.room.message".into(),
        sender: "@admin:example.com".into(),
        auth_events: prev_state,
        content: json!({}),
        ..Default::default()
    };
    let result = rezzy::auth::check_auth_with_context_and_overlays_with_rules::<
        rezzy::unstable::msc4242::V2_2,
        _,
        _,
        _,
    >(
        &message,
        &state,
        rezzy::unstable::msc4242::VERSION,
        None,
        Some(&provider),
        rezzy::basespec::room_versions::Overlays::NONE,
    );
    assert!(
        result.is_ok(),
        "V2.2 auth-context checks must not validate prev_state_events against classic auth selection: {result:?}"
    );
}
