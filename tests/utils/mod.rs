/// Parameterized tests: `cases!(body_fn: name = arg, ...)` expands to
/// `mod body_fn { #[test] fn name() { super::body_fn(arg) } ... }`, so each
/// case is reported separately (`body_fn::name`) without a proc-macro crate.
#[allow(unused_macros)]
macro_rules! cases {
    ($body:ident: $($name:ident = $arg:expr),+ $(,)?) => {
        mod $body {
            #[allow(unused_imports)]
            use super::*;
            $(
                #[test]
                fn $name() {
                    super::$body($arg)
                }
            )+
        }
    };
}

use rezzy::basespec::rezzy_types::LeanEvent;
use rezzy::basespec::rezzy_types::RoomId;
use std::collections::HashMap;

#[allow(dead_code)] // Shared test helper; the oracle regeneration binary does not use it.
pub fn parse_event_json(input: &str) -> Result<LeanEvent, String> {
    let value = rezzy::JsonValue::parse(input).map_err(|error| error.to_string())?;
    LeanEvent::from_value(&value, None)
}

#[allow(dead_code)] // Shared test helper; not every including test target uses it.
pub fn parse_events_value(value: &rezzy::JsonValue) -> Result<Vec<LeanEvent>, String> {
    let values = value
        .as_array()
        .ok_or_else(|| String::from("expected an array of events"))?;
    values
        .iter()
        .map(|value| LeanEvent::from_value(value, None))
        .collect()
}

/// Builds an initial unconflicted state map containing only the `m.room.create` event
/// extracted from the provided `auth_context`. This avoids needing a massive `auth_context`
/// fallback in the production state resolution algorithm just for test fixtures.
pub fn build_unconflicted_state_test_helper(
    auth_context: &HashMap<String, LeanEvent>,
) -> rezzy::PersistentOrdMap<(rezzy::basespec::event_types::EventType, String), String> {
    let mut unconflicted = rezzy::PersistentOrdMap::new();

    // Find the create event in the auth_context
    let mut create_events = auth_context
        .values()
        .filter(|ev| ev.event_type == rezzy::basespec::event_types::M_ROOM_CREATE);
    let create_ev = create_events
        .next()
        .expect("fixture auth_context must contain exactly one m.room.create event");
    assert!(
        create_events.next().is_none(),
        "fixture auth_context must contain exactly one m.room.create event",
    );

    unconflicted.insert(
        (
            rezzy::basespec::event_types::EventType::from(create_ev.event_type.as_str()),
            create_ev
                .state_key
                .clone()
                .expect("create must have state_key"),
        ),
        create_ev.event_id.clone(),
    );

    unconflicted
}

/// Builds an `event_id`-keyed `HashMap` from a slice of events.
#[allow(dead_code)] // Shared test helper; not every including test target uses it.
pub fn to_event_map(events: &[LeanEvent]) -> HashMap<String, LeanEvent> {
    events
        .iter()
        .map(|e| (e.event_id.clone(), e.clone()))
        .collect()
}

/// Parses a fixture file's contents, accepting either a bare array of events or
/// an object with an `"events"` array (the two shapes used across `res/`).
#[allow(dead_code)] // Shared test helper; not every including test target uses it.
pub fn parse_fixture_json(content: &str) -> Vec<LeanEvent> {
    let value = rezzy::JsonValue::parse(content).expect("Failed to parse fixture JSON");
    if value.is_array() {
        parse_events_value(&value).unwrap()
    } else {
        parse_events_value(&value["events"]).unwrap()
    }
}

/// Parses a JSONL file into a vector of [`LeanEvent`]s, skipping blank lines.
#[allow(dead_code)] // Shared test helper; not every including test target uses it.
pub fn parse_jsonl_dag<P: AsRef<std::path::Path>>(path: P) -> Vec<LeanEvent> {
    use std::io::BufRead;

    let file = std::fs::File::open(path.as_ref())
        .unwrap_or_else(|e| panic!("Failed to open {}: {e}", path.as_ref().display()));
    let reader = std::io::BufReader::new(file);
    let mut events = Vec::new();

    for line in reader.lines() {
        let line = line.unwrap();
        if line.trim().is_empty() {
            continue;
        }
        let ev = parse_event_json(&line).expect("Failed to parse event JSON line");
        events.push(ev);
    }
    events
}

/// Collects the string elements of an optional JSON array field into a `Vec`.
fn event_id_list(value: Option<&rezzy::JsonValue>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Parses a multiline JSONL string into a vector of [`LeanEvent`]s.
/// Blank lines and lines starting with "//" are ignored.
pub fn parse_jsonl_events(input: &str) -> Vec<LeanEvent> {
    let mut events = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let value = rezzy::JsonValue::parse(line).expect("Invalid JSONL line");

        let event_id = value
            .get("event_id")
            .and_then(|v| v.as_str())
            .expect("JSONL event must contain string 'event_id'")
            .to_string();
        let event_type = value
            .get("type")
            .and_then(|v| v.as_str())
            .expect("JSONL event must contain string 'type'")
            .to_string();
        let state_key = value
            .get("state_key")
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);
        let sender = value
            .get("sender")
            .and_then(|v| v.as_str())
            .expect("JSONL event must contain string 'sender'")
            .to_string();
        let content = value.get("content").cloned().unwrap_or(rezzy::json!({}));

        let rejected = value
            .get("__rejected")
            .or_else(|| value.get("rejected"))
            .and_then(rezzy::JsonValue::as_bool)
            .unwrap_or(false);
        let soft_fail = value
            .get("__soft_fail")
            .or_else(|| value.get("soft_fail"))
            .and_then(rezzy::JsonValue::as_bool)
            .unwrap_or(false);

        events.push(LeanEvent {
            rejected,
            soft_fail,
            event_id,
            event_type,
            state_key,
            power_level: value
                .get("power_level")
                .and_then(rezzy::JsonValue::as_i64)
                .unwrap_or(0),
            origin_server_ts: value
                .get("origin_server_ts")
                .and_then(rezzy::JsonValue::as_u64)
                .unwrap_or(0),
            sender,
            content,
            prev_events: event_id_list(value.get("prev_events")),
            auth_events: event_id_list(value.get("auth_events")),
            depth: value
                .get("depth")
                .and_then(rezzy::JsonValue::as_u64)
                .unwrap_or(0),
            room_id: value
                .get("room_id")
                .and_then(rezzy::JsonValue::as_str)
                .map(RoomId::from),
        });
    }
    events
}

/// Loads a JSONL fixture file and returns events as a `HashMap` keyed by `event_id`.
#[allow(dead_code)]
pub fn load_jsonl_fixture(path: &str) -> HashMap<String, LeanEvent> {
    let content = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("Failed to read fixture {path}: {e}"));
    parse_jsonl_events(&content)
        .into_iter()
        .map(|ev| (ev.event_id.clone(), ev))
        .collect()
}
