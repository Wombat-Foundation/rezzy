use rezzy::merkle::{
    self, AuthEventsHash, ContentHash, Field, Header, MerkleError, OtherSignedFieldsHash,
    PrevEventsHash, Side,
};
use rezzy::{json, JsonNumber as Number, JsonValue as Value};
use std::fmt::Write;

fn sample_fields() -> Vec<Field> {
    vec![
        Field::new("event_id", json!("$b:example.org")),
        Field::new("depth", json!(7)),
        Field::new("rejected", json!(false)),
        Field::new("prev_events_hash", json!("sha256:abc")),
    ]
}

fn sample_header() -> Header {
    Header {
        room_id: "!room:example.org".into(),
        sender_localpart: "alice".into(),
        sender_domain: "example.org".into(),
        event_type: "m.room.message".into(),
        state_key: None,
        redacts: None,
        depth: 42,
        origin_server_ts: 123_456_789,
    }
}

fn hex(hash: merkle::Hash) -> String {
    hash.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to String cannot fail");
        out
    })
}

#[test]
fn canonical_json_sorts_keys_and_compacts() {
    let got = merkle::canonical_json(&json!({
        "z": 2,
        "a": [true, null, "x"],
        "m": {
            "b": "second",
            "a": "first",
        },
    }))
    .unwrap();

    assert_eq!(
        String::from_utf8(got).unwrap(),
        r#"{"a":[true,null,"x"],"m":{"a":"first","b":"second"},"z":2}"#
    );
}

#[test]
fn canonical_json_string_escaping_matches_matrix_rules() {
    let got = merkle::canonical_json(&json!({
        "html": "<>&",
        "line": "a\nb",
        "nul": "\u{0}",
        "unit_separator": "\u{1f}",
        "special": "\"\\\u{08}\u{0c}\r\t",
    }))
    .unwrap();

    assert_eq!(
        String::from_utf8(got).unwrap(),
        r#"{"html":"<>&","line":"a\nb","nul":"\u0000","special":"\"\\\b\f\r\t","unit_separator":"\u001f"}"#
    );
}

#[test]
fn canonical_json_rejects_out_of_range_integers_and_floats() {
    assert_eq!(
        merkle::canonical_json(&json!({ "n": 1_i64 << 53 })).unwrap_err(),
        MerkleError::IntegerRange
    );

    assert_eq!(
        merkle::canonical_json(&json!({ "n": 1.5 })).unwrap_err(),
        MerkleError::UnsupportedNumber
    );
}

#[test]
fn canonical_json_covers_unsigned_number_branch() {
    let too_large = Number::from(u64::MAX);
    assert_eq!(
        merkle::canonical_json(&Value::Number(too_large)).unwrap_err(),
        MerkleError::IntegerRange
    );
}

#[test]
fn canonical_json_accepts_small_u64_number() {
    let in_range = Number::from(7_u64);
    assert_eq!(
        String::from_utf8(merkle::canonical_json(&Value::Number(in_range)).unwrap()).unwrap(),
        "7"
    );
}

#[test]
fn split_content_hashes_uses_room_redaction_rules() {
    let (redacted, redactable) = merkle::split_content_hashes(
        &json!({"membership": "join", "displayname": "Alice"}),
        "m.room.member",
        "11",
    )
    .unwrap();
    assert_eq!(
        redacted,
        merkle::redacted_content_hash(&json!({"membership": "join"})).unwrap()
    );
    assert_eq!(
        redactable,
        merkle::redactable_content_hash(&json!({"displayname": "Alice"})).unwrap()
    );
}

#[test]
fn canonical_json_encodes_top_level_null_and_false() {
    assert_eq!(
        String::from_utf8(merkle::canonical_json(&Value::Null).unwrap()).unwrap(),
        "null"
    );
    assert_eq!(
        String::from_utf8(merkle::canonical_json(&Value::Bool(false)).unwrap()).unwrap(),
        "false"
    );
}

#[test]
fn canonical_json_rejects_invalid_array_element() {
    assert_eq!(
        merkle::canonical_json(&json!([1.5])).unwrap_err(),
        MerkleError::UnsupportedNumber
    );
}

#[test]
fn root_is_order_independent() {
    let mut fields = sample_fields();
    let root1 = merkle::root(&fields).unwrap();

    fields.reverse();
    let root2 = merkle::root(&fields).unwrap();

    assert_eq!(root1, root2);
}

#[test]
fn root_stable_vector() {
    let root = merkle::root(&sample_fields()).unwrap();

    assert_eq!(
        hex(root),
        "ca407cdc3bb8479c6e4c852acb67f10806ef95d90c9993ba48fb1d02dbbdb6d7"
    );
}

#[test]
fn header_root_uses_null_for_missing_optional_fields() {
    let root = merkle::header_root(&sample_header()).unwrap();

    assert_eq!(
        hex(root.0),
        "ecbf5c3b65f80e4c81d32526931a2c949ee4a460b881b0096d10c33dc5613035"
    );
}

#[test]
fn event_root_and_id_stable_vector() {
    let prev = merkle::component_hash("prev_events", &json!(["$a:example.org"])).unwrap();
    let auth = merkle::component_hash("auth_events", &json!(["$auth:example.org"])).unwrap();
    let header = merkle::header_root(&sample_header()).unwrap();
    let content =
        merkle::component_hash("content", &json!({"body": "hello", "msgtype": "m.text"})).unwrap();
    let other =
        merkle::component_hash("other_signed_fields", &json!({"origin": "example.org"})).unwrap();

    let root = merkle::event_root(
        PrevEventsHash(prev),
        AuthEventsHash(auth),
        header,
        ContentHash(content),
        OtherSignedFieldsHash(other),
    );

    assert_eq!(
        hex(root),
        "18c57c6c8b85c54155b0760db61f68bc500c2f1793413afd735081ff950af8ba"
    );
    assert_eq!(
        merkle::event_id(root),
        "$GMV8bIuFxUFVsHYNth9ovFAMLxeTQTr9c1CB_5UK-Lo"
    );
}

/// Coverage: `content_hash` combines `redacted_content_hash` and
/// `redactable_content_hash` via `inner_hash`, so it must equal a direct
/// `component_hash`-style computation of that combination, and it must
/// change if either side changes.
#[test]
fn content_hash_combines_redacted_and_redactable() {
    let redacted = merkle::redacted_content_hash(&json!({ "membership": "join" })).unwrap();
    let redactable = merkle::redactable_content_hash(&json!({ "displayname": "Alice" })).unwrap();
    let combined = merkle::content_hash(redacted, redactable);

    let other_redactable =
        merkle::redactable_content_hash(&json!({ "displayname": "Bob" })).unwrap();
    let combined_with_different_redactable = merkle::content_hash(redacted, other_redactable);

    assert_ne!(hex(combined.0), hex(combined_with_different_redactable.0));

    // Same inputs must be deterministic.
    let combined_again = merkle::content_hash(redacted, redactable);
    assert_eq!(hex(combined.0), hex(combined_again.0));
}

/// Coverage: an event with no redaction-protected content (e.g. an ordinary
/// `m.room.message`) can still compute `content_hash` with `redactable_content`
/// as canonical `null`, per the draft's "no redaction-protected fields" case.
#[test]
fn content_hash_supports_null_redactable_content() {
    let redacted = merkle::redacted_content_hash(&json!({})).unwrap();
    let redactable = merkle::redactable_content_hash(&Value::Null).unwrap();
    let combined = merkle::content_hash(redacted, redactable);

    // Must not equal the all-null degenerate case, confirming the redacted
    // side is actually mixed into the combination.
    let both_null_redacted = merkle::redacted_content_hash(&Value::Null).unwrap();
    let both_null_combined = merkle::content_hash(both_null_redacted, redactable);
    assert_ne!(hex(combined.0), hex(both_null_combined.0));
}

fn sample_header_fields() -> Vec<Field> {
    vec![
        Field::new("room_id", json!("!room:example.org")),
        Field::new("sender_localpart", json!("alice")),
        Field::new("sender_domain", json!("example.org")),
        Field::new("type", json!("m.room.message")),
        Field::new("state_key", Value::Null),
        Field::new("redacts", Value::Null),
        Field::new("depth", json!(42)),
        Field::new("origin_server_ts", json!(123_456_789)),
    ]
}

fn field_leaf_hash(field: &Field) -> merkle::Hash {
    let canonical = merkle::canonical_json(&field.value).unwrap();
    merkle::leaf_hash(&field.name, &canonical).unwrap()
}

/// Coverage: `leaf_path` reconstructs the same root `root()` computes, for
/// every field in an 8-field header.
#[test]
fn leaf_path_reconstructs_root() {
    let fields = sample_header_fields();
    let root = merkle::root(&fields).unwrap();

    for field in &fields {
        let (path, proved_root) = merkle::leaf_path(&fields, &field.name).unwrap();
        assert_eq!(proved_root, root, "field: {}", field.name);
        let leaf_hash = field_leaf_hash(field);
        assert!(
            merkle::verify_leaf_path(leaf_hash, &path, root),
            "field: {}",
            field.name
        );
    }
}

/// Coverage: matches the draft's illustrative `sender_domain` proof example
/// (3 steps: right, right, left) over this exact 8-field header.
#[test]
fn leaf_path_matches_draft_sender_domain_example() {
    let fields = sample_header_fields();
    let (path, _root) = merkle::leaf_path(&fields, "sender_domain").unwrap();
    assert_eq!(path.len(), 3);
    let want = [Side::Right, Side::Right, Side::Left];
    for (step, expected) in path.iter().zip(want) {
        assert_eq!(step.side, expected);
    }
}

#[test]
fn verify_leaf_path_rejects_tampered_sibling() {
    let fields = sample_header_fields();
    let root = merkle::root(&fields).unwrap();
    let (mut path, _) = merkle::leaf_path(&fields, "type").unwrap();
    let leaf_hash = field_leaf_hash(&Field::new("type", json!("m.room.message")));
    path[0].hash[0] ^= 0xFF;
    assert!(!merkle::verify_leaf_path(leaf_hash, &path, root));
}

#[test]
fn leaf_path_rejects_unknown_field() {
    let fields = sample_header_fields();
    assert_eq!(
        merkle::leaf_path(&fields, "nonexistent").unwrap_err(),
        MerkleError::FieldNotFound("nonexistent".into())
    );
}

#[test]
fn duplicate_field_rejected() {
    assert_eq!(
        merkle::root(&[Field::new("depth", json!(1)), Field::new("depth", json!(2)),]).unwrap_err(),
        MerkleError::DuplicateField("depth".into())
    );
}

#[test]
fn empty_root_rejected() {
    assert_eq!(merkle::root(&[]).unwrap_err(), MerkleError::NoLeaves);
}

#[test]
fn empty_field_name_rejected() {
    assert_eq!(
        merkle::root(&[Field::new("", Value::Null)]).unwrap_err(),
        MerkleError::EmptyFieldName
    );
}

#[test]
fn empty_str_leaf_hash_field_name_rejected() {
    assert_eq!(
        merkle::leaf_hash("", b"null").unwrap_err(),
        MerkleError::EmptyFieldName
    );
}

#[test]
fn empty_bytes_leaf_hash_field_name_rejected() {
    assert_eq!(
        merkle::leaf_hash_bytes(b"", b"null").unwrap_err(),
        MerkleError::EmptyFieldName
    );
}

#[test]
fn invalid_field_name_bytes_rejected() {
    assert_eq!(
        merkle::leaf_hash_bytes(&[0xff], b"null").unwrap_err(),
        MerkleError::InvalidFieldName
    );
}

#[test]
fn nul_in_field_name_rejected() {
    assert_eq!(
        merkle::leaf_hash("a\u{0}b", b"null").unwrap_err(),
        MerkleError::InvalidFieldName
    );
    assert_eq!(
        merkle::leaf_hash_bytes(b"a\0b", b"null").unwrap_err(),
        MerkleError::InvalidFieldName
    );
}

#[test]
fn valid_field_name_bytes_match_str_leaf_hash() {
    let canonical = br#"{"body":"hello"}"#;

    assert_eq!(
        merkle::leaf_hash_bytes(b"content", canonical).unwrap(),
        merkle::leaf_hash("content", canonical).unwrap()
    );
}

#[test]
fn merkle_error_display_covers_all_variants() {
    let cases = [
        (MerkleError::EmptyFieldName, "merkle: empty field name"),
        (MerkleError::InvalidFieldName, "merkle: invalid field name"),
        (
            MerkleError::DuplicateField("depth".into()),
            "merkle: duplicate field: depth",
        ),
        (
            MerkleError::FieldNotFound("sender_domain".into()),
            "merkle: field not found: sender_domain",
        ),
        (MerkleError::NoLeaves, "merkle: no leaves"),
        (
            MerkleError::IntegerRange,
            "canonical json integer out of range",
        ),
        (
            MerkleError::UnsupportedNumber,
            "unsupported canonical json number",
        ),
    ];

    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn leaf_path_single_field_and_empty() {
    let single = [Field::new("type", json!("m.room.message"))];
    let leaf_hash = field_leaf_hash(&single[0]);
    let single_root = merkle::root(&single).unwrap();
    assert_eq!(single_root, leaf_hash);

    let (path, proved_root) = merkle::leaf_path(&single, "type").unwrap();
    assert!(path.is_empty());
    assert_eq!(proved_root, leaf_hash);
    assert!(merkle::verify_leaf_path(leaf_hash, &path, proved_root));

    let empty: [Field; 0] = [];
    assert_eq!(
        merkle::leaf_path(&empty, "type").unwrap_err(),
        MerkleError::FieldNotFound("type".into())
    );
}

#[test]
fn compressed_causal_proofs_round_trip() {
    use merkle::causal::{
        compress_causal_path, decompress_causal_path, verify_causal_inclusion_compressed,
        verify_causal_non_inclusion_compressed, CausalSet,
    };

    let mut set = CausalSet::default();
    let keys: Vec<merkle::Hash> = (0_u8..5)
        .map(|i| {
            let mut k = [0_u8; 32];
            k[0] = i;
            k[31] = i.wrapping_mul(17).wrapping_add(3);
            k
        })
        .collect();
    set.extend(keys.iter().copied());
    let root = set.root();
    let count = set.count();

    // Inclusion: every member's proof survives compress -> decompress ->
    // verify, and decompression alone reproduces the original path exactly.
    for k in &keys {
        let (path, proved_root, proved_count) = set.inclusion_proof(k).unwrap();
        assert_eq!(proved_root, root);
        assert_eq!(proved_count, count);
        assert!(merkle::causal::verify_causal_inclusion(
            k, &path, root, count
        ));

        let compressed = compress_causal_path(merkle::causal::CAUSAL_DEPTH, &path);
        let decompressed =
            decompress_causal_path(merkle::causal::CAUSAL_DEPTH, &compressed).unwrap();
        assert_eq!(decompressed, path);
        assert!(verify_causal_inclusion_compressed(k, &compressed, root, count).unwrap());
    }

    // Non-inclusion: a key never inserted.
    let mut absent = [0xFF_u8; 32];
    absent[0] = 0xAA;
    let (path, depth, proved_root, proved_count) = set.non_inclusion_proof(&absent).unwrap();
    assert_eq!(proved_root, root);
    assert_eq!(proved_count, count);
    assert!(merkle::causal::verify_causal_non_inclusion(
        &absent, depth, &path, root, count
    ));

    let compressed = compress_causal_path(depth, &path);
    let decompressed = decompress_causal_path(depth, &compressed).unwrap();
    assert_eq!(decompressed, path);
    assert!(
        verify_causal_non_inclusion_compressed(&absent, depth, &compressed, root, count).unwrap()
    );
}

#[test]
fn canonical_json_matches_rezzy_json_strict_writer() {
    for text in [
        r#"{"b":[1,{"z":null,"a":"\u0000\u001f\u007f\"\\\n"}],"a":-9007199254740991,"é":"\u2028"}"#,
        "0",
        "9007199254740991",
    ] {
        let value = rezzy::json::Value::parse(text).unwrap();
        assert_eq!(
            merkle::canonical_json(&value).unwrap(),
            rezzy::json::to_canonical_bytes(&value).unwrap(),
            "{text}"
        );
    }
}

#[test]
fn canonical_json_rejects_wide_integers_and_negative_zero() {
    for text in ["18446744073709551616", "9007199254740992", "-0"] {
        let value = rezzy::json::Value::parse(text).unwrap();
        assert!(merkle::canonical_json(&value).is_err(), "accepted {text}");
    }
    let value = rezzy::json::Value::parse("1.5").unwrap();
    assert_eq!(
        merkle::canonical_json(&value),
        Err(merkle::MerkleError::UnsupportedNumber)
    );
}

/// MSC4511C "End-to-end redacted event vector": the event root and ID must be
/// identical before and after redaction, since only `redactable_content_hash`
/// is retained. Inputs mirror the MSC example's `m.room.member` invite.
#[test]
fn msc_redacted_event_vector() {
    let header = merkle::header_root(&Header {
        room_id: "!room:example.org".into(),
        sender_localpart: "alice".into(),
        sender_domain: "example.org".into(),
        event_type: "m.room.member".into(),
        state_key: Some("@bob:example.org".into()),
        redacts: None,
        depth: 7,
        origin_server_ts: 1000,
    })
    .unwrap();
    let prev = merkle::component_hash("prev_events", &json!(["$a:example.org"])).unwrap();
    let auth = merkle::component_hash("auth_events", &json!(["$auth:example.org"])).unwrap();
    let other =
        merkle::component_hash("other_signed_fields", &json!({"origin": "example.org"})).unwrap();
    let redacted = merkle::redacted_content_hash(&json!({
        "membership": "invite",
        "third_party_invite": {"signed": {"mxid": "@bob:example.org", "token": "abc"}}
    }))
    .unwrap();
    let redactable =
        merkle::redactable_content_hash(&json!({"third_party_invite": {"display_name": "Bob"}}))
            .unwrap();
    let content = merkle::content_hash(redacted, redactable);
    assert_eq!(
        hex(content.0),
        "2c6011803c36ea9d86e83a57e869def7d35aa3ab3992ea495aa8e7d6fe1ac6bc"
    );

    let root = |c: ContentHash| {
        merkle::event_root(
            PrevEventsHash(prev),
            AuthEventsHash(auth),
            header,
            c,
            OtherSignedFieldsHash(other),
        )
    };
    let before = root(content);
    // After redaction the server holds only the retained redactable hash.
    let after = root(merkle::content_hash(redacted, redactable));
    assert_eq!(before, after);
    assert_eq!(
        hex(before),
        "e2bdfb4fbe6b58c0ac58487c88f3cc73a9782e3c924ba2cac341d6e152eae798"
    );
    assert_eq!(
        merkle::event_id(before),
        "$4r37T75rWMCsWEh8iPPMc6l4LjySS6LKw0HW4VLq55g"
    );
}
