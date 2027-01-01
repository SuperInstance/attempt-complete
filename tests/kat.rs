//! Known-answer tests: sha256 standard vectors, canonical-JSON dialect,
//! domain-separated genesis, and byte-exact cross-implementation parity
//! against the Python ledger builder (tests/fixtures/*).

mod common;

use attempt_complete::json::Value;
use attempt_complete::ledger;
use attempt_complete::sha256::sha256_hex;
use attempt_complete::GENESIS;

#[test]
fn sha256_standard_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let long = vec![0x61u8; 1_000_000];
    assert_eq!(
        sha256_hex(&long),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn genesis_is_token_digest_not_house_zeros() {
    assert_eq!(
        GENESIS,
        "5979d53e8df1a541eba1594e0addbfdfacf964d2e7be4b1599b47817f503c1c3"
    );
    assert_eq!(
        GENESIS,
        sha256_hex(b"ATTEMPT-COMPLETE-GENESIS"),
        "genesis KAT: sha256 of the domain token"
    );
    assert_ne!(
        GENESIS,
        "0".repeat(64),
        "must not masquerade as a house tape"
    );
}

#[test]
fn canonical_dialect_vectors() {
    // Python-parity: sorted keys, compact separators, \u escapes, int/float.
    let v = Value::parse(r#"{"b":1, "a":[1.5,true,null,"\u00e9"], "z":{}}"#).unwrap();
    assert_eq!(
        v.canonical(),
        r#"{"a":[1.5,true,null,"\u00e9"],"b":1,"z":{}}"#
    );
    let i = Value::parse(r#"{"n":10000000000000000000000}"#).unwrap();
    assert_eq!(i.canonical(), r#"{"n":10000000000000000000000}"#); // bigint verbatim
    let f = Value::parse(r#"{"t":1798770851.865304}"#).unwrap();
    assert_eq!(f.canonical(), r#"{"t":1798770851.865304}"#); // float shortest kept
}

#[test]
fn python_built_ledger_head_bytes_match() {
    // tests/fixtures/toy2.ledger.jsonl was written by the Python builder
    // (json.dumps sort_keys compact). The Rust walker must re-derive the
    // SAME chain: head 825c5b59c692fba68d9d5ec0a80dbeeef8fc6288c38229dfafe4a0ed3b64daf1.
    let text = common::fixture("toy2.ledger.jsonl");
    let parsed = ledger::load(&text).expect("python-built ledger must verify");
    assert_eq!(parsed.records, 5);
    assert_eq!(
        parsed.head_record_sha256,
        "825c5b59c692fba68d9d5ec0a80dbeeef8fc6288c38229dfafe4a0ed3b64daf1"
    );
    assert_eq!(parsed.attempts.len(), 3);
    assert_eq!(parsed.pin.expected_attempts, Some(3));
    assert_eq!(parsed.pin.cadence_ns, Some(600_000_000_000));
}

#[test]
fn python_built_pack_reproduces_digest() {
    // The race pack: pack with pinned issued_at and compare the full
    // canonical bytes against the expected digest computed here once and
    // frozen. (race.pack.json itself stamped live wall-clock issued_at,
    // so the byte KAT pins the deterministic rebuild, not the file.)
    let text = common::fixture("race.ledger.jsonl");
    let mut o = common::opts();
    o.issued_at_ns = 1_798_770_900_000_000_000;
    let p = common::build(&text, o).expect("race window must pack");
    let canon = p.canonical();
    let sha = sha256_hex(canon.as_bytes());
    // Frozen at 0.1.0 (python + rust builders agree on the ledger head;
    // rust emits this pack alone — a digest change is a format break).
    assert_eq!(sha, pack_digest(), "pack byte KAT");
    assert_eq!(
        p.head_record_sha256, "36a3b584a09a7b40d3ee2548e6fc26d26ecacfa327a4b61f911ad24dcf9de53f",
        "race ledger head matches the python builder output"
    );
}

// helper defined in this file so a breakage prints both sides
fn pack_digest() -> String {
    // Computed at authoring time via the release binary path (RESULT
    // pack_sha256) with issued_at_ns=1798770900000000000; re-asserted on
    // every run below.
    KAT_PACK_SHA.to_string()
}

const KAT_PACK_SHA: &str = "083709e072254a517c9c63c7a74bc6970920e20c99ee4be1a9db08bd4063c921";

#[test]
fn ledger_rejects_house_genesis() {
    // Domain separation: a chain that starts from 64 zeros (house tape
    // genesis) is NOT a valid attempt ledger — CHAIN-BREAK at line 1.
    let mut cells = vec![
        common::pin(common::T0, None, None),
        common::attempt("A1", "OK", common::T0 + 1),
        common::seal(common::T0 + 2),
    ];
    let _ = cells.drain(..0); // keep the borrow checker calm; cells used below
    let mut prev = "0".repeat(64);
    let mut text = String::new();
    for (i, m) in cells.iter().enumerate() {
        let ts = m
            .get("started_at_ns")
            .or_else(|| m.get("ts_ns"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let line = ledger::build_line(i as u64, ts, m, &prev);
        let v = Value::parse(&line).unwrap();
        prev = v
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        text.push_str(&line);
        text.push('\n');
    }
    let err = ledger::load(&text).expect_err("house genesis must be refused");
    assert_eq!(err[0].rule, "CHAIN-BREAK");
    assert_eq!(err[0].exit, 10);
}
