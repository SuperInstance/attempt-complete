//! Shared fixture builders for the integration tests. Deterministic only:
//! every ledger is built from explicit ns timestamps, every pack pins
//! `issued_at_ns` so digests are byte-stable.
#![allow(dead_code)]

use attempt_complete::json::Value;
use attempt_complete::ledger;
use attempt_complete::pack::{self, Opts};
use std::path::Path;

pub const T0: i64 = 1_798_770_000_000_000_000;
pub const ISSUED: i64 = 1_798_770_999_000_000_000;

/// pin(ts, cadence, expected) measurement
pub fn pin(ts: i64, cadence: Option<i64>, expected: Option<i64>) -> Value {
    let mut pairs = vec![
        ("schema", Value::Str("attempt-bound/v1".into())),
        ("window", Value::Str("W".into())),
        ("kind", Value::Str("PREREG-PIN".into())),
        ("ts_ns", Value::num_i(ts)),
        ("ref", Value::Str("pin-ref".into())),
    ];
    if let Some(c) = cadence {
        pairs.push(("cadence_ns", Value::num_i(c)));
    }
    if let Some(e) = expected {
        pairs.push(("expected_attempts", Value::num_i(e)));
    }
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub fn seal(ts: i64) -> Value {
    Value::obj(vec![
        ("schema", Value::Str("attempt-bound/v1".into())),
        ("window", Value::Str("W".into())),
        ("kind", Value::Str("SEAL".into())),
        ("ts_ns", Value::num_i(ts)),
        ("ref", Value::Str("seal-ref".into())),
    ])
}

pub fn attempt(id: &str, outcome: &str, ts: i64) -> Value {
    Value::obj(vec![
        ("schema", Value::Str("attempt-cell/v1".into())),
        ("window", Value::Str("W".into())),
        ("attempt_id", Value::Str(id.into())),
        ("outcome", Value::Str(outcome.into())),
        ("started_at_ns", Value::num_i(ts)),
        ("time_src", Value::Str("MEASURED".into())),
        (
            "evidence",
            Value::Arr(vec![Value::obj(vec![
                ("ref", Value::Str(format!("ev/{id}"))),
                ("sha256", Value::Str(format!("{:02x}", id.len()).repeat(32))),
            ])]),
        ),
    ])
}

/// Assemble a full ledger from measurements (ts field mirrors the cell's
/// own ns stamp).
pub fn ledger_text(cells: &[Value]) -> String {
    let mut prev = attempt_complete::GENESIS.to_string();
    let mut out = String::new();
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
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// The canonical clean window: pin@T0, two FAILED (+1s,+2s), OK (+3s),
/// seal (+4s); declared cadence 1.5s and expected 3.
pub fn clean() -> String {
    ledger_text(&[
        pin(T0, Some(1_500_000_000), Some(3)),
        attempt("A1", "FAILED", T0 + 1_000_000_000),
        attempt("A2", "FAILED", T0 + 2_000_000_000),
        attempt("A3", "OK", T0 + 3_000_000_000),
        seal(T0 + 4_000_000_000),
    ])
}

pub fn build(text: &str, opts: Opts) -> Result<pack::Pack, pack::Refusal> {
    let parsed = ledger::load(text).map_err(|issues| pack::Refusal {
        exit: issues[0].exit,
        rule: issues[0].rule,
        detail: format!("line {}: {}", issues[0].line, issues[0].detail),
    })?;
    pack::build(&parsed, &opts)
}

pub fn opts() -> Opts {
    Opts {
        expect_window: None,
        max_gap_ns: None,
        issued_at_ns: ISSUED,
        prereg_artifact: None,
        seal_artifact: None,
    }
}

pub fn fixture(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("fixture {}: {e}", p.display()))
}
