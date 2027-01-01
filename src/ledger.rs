//! The attempt ledger: a JSONL hash chain of attempt/bound cells.
//!
//! Envelope shape is the house chain shape —
//! `{seq, ts, measurement, prev_hash, sha256}` with the record hash over
//! canonical JSON of `{seq, ts, measurement, prev_hash}` — but with a
//! DOMAIN-SEPARATED genesis: `prev_hash` of record 0 is
//! [`crate::GENESIS`] (`sha256("ATTEMPT-COMPLETE-GENESIS")`), not 64 zeros.
//! That keeps a ledger verifiable with house semantics while being
//! unmistakably NOT a fleet measurement tape (dual-walkers refuse it at
//! line 1 — pinned by KAT).
//!
//! `measurement` is one of:
//!
//! - `attempt-cell/v1` —
//!   `{schema, window, attempt_id, outcome, started_at_ns, time_src,
//!    evidence: [{ref, sha256}]}`
//!   with `outcome` in `OK|FAILED|ABORTED|TIMEOUT` and `time_src` in
//!   `MEASURED|DERIVED` (a DERIVED timestamp was reconstructed from a
//!   documented method, never from a tape record — honest labels only).
//! - `attempt-bound/v1` —
//!   `{schema, window, kind, ts_ns, ref, artifact_sha256?, cadence_ns?}`
//!   with `kind` in `PREREG-PIN|SEAL`; exactly one of each per ledger.
//!   `cadence_ns` on the pin declares the window's attempt cadence
//!   (max-attempt-gap); absent it, the gap bound derives from the ledger's
//!   own span median (see [`crate::pack`]).

use crate::json::Value;
use crate::sha256::sha256_hex;
use crate::{GENESIS, LEDGER_BOUND_SCHEMA, LEDGER_CELL_SCHEMA};

/// A ledger integrity / schema finding. `exit` is the code it forces.
#[derive(Debug)]
pub struct Issue {
    pub line: usize,
    pub exit: u8,
    pub rule: &'static str,
    pub detail: String,
}

/// One parsed attempt.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub line: usize,
    pub seq: u64,
    pub record_sha256: String,
    pub attempt_id: String,
    pub outcome: Outcome,
    pub started_at_ns: i64,
    pub time_src: String,
    /// (ref, sha256) pairs, kept in ledger order.
    pub evidence: Vec<(String, String)>,
}

/// The four witnessed outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed,
    Aborted,
    Timeout,
}

impl Outcome {
    pub fn token(self) -> &'static str {
        match self {
            Outcome::Ok => "OK",
            Outcome::Failed => "FAILED",
            Outcome::Aborted => "ABORTED",
            Outcome::Timeout => "TIMEOUT",
        }
    }
    fn parse(s: &str) -> Option<Outcome> {
        match s {
            "OK" => Some(Outcome::Ok),
            "FAILED" => Some(Outcome::Failed),
            "ABORTED" => Some(Outcome::Aborted),
            "TIMEOUT" => Some(Outcome::Timeout),
            _ => None,
        }
    }
}

/// A parsed boundary cell.
#[derive(Debug, Clone)]
pub struct Bound {
    pub line: usize,
    pub seq: u64,
    pub record_sha256: String,
    pub ts_ns: i64,
    pub reference: String,
    pub artifact_sha256: Option<String>,
    pub cadence_ns: Option<i64>,
    /// Declared at pin time and chain-pinned: the minimum number
    /// of attempts this window must contain. Dropping attempts from the
    /// ledger cannot edit the pin cell without breaking the chain — this is
    /// the SHARP completeness law (see crate::pack).
    pub expected_attempts: Option<i64>,
}

/// A fully classified ledger ready for the laws.
#[derive(Debug)]
pub struct Parsed {
    pub window: String,
    pub pin: Bound,
    pub seal: Bound,
    pub attempts: Vec<Attempt>,
    pub records: u64,
    pub head_seq: u64,
    pub head_record_sha256: String,
    pub file_sha256: String,
}

/// The chain hash input fields, in the house set, sorted by the canonical
/// writer. Takes the RAW parsed values so re-hashing reproduces the exact
/// bytes the writer produced (numeric tokens preserved).
pub fn record_hash(seq: &Value, ts: &Value, measurement: &Value, prev_hash: &Value) -> String {
    let obj = Value::obj(vec![
        ("seq", seq.clone()),
        ("ts", ts.clone()),
        ("measurement", measurement.clone()),
        ("prev_hash", prev_hash.clone()),
    ]);
    sha256_hex(obj.canonical().as_bytes())
}

/// Raw envelope line, kept parsed for hashing fidelity.
struct Raw {
    line: usize,
    seq: Value,
    ts: Value,
    measurement: Value,
    prev_hash: String,
    sha256: String,
}

impl Raw {
    fn rehash(&self) -> String {
        record_hash(
            &self.seq,
            &self.ts,
            &self.measurement,
            &Value::Str(self.prev_hash.clone()),
        )
    }
}

/// Load, chain-walk, and classify a ledger. Errors are returned as the
/// FULL issue list (like verify_tape.py reports every line), the caller
/// prints them all and exits with the highest-priority code.
pub fn load(text: &str) -> Result<Parsed, Vec<Issue>> {
    let file_sha256 = crate::sha256::sha256_hex(text.as_bytes());
    let mut issues: Vec<Issue> = Vec::new();
    let mut raws: Vec<Raw> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lineno = idx + 1;
        let rec = match Value::parse(t) {
            Ok(v) => v,
            Err(e) => {
                issues.push(Issue {
                    line: lineno,
                    exit: crate::EXIT_CHAIN,
                    rule: "PARSE",
                    detail: e,
                });
                continue;
            }
        };
        let mut miss: Vec<&str> = Vec::new();
        for k in ["seq", "ts", "measurement", "prev_hash", "sha256"] {
            if rec.get(k).is_none() {
                miss.push(k);
            }
        }
        if !miss.is_empty() {
            issues.push(Issue {
                line: lineno,
                exit: crate::EXIT_CHAIN,
                rule: "MISSING-FIELDS",
                detail: miss.join(","),
            });
            continue;
        }
        let raw = Raw {
            line: lineno,
            seq: rec.get("seq").cloned().unwrap_or(Value::Null),
            ts: rec.get("ts").cloned().unwrap_or(Value::Null),
            measurement: rec.get("measurement").cloned().unwrap_or(Value::Null),
            prev_hash: rec
                .get("prev_hash")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            sha256: rec
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        };
        raws.push(raw);
    }

    // --- chain walk -----------------------------------------------------
    let mut expected_seq: u64 = 0;
    let mut prev_hash = GENESIS.to_string();
    for r in &raws {
        if r.seq.as_u64() != Some(expected_seq) {
            issues.push(Issue {
                line: r.line,
                exit: crate::EXIT_CHAIN,
                rule: "SEQ-ORDER",
                detail: format!("expected {} got {:?}", expected_seq, r.seq),
            });
        }
        if r.prev_hash != prev_hash {
            issues.push(Issue {
                line: r.line,
                exit: crate::EXIT_CHAIN,
                rule: "CHAIN-BREAK",
                detail: format!("expected_prev {} got_prev {}", prev_hash, r.prev_hash),
            });
        }
        let want = r.rehash();
        if want != r.sha256 {
            issues.push(Issue {
                line: r.line,
                exit: crate::EXIT_CHAIN,
                rule: "HASH-MISMATCH",
                detail: format!("expected {} got {}", want, r.sha256),
            });
        }
        expected_seq = r.seq.as_u64().unwrap_or(expected_seq) + 1;
        prev_hash = r.sha256.clone();
    }
    if !issues.is_empty() {
        return Err(issues);
    }

    // --- classify ---------------------------------------------------------
    let mut window = String::new();
    let mut pin: Option<Bound> = None;
    let mut seal: Option<Bound> = None;
    let mut attempts: Vec<Attempt> = Vec::new();
    for r in &raws {
        let m = &r.measurement;
        let schema = m.get("schema").and_then(Value::as_str).unwrap_or_default();
        let w = m.get("window").and_then(Value::as_str).unwrap_or_default();
        if window.is_empty() {
            window = w.to_string();
        } else if w != window {
            issues.push(Issue {
                line: r.line,
                exit: crate::EXIT_ORDER,
                rule: "WINDOW-MISMATCH",
                detail: format!("cell names window '{}' but ledger is '{}'", w, window),
            });
        }
        let record_sha256 = r.sha256.clone();
        let seq = r.seq.as_u64().unwrap_or(0);
        match schema {
            LEDGER_CELL_SCHEMA => {
                let aid = req_str(m, "attempt_id", r.line, "OK", &mut issues);
                let out_tok = req_str(m, "outcome", r.line, "OK", &mut issues);
                let ts = req_i64(m, "started_at_ns", r.line, &mut issues);
                let tsrc = req_str(m, "time_src", r.line, "MEASURED", &mut issues);
                let outcome = match Outcome::parse(&out_tok) {
                    Some(o) => Some(o),
                    None => {
                        issues.push(Issue {
                            line: r.line,
                            exit: crate::EXIT_CHAIN,
                            rule: "BAD-OUTCOME",
                            detail: format!("'{out_tok}' not in OK|FAILED|ABORTED|TIMEOUT"),
                        });
                        None
                    }
                };
                if tsrc != "MEASURED" && tsrc != "DERIVED" {
                    issues.push(Issue {
                        line: r.line,
                        exit: crate::EXIT_CHAIN,
                        rule: "BAD-TIME-SRC",
                        detail: format!("'{tsrc}' not in MEASURED|DERIVED"),
                    });
                }
                let ev = match m.get("evidence") {
                    Some(Value::Arr(items)) => {
                        let mut v = Vec::new();
                        for it in items {
                            let er = it.get("ref").and_then(Value::as_str).unwrap_or_default();
                            let eh = it.get("sha256").and_then(Value::as_str).unwrap_or_default();
                            if er.is_empty() || eh.is_empty() {
                                issues.push(Issue {
                                    line: r.line,
                                    exit: crate::EXIT_CHAIN,
                                    rule: "BAD-EVIDENCE",
                                    detail: "evidence entries need non-empty ref+sha256".into(),
                                });
                            }
                            v.push((er.to_string(), eh.to_string()));
                        }
                        v
                    }
                    _ => {
                        issues.push(Issue {
                            line: r.line,
                            exit: crate::EXIT_CHAIN,
                            rule: "BAD-EVIDENCE",
                            detail: "evidence must be an array".into(),
                        });
                        Vec::new()
                    }
                };
                if let (Some(outcome), false) = (outcome, aid.is_empty()) {
                    if ts >= 0 && !tsrc.is_empty() {
                        attempts.push(Attempt {
                            line: r.line,
                            seq,
                            record_sha256,
                            attempt_id: aid,
                            outcome,
                            started_at_ns: ts,
                            time_src: tsrc,
                            evidence: ev,
                        });
                    }
                } else if !tsrc.is_empty() {
                    // required-field issues already recorded above; nothing
                    // further to reject here.
                }
            }
            LEDGER_BOUND_SCHEMA => {
                let kind = req_str(m, "kind", r.line, "PREREG-PIN", &mut issues);
                let ts = req_i64(m, "ts_ns", r.line, &mut issues);
                let reference = req_str(m, "ref", r.line, "", &mut issues);
                let art = m
                    .get("artifact_sha256")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string());
                if let Some(a) = &art {
                    if !is_hex64(a) {
                        issues.push(Issue {
                            line: r.line,
                            exit: crate::EXIT_CHAIN,
                            rule: "BAD-DIGEST",
                            detail: format!("artifact_sha256 '{a}' is not 64 hex"),
                        });
                    }
                }
                let expected = match m.get("expected_attempts") {
                    Some(v) => {
                        let x = v.as_i64();
                        if x.map_or(true, |n| n <= 0) {
                            issues.push(Issue {
                                line: r.line,
                                exit: crate::EXIT_CHAIN,
                                rule: "BAD-EXPECTED-ATTEMPTS",
                                detail: "expected_attempts must be a positive integer".into(),
                            });
                            None
                        } else {
                            x
                        }
                    }
                    None => None,
                };
                let cadence = match m.get("cadence_ns") {
                    Some(v) => {
                        let c = v.as_i64();
                        if c.map_or(true, |x| x <= 0) {
                            issues.push(Issue {
                                line: r.line,
                                exit: crate::EXIT_CHAIN,
                                rule: "BAD-CADENCE",
                                detail: "cadence_ns must be a positive integer".into(),
                            });
                            None
                        } else {
                            c
                        }
                    }
                    None => None,
                };
                let b = Bound {
                    line: r.line,
                    seq,
                    record_sha256,
                    ts_ns: ts,
                    reference,
                    artifact_sha256: art,
                    cadence_ns: cadence,
                    expected_attempts: expected,
                };
                match kind.as_str() {
                    "PREREG-PIN" => {
                        if pin.is_some() {
                            issues.push(Issue {
                                line: r.line,
                                exit: crate::EXIT_ORDER,
                                rule: "MULTIPLE-PINS",
                                detail: "a ledger carries exactly one PREREG-PIN".into(),
                            });
                        }
                        pin = Some(b);
                    }
                    "SEAL" => {
                        if seal.is_some() {
                            issues.push(Issue {
                                line: r.line,
                                exit: crate::EXIT_ORDER,
                                rule: "MULTIPLE-SEALS",
                                detail: "a ledger carries exactly one SEAL".into(),
                            });
                        }
                        seal = Some(b);
                    }
                    other => {
                        issues.push(Issue {
                            line: r.line,
                            exit: crate::EXIT_CHAIN,
                            rule: "BAD-KIND",
                            detail: format!("'{other}' not in PREREG-PIN|SEAL"),
                        });
                    }
                }
            }
            other => {
                issues.push(Issue {
                    line: r.line,
                    exit: crate::EXIT_CHAIN,
                    rule: "UNKNOWN-SCHEMA",
                    detail: format!(
                        "'{other}' not in {}|{}",
                        LEDGER_CELL_SCHEMA, LEDGER_BOUND_SCHEMA
                    ),
                });
            }
        }
    }
    if !issues.is_empty() {
        return Err(issues);
    }
    let pin = match pin {
        Some(p) => p,
        None => {
            return Err(vec![Issue {
                line: 0,
                exit: crate::EXIT_ORDER,
                rule: "WINDOW-UNBOUNDED",
                detail: "ledger has no PREREG-PIN cell".into(),
            }])
        }
    };
    let seal = match seal {
        Some(s) => s,
        None => {
            return Err(vec![Issue {
                line: 0,
                exit: crate::EXIT_ORDER,
                rule: "WINDOW-UNBOUNDED",
                detail: "ledger has no SEAL cell".into(),
            }])
        }
    };
    let head_seq = raws
        .last()
        .map(|r| r.seq.as_u64().unwrap_or(0))
        .unwrap_or(0);
    let head_record_sha256 = raws
        .last()
        .map(|r| r.sha256.clone())
        .unwrap_or_else(|| GENESIS.to_string());
    Ok(Parsed {
        window,
        pin,
        seal,
        attempts,
        records: raws.len() as u64,
        head_seq,
        head_record_sha256,
        file_sha256,
    })
}

/// Required string field; records an issue and returns "" when absent.
fn req_str(m: &Value, key: &str, line: usize, _dflt: &str, issues: &mut Vec<Issue>) -> String {
    match m.get(key).and_then(Value::as_str) {
        Some(s) => s.to_string(),
        None => {
            issues.push(Issue {
                line,
                exit: crate::EXIT_CHAIN,
                rule: "MISSING-FIELD",
                detail: format!("measurement.{key} required (string)"),
            });
            String::new()
        }
    }
}

/// Required integer field: the value must be a bare-integer token
/// (writers never emit floats in fleet chains — prereg law).
fn req_i64(m: &Value, key: &str, line: usize, issues: &mut Vec<Issue>) -> i64 {
    match m.get(key) {
        Some(v) => match int_token(v) {
            Some(x) => x,
            None => {
                issues.push(Issue {
                    line,
                    exit: crate::EXIT_CHAIN,
                    rule: "NON-INTEGER",
                    detail: format!("measurement.{key} must be an integer ns token"),
                });
                -1
            }
        },
        None => {
            issues.push(Issue {
                line,
                exit: crate::EXIT_CHAIN,
                rule: "MISSING-FIELD",
                detail: format!("measurement.{key} required (integer)"),
            });
            -1
        }
    }
}

/// Integer only: digits with optional sign, no `.`/`e`.
pub fn int_token(v: &Value) -> Option<i64> {
    match v {
        Value::Num(t) => {
            if t.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                t.parse::<i64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Build one ledger record's hash fields for a writer (used by tests and
/// by `attempt-complete init` in later versions): canonical line bytes.
pub fn build_line(seq: u64, ts_ns: i64, measurement: &Value, prev_hash: &str) -> String {
    let fields = Value::obj(vec![
        ("seq", Value::num_u(seq)),
        ("ts", Value::num_i(ts_ns)),
        ("measurement", measurement.clone()),
        ("prev_hash", Value::Str(prev_hash.to_string())),
    ]);
    let h = record_hash(
        fields.get("seq").unwrap(),
        fields.get("ts").unwrap(),
        fields.get("measurement").unwrap(),
        fields.get("prev_hash").unwrap(),
    );
    let out = Value::obj(vec![
        ("seq", Value::num_u(seq)),
        ("ts", Value::num_i(ts_ns)),
        ("measurement", measurement.clone()),
        ("prev_hash", Value::Str(prev_hash.to_string())),
        ("sha256", Value::Str(h)),
    ]);
    out.canonical()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn int_token_rejects_floats() {
        assert_eq!(int_token(&Value::Num("17".into())), Some(17));
        assert_eq!(int_token(&Value::Num("1.0".into())), None);
        assert_eq!(int_token(&Value::Num("1e3".into())), None);
        assert_eq!(int_token(&Value::Str("1".into())), None);
    }
    #[test]
    fn hex64_gate() {
        assert!(is_hex64(&"a".repeat(64)));
        assert!(!is_hex64(&"a".repeat(63)));
        assert!(!is_hex64(&"z".repeat(64)));
    }
}
