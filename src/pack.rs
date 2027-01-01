//! The packer and its four laws. `pack` turns a loaded ledger into
//! `attempt-complete-pack/v1` — or refuses with a named rule and an exit
//! code. `verify` re-derives everything from bytes on disk and compares
//! against the stored pack, so a stranger re-runs the exact same laws.
//!
//! Refusal priority (deterministic, documented): **10** chain/schema >
//! **20** attempt-order law > **21** gap > **22** all-failed. A gap check
//! is skipped when it is undecidable (zero attempts and no declared/CLI
//! cadence) so the existential refusal 22 stays honest.
//!
//! Completeness is enforced by TWO laws inside [prereg-pin, seal-close]:
//!
//! (a) COUNT LAW (sharp, exit 21 `ATTEMPT-COUNT`): the pin cell may declare
//!     `expected_attempts`. The pin is chain-pinned — deleting attempts from
//!     the ledger cannot rewrite the declaration without breaking the chain
//!     (exit 10) — so `found < declared` PROVES dropped attempts. This is
//!     the pre-registration discipline the instrument exists to enforce.
//! (b) SPAN LAW (exit 21 `GAP`): no span exceeds the max-attempt-gap, which
//!     resolves: CLI `--max-gap-ns` (`CLI`) > pin `cadence_ns` (`DECLARED`)
//!     > `2 x median(inter-attempt spans + last-to-seal span)` (`DERIVED`,
//!     needs >=1 attempt). A DERIVED bound never constrains the
//!     pin-to-first span (a rate wait is legitimate there); DECLARED/CLI
//!     bounds all spans. Documented limit: a single dropped attempt in a
//!     perfectly even ledger makes one span exactly 2x the post-deletion
//!     median — boundary equality PASSES the strict `>` span test; the
//!     sharp detector for that shape is law (a) or a declared cadence.
//!
//! Every refusal names the exact gap: `after <id|PREREG-PIN> until
//! <id|SEAL> span Xns > max_gap Yns (source)` or `declared N, found M`.

use crate::json::Value;
use crate::ledger::{Attempt, Bound, Outcome, Parsed};
use crate::{PACK_SCHEMA, VERSION};
use std::path::PathBuf;

/// Pack build options.
#[derive(Default)]
pub struct Opts {
    /// Expected window tag (from `--window`); cells must already agree.
    pub expect_window: Option<String>,
    /// Gap override (`--max-gap-ns`).
    pub max_gap_ns: Option<i64>,
    /// Deterministic issue stamp (`--issued-at-ns`); 0 = stamp wall-clock.
    pub issued_at_ns: i64,
    /// Live artifacts to cross-check bound cells against (`--prereg-artifact`,
    /// `--seal-artifact`): their file sha256 must equal the cell pin.
    pub prereg_artifact: Option<PathBuf>,
    pub seal_artifact: Option<PathBuf>,
}

/// A named refusal: exit code + rule token + one-line detail.
#[derive(Debug)]
pub struct Refusal {
    pub exit: u8,
    pub rule: &'static str,
    pub detail: String,
}

fn refuse(exit: u8, rule: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        exit,
        rule,
        detail: detail.into(),
    }
}

/// One enumerated attempt inside the pack (anti-theater list, ledger order).
#[derive(Debug, Clone)]
pub struct PackAttempt {
    pub seq: u64,
    pub record_sha256: String,
    pub attempt_id: String,
    pub started_at_ns: i64,
    pub outcome: Outcome,
    pub time_src: String,
    pub evidence: Vec<(String, String)>,
}

/// The emitted pack manifest.
#[derive(Debug)]
pub struct Pack {
    pub window: String,
    pub issued_at_ns: i64,
    pub max_gap_ns: i64,
    pub cadence_source: &'static str,
    pub pin: PackBound,
    pub seal: PackBound,
    pub attempts: Vec<PackAttempt>,
    pub counts: [u64; 4], // ok, failed, aborted, timeout
    pub records: u64,
    pub head_seq: u64,
    pub head_record_sha256: String,
    pub ledger_sha256: String,
}

/// One boundary as recorded in the pack.
#[derive(Debug)]
pub struct PackBound {
    pub seq: u64,
    pub record_sha256: String,
    pub ts_ns: i64,
    pub reference: String,
    pub artifact_sha256: Option<String>,
}

impl Pack {
    pub fn to_value(&self) -> Value {
        let bound = |b: &PackBound, kind: &str| {
            let mut pairs = vec![
                ("kind", Value::Str(kind.into())),
                ("ref", Value::Str(b.reference.clone())),
                ("record_sha256", Value::Str(b.record_sha256.clone())),
                ("seq", Value::num_u(b.seq)),
                ("ts_ns", Value::num_i(b.ts_ns)),
            ];
            if let Some(a) = &b.artifact_sha256 {
                pairs.push(("artifact_sha256", Value::Str(a.clone())));
            }
            Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        };
        let attempts = Value::Arr(
            self.attempts
                .iter()
                .map(|a| {
                    Value::obj(vec![
                        ("attempt_id", Value::Str(a.attempt_id.clone())),
                        (
                            "evidence",
                            Value::Arr(
                                a.evidence
                                    .iter()
                                    .map(|(r, h)| {
                                        Value::obj(vec![
                                            ("ref", Value::Str(r.clone())),
                                            ("sha256", Value::Str(h.clone())),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        ("outcome", Value::Str(a.outcome.token().into())),
                        ("record_sha256", Value::Str(a.record_sha256.clone())),
                        ("seq", Value::num_u(a.seq)),
                        ("started_at_ns", Value::num_i(a.started_at_ns)),
                        ("time_src", Value::Str(a.time_src.clone())),
                    ])
                })
                .collect(),
        );
        Value::obj(vec![
            ("schema", Value::Str(PACK_SCHEMA.into())),
            (
                "producer",
                Value::obj(vec![
                    ("crate", Value::Str("attempt-complete".into())),
                    ("version", Value::Str(VERSION.into())),
                ]),
            ),
            ("window", Value::Str(self.window.clone())),
            ("issued_at_ns", Value::num_i(self.issued_at_ns)),
            ("max_gap_ns", Value::num_i(self.max_gap_ns)),
            ("cadence_source", Value::Str(self.cadence_source.into())),
            ("pin", bound(&self.pin, "PREREG-PIN")),
            ("seal", bound(&self.seal, "SEAL")),
            (
                "ledger",
                Value::obj(vec![
                    (
                        "head_record_sha256",
                        Value::Str(self.head_record_sha256.clone()),
                    ),
                    ("head_seq", Value::num_u(self.head_seq)),
                    ("records", Value::num_u(self.records)),
                    ("sha256", Value::Str(self.ledger_sha256.clone())),
                ]),
            ),
            ("attempts", attempts),
            (
                "counts",
                Value::obj(vec![
                    ("total", Value::num_u(self.counts.iter().sum())),
                    ("ok", Value::num_u(self.counts[0])),
                    ("failed", Value::num_u(self.counts[1])),
                    ("aborted", Value::num_u(self.counts[2])),
                    ("timeout", Value::num_u(self.counts[3])),
                ]),
            ),
            ("verdict", Value::Str("PACK-EMITTED".into())),
        ])
    }

    pub fn canonical(&self) -> String {
        self.to_value().canonical()
    }

    pub fn pretty(&self) -> String {
        self.to_value().pretty()
    }
}

/// Median of unsorted spans; integer-ns (no floats anywhere in payloads).
fn median_ns(v: &[i64]) -> Option<i64> {
    if v.is_empty() {
        return None;
    }
    let mut s = v.to_vec();
    s.sort();
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        Some(s[mid])
    } else {
        // even count: mean of the two middles, rounded up (integer ns)
        Some((s[mid - 1] + s[mid] + 1) / 2)
    }
}

/// Resolve the max-attempt-gap: (value, source label).
pub fn resolve_gap(parsed: &Parsed, cli: Option<i64>) -> (i64, &'static str) {
    if let Some(g) = cli {
        return (g, "CLI");
    }
    if let Some(c) = parsed.pin.cadence_ns {
        return (c, "DECLARED");
    }
    // Derived cadence reads the ATTEMPT CADENCE only: inter-attempt spans
    // plus the last-attempt-to-seal span. The pin-to-first span is a
    // legitimate rate wait and never informs (nor is bounded by) a derived
    // bound — it is bounded only by an explicit DECLARED/CLI cadence.
    let mut spans: Vec<i64> = Vec::new();
    let mut prev: Option<i64> = None;
    for a in &parsed.attempts {
        if let Some(p) = prev {
            spans.push(a.started_at_ns - p);
        }
        prev = Some(a.started_at_ns);
    }
    if let Some(p) = prev {
        spans.push(parsed.seal.ts_ns - p);
    }
    match median_ns(&spans) {
        Some(m) if m > 0 => (m * 2, "DERIVED"), // 2x median
        _ => (i64::MAX, "DERIVED"),
    }
}

/// All four laws + gap arithmetic over a classified ledger.
pub fn build(parsed: &Parsed, opts: &Opts) -> Result<Pack, Refusal> {
    // --- 20 family: window bounds and the attempt order law ----------------
    if let Some(w) = &opts.expect_window {
        if *w != parsed.window {
            return Err(refuse(
                crate::EXIT_ORDER,
                "WINDOW-TAG-MISMATCH",
                format!("ledger window '{}' != expected '{}'", parsed.window, w),
            ));
        }
    }
    if parsed.pin.ts_ns >= parsed.seal.ts_ns {
        return Err(refuse(
            crate::EXIT_ORDER,
            "PIN-AFTER-SEAL",
            format!(
                "pin ts_ns {} >= seal ts_ns {}",
                parsed.pin.ts_ns, parsed.seal.ts_ns
            ),
        ));
    }
    for a in &parsed.attempts {
        if a.started_at_ns <= parsed.pin.ts_ns || a.started_at_ns >= parsed.seal.ts_ns {
            let side = if a.started_at_ns <= parsed.pin.ts_ns {
                "at/before PREREG-PIN"
            } else {
                "at/after SEAL"
            };
            return Err(refuse(
                crate::EXIT_ORDER,
                "ATTEMPT-OUTSIDE-WINDOW",
                format!(
                    "attempt '{}' started_at_ns {} is {} ({})",
                    a.attempt_id,
                    a.started_at_ns,
                    side,
                    if a.started_at_ns <= parsed.pin.ts_ns {
                        format!("pin {}", parsed.pin.ts_ns)
                    } else {
                        format!("seal {}", parsed.seal.ts_ns)
                    }
                ),
            ));
        }
    }
    for (i, a) in parsed.attempts.iter().enumerate() {
        for b in &parsed.attempts[i + 1..] {
            if a.attempt_id == b.attempt_id {
                return Err(refuse(
                    crate::EXIT_ORDER,
                    "DUPLICATE-ATTEMPT-ID",
                    format!("'{}' at lines {} and {}", a.attempt_id, a.line, b.line),
                ));
            }
        }
    }
    for (i, b) in parsed.attempts.iter().enumerate().skip(1) {
        let a = &parsed.attempts[i - 1];
        if b.started_at_ns < a.started_at_ns {
            return Err(refuse(
                crate::EXIT_ORDER,
                "ATTEMPT-TIME-ORDER",
                format!(
                    "'{}' (ns {}) precedes '{}' (ns {}) in ledger order",
                    b.attempt_id, b.started_at_ns, a.attempt_id, a.started_at_ns
                ),
            ));
        }
    }
    // Retry-after-success law: the first OK must be the LAST attempt.
    if let Some(idx) = parsed
        .attempts
        .iter()
        .position(|a| a.outcome == Outcome::Ok)
    {
        if idx + 1 != parsed.attempts.len() {
            let n = parsed.attempts[idx + 1].attempt_id.clone();
            return Err(refuse(
                crate::EXIT_ORDER,
                "OK-THEN-RETRY",
                format!("attempt '{n}' follows the first OK ('{}') — an attempt after a success voids the pack", parsed.attempts[idx].attempt_id),
            ));
        }
    }
    // --- bound artifact cross-checks (identity, so 10 family) --------------
    check_artifact(&parsed.pin, opts.prereg_artifact.as_deref(), "pin")?;
    check_artifact(&parsed.seal, opts.seal_artifact.as_deref(), "seal")?;
    // --- 21 family: completeness inside the window --------------------------
    // (a) COUNT LAW (sharp): the pin cell pre-declares expected_attempts.
    // Deletions from the chain cannot edit the pin without breaking the
    // chain (exit 10), so found < declared proves dropped attempts.
    if let Some(exp) = parsed.pin.expected_attempts {
        if (parsed.attempts.len() as i64) < exp {
            return Err(refuse(
                crate::EXIT_GAP,
                "ATTEMPT-COUNT",
                format!("pin declares expected_attempts={exp}, ledger has {} — {} attempt(s) vanished from the post-prereg range", parsed.attempts.len(), exp - parsed.attempts.len() as i64),
            ));
        }
    }
    // (b) SPAN LAW: no span exceeds the resolved max-attempt-gap. A derived
    // bound (from the ledger's own cadence) does not bound the pin->first
    // wait; a CLI/DECLARED cadence bounds every span including that wait.
    let (max_gap, source) = resolve_gap(parsed, opts.max_gap_ns);
    {
        let mut last = parsed.pin.ts_ns;
        let mut last_name = "PREREG-PIN".to_string();
        let mut first = true;
        let mut spans: Vec<(String, String, i64, bool)> = Vec::new();
        for a in &parsed.attempts {
            spans.push((
                last_name.clone(),
                a.attempt_id.clone(),
                a.started_at_ns - last,
                first,
            ));
            last = a.started_at_ns;
            last_name = a.attempt_id.clone();
            first = false;
        }
        spans.push((
            last_name,
            "SEAL".to_string(),
            parsed.seal.ts_ns - last,
            false,
        ));
        for (from, to, span, is_pin_lead) in spans {
            if is_pin_lead && source == "DERIVED" {
                continue;
            }
            if span > max_gap {
                return Err(refuse(
                    crate::EXIT_GAP,
                    "GAP",
                    format!("after {from} until {to} span {span}ns > max_gap {max_gap}ns ({source}) — a window where an attempt COULD have happened is empty"),
                ));
            }
        }
    }
    // --- 22 family: the pack cannot exist without a success ----------------
    let mut counts = [0u64; 4];
    for a in &parsed.attempts {
        match a.outcome {
            Outcome::Ok => counts[0] += 1,
            Outcome::Failed => counts[1] += 1,
            Outcome::Aborted => counts[2] += 1,
            Outcome::Timeout => counts[3] += 1,
        }
    }
    if counts[0] == 0 {
        return Err(refuse(
            crate::EXIT_ALL_FAILED,
            "ALL-FAILED",
            format!("no OK attempt in window '{}' ({} FAILED, {} ABORTED, {} TIMEOUT) — the pack refuses to exist", parsed.window, counts[1], counts[2], counts[3]),
        ));
    }
    let issued = if opts.issued_at_ns > 0 {
        opts.issued_at_ns
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    };
    let mk = |b: &Bound| PackBound {
        seq: b.seq,
        record_sha256: b.record_sha256.clone(),
        ts_ns: b.ts_ns,
        reference: b.reference.clone(),
        artifact_sha256: b.artifact_sha256.clone(),
    };
    Ok(Pack {
        window: parsed.window.clone(),
        issued_at_ns: issued,
        max_gap_ns: max_gap,
        cadence_source: source,
        pin: mk(&parsed.pin),
        seal: mk(&parsed.seal),
        attempts: parsed
            .attempts
            .iter()
            .map(|a: &Attempt| PackAttempt {
                seq: a.seq,
                record_sha256: a.record_sha256.clone(),
                attempt_id: a.attempt_id.clone(),
                started_at_ns: a.started_at_ns,
                outcome: a.outcome,
                time_src: a.time_src.clone(),
                evidence: a.evidence.clone(),
            })
            .collect(),
        counts,
        records: parsed.records,
        head_seq: parsed.head_seq,
        head_record_sha256: parsed.head_record_sha256.clone(),
        ledger_sha256: parsed.file_sha256.clone(),
    })
}

fn check_artifact(b: &Bound, path: Option<&std::path::Path>, which: &str) -> Result<(), Refusal> {
    let Some(p) = path else { return Ok(()) };
    let Some(pin) = &b.artifact_sha256 else {
        return Err(refuse(
            crate::EXIT_CHAIN,
            "UNPINNED-BOUND",
            format!(
                "{which} cell names no artifact_sha256 but live artifact {} was given",
                p.display()
            ),
        ));
    };
    match crate::sha256::file_sha256(p) {
        Ok(h) if h == *pin => Ok(()),
        Ok(h) => Err(refuse(
            crate::EXIT_CHAIN,
            "BINDING-TAMPER",
            format!(
                "{which} artifact {} sha256 {h} != pinned {pin}",
                p.display()
            ),
        )),
        Err(e) => Err(refuse(crate::EXIT_CHAIN, "ARTIFACT-UNREADABLE", e)),
    }
}

/// Re-derive the pack from the ledger and compare it field-by-field
/// against the stored manifest. Returns the leg list for `RESULT` lines.
#[derive(Debug)]
pub struct VerifyLegs {
    pub lines: Vec<(&'static str, bool, String)>,
}

/// Verify a stored pack against a live ledger file.
pub fn verify(stored: &Value, parsed: &Parsed, opts: &Opts) -> Result<VerifyLegs, Refusal> {
    let fresh = build(parsed, opts)?;
    let mut lines: Vec<(&'static str, bool, String)> = Vec::new();
    let mut push = |name: &'static str, ok: bool, detail: String| {
        lines.push((name, ok, detail));
    };
    // ledger identity
    let lid = stored.get("ledger").cloned().unwrap_or(Value::Null);
    push(
        "ledger",
        lid.get("sha256").and_then(Value::as_str) == Some(parsed.file_sha256.as_str())
            && lid.get("head_record_sha256").and_then(Value::as_str)
                == Some(parsed.head_record_sha256.as_str())
            && lid.get("records").and_then(Value::as_u64) == Some(parsed.records),
        format!(
            "bound sha {} seq {} vs live sha {} seq {}",
            lid.get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .get(..12)
                .unwrap_or("-"),
            lid.get("head_seq")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX),
            parsed.file_sha256.get(..12).unwrap_or("-"),
            parsed.head_seq
        ),
    );
    // boundaries
    for (key, want) in [("pin", &fresh.pin), ("seal", &fresh.seal)] {
        let s = stored.get(key).cloned().unwrap_or(Value::Null);
        let ok = s.get("record_sha256").and_then(Value::as_str)
            == Some(want.record_sha256.as_str())
            && s.get("ts_ns").and_then(Value::as_i64) == Some(want.ts_ns);
        push(
            key,
            ok,
            if ok {
                String::new()
            } else {
                "bound != live".into()
            },
        );
    }
    // the resolved gap law itself must be reproducible from the live ledger
    let gap_ok = stored.get("max_gap_ns").and_then(Value::as_i64) == Some(fresh.max_gap_ns)
        && stored.get("cadence_source").and_then(Value::as_str) == Some(fresh.cadence_source);
    push(
        "gap",
        gap_ok,
        format!(
            "stored {}({}) live {}({})",
            stored
                .get("max_gap_ns")
                .and_then(Value::as_i64)
                .unwrap_or(-1),
            stored
                .get("cadence_source")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            fresh.max_gap_ns,
            fresh.cadence_source
        ),
    );
    // attempts: the anti-theater list must match cell-for-cell
    let stored_attempts: Vec<Value> = match stored.get("attempts") {
        Some(Value::Arr(a)) => a.clone(),
        _ => Vec::new(),
    };
    let mut same = stored_attempts.len() == fresh.attempts.len();
    let mut first_diff = String::new();
    if same {
        for (i, (sa, fa)) in stored_attempts
            .iter()
            .zip(fresh.attempts.iter())
            .enumerate()
        {
            let eq = sa.get("attempt_id").and_then(Value::as_str) == Some(fa.attempt_id.as_str())
                && sa.get("record_sha256").and_then(Value::as_str)
                    == Some(fa.record_sha256.as_str())
                && sa.get("outcome").and_then(Value::as_str) == Some(fa.outcome.token())
                && sa.get("started_at_ns").and_then(Value::as_i64) == Some(fa.started_at_ns);
            if !eq {
                same = false;
                first_diff = format!("index {i}");
                break;
            }
        }
    } else {
        first_diff = format!(
            "stored {} vs re-derived {}",
            stored_attempts.len(),
            fresh.attempts.len()
        );
    }
    push("attempts", same, first_diff);
    // window + counts
    push(
        "window",
        stored.get("window").and_then(Value::as_str) == Some(fresh.window.as_str()),
        String::new(),
    );
    let sc = stored.get("counts").cloned().unwrap_or(Value::Null);
    push(
        "counts",
        sc.get("total").and_then(Value::as_u64) == Some(fresh.counts.iter().sum())
            && sc.get("ok").and_then(Value::as_u64) == Some(fresh.counts[0])
            && sc.get("failed").and_then(Value::as_u64) == Some(fresh.counts[1])
            && sc.get("aborted").and_then(Value::as_u64) == Some(fresh.counts[2])
            && sc.get("timeout").and_then(Value::as_u64) == Some(fresh.counts[3]),
        String::new(),
    );
    let failed: Vec<String> = lines
        .iter()
        .filter(|(_, ok, _)| !ok)
        .map(|(n, _, _)| n.to_string())
        .collect();
    if !failed.is_empty() {
        return Err(refuse(
            crate::EXIT_CHAIN,
            "PACK-DRIFT",
            format!("legs differ: {}", failed.join(",")),
        ));
    }
    Ok(VerifyLegs { lines })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn median_even_odd() {
        assert_eq!(median_ns(&[5, 1, 3]), Some(3));
        assert_eq!(median_ns(&[10, 1, 5, 6]), Some(6)); // mean of 5,6 -> 6
        assert_eq!(median_ns(&[]), None);
    }
    #[test]
    fn derived_gap_catches_multi_hole() {
        // even 100ns cadence, a 3-attempt hole leaves spans {100,100,400,100,100};
        // bound = 2x median = 200 < 400: the hole is refused. DOCUMENTED LIMIT:
        // a SINGLE dropped attempt makes one 200ns span == bound (strict >
        // refusal passes the boundary) — the sharp law is expected_attempts
        // declared at the pin, or an explicit cadence_ns.
        let spans = vec![100i64, 100, 400, 100, 100];
        let m = median_ns(&spans).unwrap();
        let bound = m * 2;
        assert_eq!(bound, 200);
        assert!(spans.iter().any(|s| *s > bound));
    }
}
