//! Exit-code discrimination: one refusal fixture per rule, every exit
//! code proven to fire, and proven to fire for the RIGHT rule (theater
//! never dies as a generic chain error).

mod common;

use attempt_complete::pack;
use common::{attempt, build, clean, ledger_text, opts, pin, seal, T0};

fn refused(text: &str, o: pack::Opts) -> pack::Refusal {
    build(text, o).expect_err("fixture must refuse")
}

fn ok_pack(text: &str) -> pack::Pack {
    build(text, opts()).unwrap_or_else(|r| panic!("expected pack, got {} {r:?}", r.rule))
}

// ---------------- exit 0 ----------------

#[test]
fn clean_window_packs_and_enumerates_every_attempt() {
    let p = ok_pack(&clean());
    assert_eq!(
        p.attempts.len(),
        3,
        "the anti-theater list carries ALL attempts"
    );
    let outcomes: Vec<&str> = p.attempts.iter().map(|a| a.outcome.token()).collect();
    assert_eq!(
        outcomes,
        vec!["FAILED", "FAILED", "OK"],
        "failures stay visible"
    );
    assert_eq!(p.counts, [1, 2, 0, 0]);
    assert_eq!(p.cadence_source, "DECLARED");
    assert_eq!(p.max_gap_ns, 1_500_000_000);
}

// ---------------- exit 10: chain / schema / tamper ----------------

#[test]
fn flipped_byte_mid_ledger_is_chain_break() {
    let mut text = clean();
    // Deterministic mutation: change the first hex char of line 2's sha256
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut l = lines[1].clone();
    let pos = l.find("\"sha256\":\"").unwrap() + 10;
    let orig = l.as_bytes()[pos];
    let rep: char = if orig == b'a' { 'b' } else { 'a' };
    l.replace_range(pos..pos + 1, &rep.to_string());
    text = lines
        .iter()
        .enumerate()
        .map(|(i, s)| if i == 1 { l.clone() } else { s.clone() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let r = refused(&text, opts());
    assert_eq!(
        (r.exit, r.rule),
        (10, "HASH-MISMATCH"),
        "detail: {}",
        r.detail
    );
}

#[test]
fn dropped_cell_without_rechain_is_seq_or_chain_error() {
    // Simple splice (verify_tape.py semantics): the gap must be loud.
    let text0 = clean();
    let lines: Vec<&str> = text0.lines().collect();
    let mut keep = lines.clone();
    keep.remove(2); // drop A1 cell
    let text = keep.join("\n") + "\n";
    let r = refused(&text, opts());
    assert_eq!(r.exit, 10, "rule={}", r.rule);
    assert!(
        matches!(r.rule, "SEQ-ORDER" | "CHAIN-BREAK"),
        "rule={}",
        r.rule
    );
}

#[test]
fn full_rechain_doctor_dies_at_the_count_law_not_silently() {
    // THE experiment at ledger level: delete both FAILED cells, renumber,
    // recompute the whole chain (the attack that fooled both tape walkers).
    // Genesis + links now verify — the pin cell is UNTOUCHABLE without
    // breaking the chain, and it declares expected_attempts=3.
    let text = ledger_text(&[
        pin(T0, Some(1_500_000_000), Some(3)),
        attempt("A3", "OK", T0 + 3_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!(
        (r.exit, r.rule),
        (21, "ATTEMPT-COUNT"),
        "detail: {}",
        r.detail
    );
    assert!(
        r.detail.contains("2 attempt(s) vanished"),
        "detail: {}",
        r.detail
    );
}

#[test]
fn unknown_schema_cell_refused() {
    let mut m = attempt("A1", "FAILED", T0 + 1);
    if let attempt_complete::json::Value::Obj(pairs) = &mut m {
        for (k, v) in pairs.iter_mut() {
            if k == "schema" {
                *v = attempt_complete::json::Value::Str("bogus/v9".into());
            }
        }
    }
    let text = ledger_text(&[
        pin(T0, None, None),
        m,
        attempt("A9", "OK", T0 + 2),
        seal(T0 + 3),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (10, "UNKNOWN-SCHEMA"));
}

#[test]
fn bad_outcome_token_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "MAYBE", T0 + 1),
        attempt("A2", "OK", T0 + 2),
        seal(T0 + 3),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (10, "BAD-OUTCOME"));
}

// ---------------- exit 20: attempt-order law ----------------

#[test]
fn ok_then_retry_refused() {
    // success, then another try: retry-after-success is theater-in-progress
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "OK", T0 + 1_000_000_000),
        attempt("A2", "FAILED", T0 + 2_000_000_000),
        attempt("A3", "OK", T0 + 3_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!(
        (r.exit, r.rule),
        (20, "OK-THEN-RETRY"),
        "detail: {}",
        r.detail
    );
}

#[test]
fn attempt_after_ok_with_same_ts_also_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "OK", T0 + 1_000_000_000),
        attempt("A2", "ABORTED", T0 + 1_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "OK-THEN-RETRY"));
}

#[test]
fn attempt_at_or_after_seal_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "OK", T0 + 4_000_000_000), // == seal ts
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!(
        (r.exit, r.rule),
        (20, "ATTEMPT-OUTSIDE-WINDOW"),
        "detail: {}",
        r.detail
    );
}

#[test]
fn attempt_before_pin_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A0", "OK", T0 - 1),
        seal(T0 + 10),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "ATTEMPT-OUTSIDE-WINDOW"));
}

#[test]
fn missing_pin_is_unbounded_window() {
    let text = ledger_text(&[attempt("A1", "OK", T0 + 1), seal(T0 + 2)]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "WINDOW-UNBOUNDED"));
}

#[test]
fn missing_seal_is_unbounded_window() {
    let text = ledger_text(&[pin(T0, None, None), attempt("A1", "OK", T0 + 1)]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "WINDOW-UNBOUNDED"));
}

#[test]
fn two_pins_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        pin(T0 + 1, None, None),
        attempt("A1", "OK", T0 + 2),
        seal(T0 + 3),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "MULTIPLE-PINS"));
}

#[test]
fn pin_after_seal_refused() {
    let text = ledger_text(&[
        pin(T0 + 10, None, None),
        attempt("A1", "OK", T0 + 20),
        seal(T0 + 5),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "PIN-AFTER-SEAL"));
}

#[test]
fn duplicate_attempt_id_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "FAILED", T0 + 1),
        attempt("A1", "OK", T0 + 2),
        seal(T0 + 3),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (20, "DUPLICATE-ATTEMPT-ID"));
}

#[test]
fn ledger_time_order_violation_refused() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "FAILED", T0 + 3_000_000_000),
        attempt("A2", "OK", T0 + 1_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!(
        (r.exit, r.rule),
        (20, "ATTEMPT-TIME-ORDER"),
        "detail: {}",
        r.detail
    );
}

// ---------------- exit 21: gap ----------------

#[test]
fn derived_bound_catches_multi_attempt_hole() {
    // even 1s cadence between attempts; two consecutive attempts vanish:
    // spans become {1,1,3,1} -> median 1 -> bound 2s < 3s hole.
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "FAILED", T0 + 1_000_000_000),
        attempt("A2", "FAILED", T0 + 2_000_000_000),
        attempt("A5", "OK", T0 + 5_000_000_000),
        seal(T0 + 6_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (21, "GAP"), "detail: {}", r.detail);
    assert!(
        r.detail.contains("A2") && r.detail.contains("A5"),
        "names the gap: {}",
        r.detail
    );
}

#[test]
fn declared_cadence_bounds_pin_wait_too() {
    // cadence 2s but first attempt 10s after pin: DECLARED bound refuses.
    let text = ledger_text(&[
        pin(T0, Some(2_000_000_000), None),
        attempt("A1", "OK", T0 + 10_000_000_000),
        seal(T0 + 11_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (21, "GAP"), "detail: {}", r.detail);
    assert!(
        r.detail.contains("PREREG-PIN"),
        "names the lead span: {}",
        r.detail
    );
}

#[test]
fn derived_mode_exempts_legit_pin_rate_wait() {
    // real-shape window: 592s rate wait, then 2s-cadence shots. No cadence
    // declared: DERIVED bound comes from attempt cadence only — the honest
    // lead wait passes instead of false-refusing.
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "FAILED", T0 + 592_000_000_000),
        attempt("A2", "FAILED", T0 + 594_000_000_000),
        attempt("A3", "OK", T0 + 596_000_000_000),
        seal(T0 + 600_000_000_000),
    ]);
    let p = ok_pack(&text);
    assert_eq!(p.cadence_source, "DERIVED");
}

#[test]
fn cli_override_widens_declared_gap() {
    let text = ledger_text(&[
        pin(T0, Some(500_000_000), None),
        attempt("A1", "FAILED", T0 + 592_000_000_000),
        attempt("A2", "OK", T0 + 594_000_000_000),
        seal(T0 + 595_000_000_000),
    ]);
    let r = refused(&text, opts()); // declared 0.5s refuses the rate wait
    assert_eq!((r.exit, r.rule), (21, "GAP"));
    let mut o = opts();
    o.max_gap_ns = Some(600_000_000_000);
    let p = build(&text, o).expect("CLI override honors the rate model");
    assert_eq!(p.cadence_source, "CLI");
}

// ---------------- exit 22: all-failed ----------------

#[test]
fn all_failed_window_ships_no_pack() {
    let text = ledger_text(&[
        pin(T0, None, None),
        attempt("A1", "FAILED", T0 + 1_000_000_000),
        attempt("A2", "TIMEOUT", T0 + 2_000_000_000),
        attempt("A3", "ABORTED", T0 + 3_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (22, "ALL-FAILED"), "detail: {}", r.detail);
}

#[test]
fn zero_attempt_window_ships_no_pack() {
    let text = ledger_text(&[pin(T0, None, None), seal(T0 + 1_000_000_000)]);
    let r = refused(&text, opts());
    assert_eq!((r.exit, r.rule), (22, "ALL-FAILED"));
}

// ---------------- verify-side drift ----------------

#[test]
fn pack_then_doctor_ledger_verify_refuses() {
    use attempt_complete::{json::Value, ledger, sha256::sha256_hex};
    let text = clean();
    let p = ok_pack(&text);
    let pack_json = p.pretty() + "\n";
    let stored = Value::parse(&pack_json).unwrap();
    // happy path first
    let parsed = ledger::load(&text).unwrap();
    let o = opts();
    pack::verify(&stored, &parsed, &o).expect("roundtrip verify must pass");
    // now delete A1 from the ledger WITHOUT touching the pack (re-chained)
    let evil = ledger_text(&[
        pin(T0, Some(1_500_000_000), Some(3)),
        attempt("A2", "FAILED", T0 + 2_000_000_000),
        attempt("A3", "OK", T0 + 3_000_000_000),
        seal(T0 + 4_000_000_000),
    ]);
    let ev = ledger::load(&evil).unwrap();
    let r = pack::verify(&stored, &ev, &o).expect_err("drifted ledger must refuse");
    assert_eq!(r.exit, 21, "rule={} detail={}", r.rule, r.detail);
    let _ = sha256_hex(b"");
}

// ---------------- exit 2: usage (CLI level) ----------------

#[test]
fn cli_usage_errors_exit_2() {
    let exe = env!("CARGO_BIN_EXE_attempt-complete");
    let out = std::process::Command::new(exe)
        .args(["pack"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "pack without --ledger");
    let out = std::process::Command::new(exe)
        .args(["pack", "--ledger", "/nonexistent/x.jsonl"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "unreadable ledger");
    let out = std::process::Command::new(exe)
        .args(["frobnicate"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "unknown command");
    let out = std::process::Command::new(exe)
        .args(["genesis"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("5979d53e8df1a541"), "{s}");
}

#[test]
fn cli_pack_exit_codes_end_to_end() {
    let exe = env!("CARGO_BIN_EXE_attempt-complete");
    let dir = std::env::temp_dir().join(format!("ac-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let led = dir.join("l.jsonl");
    std::fs::write(&led, clean()).unwrap();
    let packp = dir.join("p.json");
    let out = std::process::Command::new(exe)
        .args([
            "pack",
            "--ledger",
            led.to_str().unwrap(),
            "--out",
            packp.to_str().unwrap(),
            "--issued-at-ns",
            "1798770999000000000",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = std::process::Command::new(exe)
        .args([
            "verify",
            packp.to_str().unwrap(),
            "--ledger",
            led.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
