//! Real-data acceptance: the quilt-mhs 0.2.0 publish race (tonight's
//! crates.io rate-window battle) reconstructed as an attempt window from
//! LIVE fleet-state tape evidence — read-only sources, digests pinned.
//!
//! Window WIN-QM-PUBLISH-RACE-0230 (fixture `race.ledger.jsonl`, built
//! 2027-01-01 by the Python parity builder from):
//! - state.tape.jsonl seq 172 (cell lanes.quilt-mhs-published,
//!   record sha 13614aec8686503b…) — "LIB landed shot 5 after 4 benign
//!   429s", published_at 2027-01-01T02:30:42Z, rate model v2 (fire at
//!   age>=592s, adaptive re-fire at stated-boundary-2s, win at +600.0s
//!   from own LIB-created — pin bound 1798770042e9 derived from that).
//! - state.tape.jsonl seq 175 (cell lanes.quilt-trio-published, record
//!   sha d2bf4e0f73bc9ec8…) — trio receipts, source 1ad65fda, crate sha
//!   15b783884dea… (pin artifact digest).
//!
//! Shot timestamps: 592/595/597/599 = DERIVED from the documented rate
//!   model; 600.0s = MEASURED (published_at). The exact per-shot seconds
//!   live in /tmp/qm-sniper logs deliberately NOT read (live queue; the
//!   ledger records the documented bound, not the unshared bytes).
//! `race-drop4.ledger.jsonl` is the retry-until-pass THEATER twin: same
//! pin cell (declarations intact), the four 429 shots removed and the
//! chain re-derived — the history a curated publish would ship. Refusal
//! by the count law is the entire reason this crate exists.

mod common;

use attempt_complete::pack;
use common::{build, opts};

#[test]
fn race_window_packs_with_every_failure_visible() {
    let text = common::fixture("race.ledger.jsonl");
    let p = build(&text, opts()).unwrap_or_else(|r| panic!("race window must pack: {r:?}"));
    assert_eq!(p.window, "WIN-QM-PUBLISH-RACE-0230");
    assert_eq!(p.attempts.len(), 5);
    let outcomes: Vec<&str> = p.attempts.iter().map(|a| a.outcome.token()).collect();
    assert_eq!(
        outcomes,
        vec!["FAILED", "FAILED", "FAILED", "FAILED", "OK"],
        "the four 429s stay enumerated — no theater survives the pack"
    );
    assert_eq!(p.counts, [1, 4, 0, 0]);
    assert_eq!(p.pin.ts_ns, 1_798_770_042_000_000_000);
    assert_eq!(
        p.pin.artifact_sha256.as_deref(),
        Some("15b783884deab44d4515ef4d7082b11d94a755e866dcf38f38d34f48ab382e59")
    );
    assert_eq!(
        p.head_record_sha256,
        "36a3b584a09a7b40d3ee2548e6fc26d26ecacfa327a4b61f911ad24dcf9de53f"
    );
    // the four DERIVED shots are labeled as such — honest receipt
    assert_eq!(p.attempts[0].time_src, "DERIVED");
    assert_eq!(p.attempts[4].time_src, "MEASURED");
}

#[test]
fn race_pack_roundtrip_verifies_against_live_fixture() {
    let text = common::fixture("race.ledger.jsonl");
    let pack_text = common::fixture("race.pack.json");
    let exe = env!("CARGO_BIN_EXE_attempt-complete");
    let dir = std::env::temp_dir().join(format!("ac-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let led = dir.join("race.ledger.jsonl");
    let pk = dir.join("race.pack.json");
    std::fs::write(&led, &text).unwrap();
    std::fs::write(&pk, &pack_text).unwrap();
    let out = std::process::Command::new(exe)
        .args([
            "verify",
            pk.to_str().unwrap(),
            "--ledger",
            led.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.code() == Some(0) && so.contains("verdict=PACK-VERIFIED"),
        "{so}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retry_until_pass_theater_refused_on_real_window() {
    let evil = common::fixture("race-drop4.ledger.jsonl");
    // chain re-derived from genesis by the doctor: it WALKS — only the
    // count law can see it (this is the tape-walker failure, at ledger level)
    let parsed = attempt_complete::ledger::load(&evil).expect("evil chain must self-verify");
    assert_eq!(parsed.attempts.len(), 1);
    let r = build(&evil, opts()).expect_err("theater must die");
    assert_eq!((r.exit, r.rule), (21, "ATTEMPT-COUNT"), "{r:?}");
    assert!(r.detail.contains("4 attempt(s) vanished"), "{}", r.detail);
    let _ = pack::Opts::default();
}
