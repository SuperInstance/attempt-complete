//! attempt-complete CLI — `pack`, `verify`, `genesis`.
//!
//! Exit codes (scripts gate on these; refusal priority 10 > 20 > 21 > 22):
//! 0 = pack emitted / pack verified against live ledger;
//! 10 = chain, schema, or bound-artifact break (every issue line named);
//! 20 = attempt-order law violated (unbounded window, pin-after-seal,
//!      attempt outside the window, duplicate ids, ledger time-order,
//!      OK-then-retry);
//! 21 = GAP refusal: an interval inside [prereg-pin, seal-close] exceeds
//!      the max-attempt-gap — the dropped-attempt signature;
//! 22 = ALL-FAILED: no OK attempt exists, the pack refuses to be born;
//! 2 = usage / IO.

use attempt_complete::json::Value;
use attempt_complete::ledger;
use attempt_complete::pack::{self, Opts};
use attempt_complete::{
    EXIT_ALL_FAILED, EXIT_CHAIN, EXIT_GAP, EXIT_OK, EXIT_ORDER, EXIT_USAGE, GENESIS, GENESIS_TOKEN,
    PACK_SCHEMA, VERSION,
};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
attempt-complete — pack only complete attempt windows (zero-dep)

USAGE:
    attempt-complete pack --ledger L.jsonl [--out P.json] [--window W] \\
        [--max-gap-ns N] [--issued-at-ns N] \\
        [--prereg-artifact F --seal-artifact F]
    attempt-complete verify P.json --ledger L.jsonl [--window W] \\
        [--max-gap-ns N] [--prereg-artifact F --seal-artifact F]
    attempt-complete genesis
    attempt-complete --version | --help

pack     walk the attempt ledger (house chain shape, own genesis), enforce
         chain integrity, the attempt-order law (the first OK must be the
         last attempt; no attempt outside [pin, seal]), gap completeness
         (pin-declared expected_attempts must all be present — sharp law;
         no span over the max-attempt-gap: CLI override > declared
         cadence_ns > 2x the ledger's own attempt cadence), and existence
         (>=1 OK). Emit attempt-complete-pack/v1 listing EVERY attempt with
         its outcome — failures included by construction — or refuse naming
         the rule.
verify   re-derive everything from the live ledger and compare the stored
         pack leg-by-leg (ledger identity, boundaries, full attempt list,
         counts). Silent drift in any leg is exit 10 PACK-DRIFT.
genesis  print the domain-separated ledger genesis hash + token.

LEDGER CELLS (measurement objects):
    attempt-cell/v1   {schema, window, attempt_id, outcome OK|FAILED|
                       ABORTED|TIMEOUT, started_at_ns, time_src
                       MEASURED|DERIVED, evidence [{ref, sha256}]}
    attempt-bound/v1  {schema, window, kind PREREG-PIN|SEAL, ts_ns, ref,
                       artifact_sha256?, cadence_ns?, expected_attempts?}

EXIT CODES: 0 pack ok / 10 chain|tamper / 20 ordering law / 21 gap /
22 all-failed / 2 usage.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR {msg}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

struct Args {
    pos: Vec<String>,
    vals: Vec<(String, String)>,
}

impl Args {
    fn parse(args: &[String]) -> Args {
        let mut a = Args {
            pos: Vec::new(),
            vals: Vec::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let t = &args[i];
            if t.starts_with("--") && t.len() > 2 {
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    a.vals.push((t.clone(), args[i + 1].clone()));
                    i += 2;
                    continue;
                }
                // bare flag: record with empty value sentinel
                a.vals.push((t.clone(), String::new()));
            } else {
                a.pos.push(t.clone());
            }
            i += 1;
        }
        a
    }
    fn val(&self, k: &str) -> Option<&str> {
        self.vals
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }
    fn int(&self, k: &str) -> Result<Option<i64>, String> {
        match self.val(k) {
            Some(v) => v
                .parse::<i64>()
                .map(Some)
                .map_err(|_| format!("{k} must be an integer, got '{v}'")),
            None => Ok(None),
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    match cmd {
        "--version" | "-V" => {
            println!("attempt-complete {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        "genesis" => {
            println!("RESULT token={GENESIS_TOKEN} genesis={GENESIS}");
            Ok(ExitCode::SUCCESS)
        }
        "pack" => pack_cmd(&args[1..]),
        "verify" => verify_cmd(&args[1..]),
        other => Err(format!("unknown command {other}\n{USAGE}")),
    }
}

/// Read the ledger file (usage-2 on IO error).
fn read_ledger(path: &str) -> Result<(PathBuf, String), String> {
    let p = PathBuf::from(path);
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{path}: {e}"))?;
    Ok((p, text))
}

fn opts_from(a: &Args) -> Result<Opts, String> {
    Ok(Opts {
        expect_window: a.val("--window").map(str::to_string),
        max_gap_ns: a.int("--max-gap-ns")?,
        issued_at_ns: a.int("--issued-at-ns")?.unwrap_or(0),
        prereg_artifact: a.val("--prereg-artifact").map(PathBuf::from),
        seal_artifact: a.val("--seal-artifact").map(PathBuf::from),
    })
}

/// Highest-priority refusal among issues (priority 10 > 20 > 21 > 22).
fn priority(exit: u8) -> u8 {
    match exit {
        EXIT_CHAIN => 0,
        EXIT_ORDER => 1,
        EXIT_GAP => 2,
        EXIT_ALL_FAILED => 3,
        _ => 4,
    }
}

fn report_issues(issues: &[ledger::Issue]) -> u8 {
    let mut best = issues[0].exit;
    let mut bestp = priority(best);
    for i in issues {
        let p = priority(i.exit);
        if p < bestp {
            best = i.exit;
            bestp = p;
        }
    }
    for i in issues {
        eprintln!("ISSUE line={} RULE={} detail={}", i.line, i.rule, i.detail);
    }
    best
}

fn print_refusal(r: &pack::Refusal) {
    eprintln!("FAIL RULE={} detail={}", r.rule, r.detail);
    println!(
        "RESULT schema={PACK_SCHEMA} verdict=REFUSED exit={}",
        r.exit
    );
}

fn load_parsed(text: &str) -> Result<ledger::Parsed, Vec<ledger::Issue>> {
    ledger::load(text)
}

fn pack_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = Args::parse(args);
    let Some(ledger_path) = a.val("--ledger") else {
        return Err("pack requires --ledger L.jsonl".into());
    };
    let opts = opts_from(&a)?;
    let (_p, text) = read_ledger(ledger_path)?;
    let parsed = match load_parsed(&text) {
        Ok(x) => x,
        Err(issues) => {
            let code = report_issues(&issues);
            println!("RESULT schema={PACK_SCHEMA} verdict=REFUSED exit={code}");
            return Ok(ExitCode::from(code));
        }
    };
    match pack::build(&parsed, &opts) {
        Err(r) => {
            print_refusal(&r);
            Ok(ExitCode::from(r.exit))
        }
        Ok(pack) => {
            let canonical = pack.canonical();
            let pack_sha = attempt_complete::sha256::sha256_hex(canonical.as_bytes());
            if let Some(out) = a.val("--out") {
                std::fs::write(out, pack.pretty() + "\n").map_err(|e| format!("{out}: {e}"))?;
            }
            let c = pack.counts;
            println!(
                "RESULT schema={PACK_SCHEMA} window={} verdict=PACK-EMITTED attempts={} ok={} failed={} aborted={} timeout={}",
                pack.window,
                pack.attempts.len(),
                c[0],
                c[1],
                c[2],
                c[3]
            );
            println!(
                "RESULT gap max_gap_ns={} cadence={} ledger_records={} head_seq={} head={}",
                pack.max_gap_ns,
                pack.cadence_source,
                pack.records,
                pack.head_seq,
                pack.head_record_sha256
            );
            println!("RESULT pack_sha256={pack_sha}");
            if let Some(out) = a.val("--out") {
                println!("RESULT out={out}");
            }
            println!("RESULT exit={EXIT_OK}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn verify_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = Args::parse(args);
    let Some(pack_path) = a.pos.first() else {
        return Err("verify needs PACK.json".into());
    };
    let Some(ledger_path) = a.val("--ledger") else {
        return Err("verify requires --ledger L.jsonl".into());
    };
    // CLI gap override must match the pack's own resolution unless given.
    let opts = opts_from(&a)?;
    let pack_text = std::fs::read_to_string(pack_path).map_err(|e| format!("{pack_path}: {e}"))?;
    let stored = Value::parse(&pack_text).map_err(|e| format!("{pack_path}: {e}"))?;
    if stored.get("schema").and_then(Value::as_str) != Some(PACK_SCHEMA) {
        return Err(format!("{pack_path}: schema is not {PACK_SCHEMA}"));
    }
    let (_p, text) = read_ledger(ledger_path)?;
    let parsed = match load_parsed(&text) {
        Ok(x) => x,
        Err(issues) => {
            let code = report_issues(&issues);
            println!("RESULT schema={PACK_SCHEMA} verdict=REFUSED exit={code}");
            return Ok(ExitCode::from(code));
        }
    };
    // Re-resolve the gap law from the LIVE ledger (declared/derived) — the
    // stored pack's own resolution is compared as a leg, never trusted.
    // A pack built with a CLI override must be re-verified with the same
    // --max-gap-ns or the gap leg names the drift.
    let mut opts2 = opts;
    let issued = stored
        .get("issued_at_ns")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    opts2.issued_at_ns = issued;
    match pack::verify(&stored, &parsed, &opts2) {
        Err(r) => {
            print_refusal(&r);
            Ok(ExitCode::from(r.exit))
        }
        Ok(legs) => {
            for (name, ok, detail) in &legs.lines {
                println!("LEG {name} {}{detail}", if *ok { "ok" } else { "FAIL" });
            }
            let canonical = attempt_complete::sha256::sha256_hex(pack_text.as_bytes());
            println!(
                "RESULT schema={PACK_SCHEMA} window={} verdict=PACK-VERIFIED attempts={} bytes_sha256={} exit={EXIT_OK}",
                parsed.window,
                parsed.attempts.len(),
                canonical
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}
