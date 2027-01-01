//! `attempt-complete` — the completeness rule the fleet instruments never
//! owned: **a pack will not exist unless the post-prereg log range contains
//! every attempt, fail, and abort.**
//!
//! The family already covers four axes and none of them is existence:
//!
//! - **fleet-cell / verify_tape.py** — *integrity*: a doctored tape is
//!   tamper-evident **only if not re-chained**. Drop two FAILED cells,
//!   renumber, recompute the chain: both walkers certify the doctored
//!   history `YES` (verified 2027-01-01, attempt-complete-scratch receipts).
//! - **prereg** — *ordering*: the claim preceded the data. A ledger that
//!   simply omits the failed attempts verifies `CLEAN`.
//! - **eval-seal** — *window currency*: one workdir snapshot per attempt;
//!   the manifest enumerates files, never attempts.
//! - **verdict-bind** — *the knot*: five legs pinned at bind time. Bind a
//!   curated history and every leg passes — `VERIFIED legs=5/5` was observed
//!   on exactly such a history (same scratch experiment).
//!
//! The gap: nothing refuses a published set whose FAILED attempts were
//! removed before the knot was tied — the retry-until-pass theater. This
//! crate is that refusal: an attempt ledger (fleet-chain-shaped, own
//! genesis `sha256("ATTEMPT-COMPLETE-GENESIS")`), and a packer that emits
//! `attempt-complete-pack/v1` ONLY when the chain is intact (else 10), the
//! attempt-order law holds (else 20), no time span inside
//! [prereg-pin, seal-close] exceeds the declared/derived max-attempt-gap
//! (else 21, gap named), and at least one attempt is `OK` (else 22 — an
//! all-failed window ships no pack). The pack itself lists EVERY attempt
//! with its outcome: a manifest that could hide failures is the artifact
//! this instrument kills.
//!
//! Zero dependencies, std only, `#![forbid(unsafe_code)]`. Fleet
//! conventions: `schema` first key, all payload numbers INTEGER unix-ns
//! tokens or strings (writers never emit floats), `RESULT key=value` grep
//! lines, canonical JSON = sorted keys / compact separators / Python-repr
//! float spelling (shared module from verdict-bind).

#![forbid(unsafe_code)]

pub mod json;
pub mod ledger;
pub mod pack;
pub mod sha256;

/// Crate version, mirrors Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Attempt cell schema tag inside the ledger envelope `measurement`.
pub const LEDGER_CELL_SCHEMA: &str = "attempt-cell/v1";
/// Boundary cell schema tag (PREREG-PIN / SEAL) inside the ledger.
pub const LEDGER_BOUND_SCHEMA: &str = "attempt-bound/v1";
/// The emitted pack manifest schema.
pub const PACK_SCHEMA: &str = "attempt-complete-pack/v1";

/// The domain-separation token. The ledger genesis prev_hash is
/// `sha256(GENESIS_TOKEN)` — deliberately NOT the house tape genesis
/// (64 zeros), so an attempt ledger can never masquerade as a fleet
/// measurement tape (pinned by KAT: fleet walkers refuse the genesis link).
pub const GENESIS_TOKEN: &str = "ATTEMPT-COMPLETE-GENESIS";

/// sha256_hex(b"ATTEMPT-COMPLETE-GENESIS") — the ledger genesis prev_hash.
pub const GENESIS: &str = "5979d53e8df1a541eba1594e0addbfdfacf964d2e7be4b1599b47817f503c1c3";

// Exit codes (scripts gate on these; priority at refusal: 10 > 20 > 21 > 22):
// 0 = pack emitted (all laws hold), 10 = chain/tamper/schema break
// (line named), 20 = attempt-order law violated (after-seal, before-pin,
// OK-then-retry, unbounded/misbounded window, duplicate ids, time-order),
// 21 = GAP refusal: a span inside [prereg-pin, seal-close] exceeds the
// max-attempt-gap (a window where an attempt COULD have happened but none
// is recorded — the dropped-attempt signature), 22 = ALL-FAILED: the
// window has no OK attempt, so a pack refuses to exist, 2 = usage/IO.
pub const EXIT_OK: u8 = 0;
pub const EXIT_CHAIN: u8 = 10;
pub const EXIT_ORDER: u8 = 20;
pub const EXIT_GAP: u8 = 21;
pub const EXIT_ALL_FAILED: u8 = 22;
pub const EXIT_USAGE: u8 = 2;
