# Changelog

All notable changes to attempt-complete are documented here.

## 0.1.0 — 2027-01-01

First release. The sixth fleet instrument: an attempt-completeness packer
refusing retry-until-pass theater that no existing instrument can see
(FIT ruling backed by the doctored-scratch-tape experiment: both tape
walkers, prereg, eval-seal, and a fresh verdict-bind all certify a
history with the FAILED attempts surgically removed and re-chained).

- Attempt ledger: fleet-chain-shaped JSONL (house canonical JSON, own
  domain-separated genesis `sha256("ATTEMPT-COMPLETE-GENESIS")`),
  `attempt-cell/v1` attempts (OK|FAILED|ABORTED|TIMEOUT, MEASURED/DERIVED
  timestamps, evidence refs) + `attempt-bound/v1` PREREG-PIN/SEAL cells
  with optional declared `cadence_ns` / `expected_attempts` /
  `artifact_sha256`.
- Laws with distinct exit codes: chain/schema 10 · attempt-order law 20
  (unbounded window, pin-after-seal, outside-window attempts, duplicate
  ids, time order, OK-THEN-RETRY) · completeness 21 (sharp ATTEMPT-COUNT
  law + GAP span law, CLI > DECLARED > DERIVED cadence resolution,
  derived bound exempts the pin→first rate wait) · ALL-FAILED 22.
  Deterministic priority 10 > 20 > 21 > 22.
- Pack `attempt-complete-pack/v1` enumerates every attempt with outcome
  and digests — a pack that hides failures is structurally impossible —
  plus verify mode re-deriving all legs (ledger/pin/seal/gap/attempts/
  window/counts) from live bytes.
- 49 tests: sha256 standard vectors, canonical-dialect vectors,
  genesis/domain-separation KATs, Python-builder byte parity on the toy
  window, pack byte-KAT digest, discrimination fixtures for every exit
  code, and real-data acceptance on the quilt-mhs 0.2.0 publish-race
  window (tape seqs 172/175, read-only) — theater twin refused exit 21.
- Zero deps, `#![forbid(unsafe_code)]`, MSRV 1.75 (verified with the
  installed toolchain; no rustup mutations), fmt + clippy -D warnings
  clean, zero warnings.
