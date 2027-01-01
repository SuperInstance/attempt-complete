# attempt-complete

**The completeness rule.** Zero-dep Rust packer that will not emit a pack
unless the post-prereg log range contains **every attempt, fail, and
abort** — the refusal existing instruments structurally cannot make.

## The gap this crate exists for (measured, 2027-01-01)

The family covers four axes; none of them is *existence*:

| instrument | attests | dropped-attempt detection |
|---|---|---|
| fleet-cell / verify_tape.py | chain integrity + seq contiguity | only if the doctor did **not** re-chain |
| prereg | claim-before-data ordering | no concept of attempts to enumerate |
| eval-seal | workdir currency per attempt-window | seals files, never enumerates attempts |
| verdict-bind | five-leg identity knot | pins the head **at bind time** — curated-before-bind history binds `VERIFIED` |

The falsification experiment (`~/attempt-complete-scratch/`, receipts in
`fleet-handoff/reports/attempt-complete-build.md`): toy window pin →
FAILED → FAILED → OK → seal, build a copy with the FAILED cells **removed,
renumbered, and re-chained** — `fleet-cell verify` = YES, `verify_tape.py`
= YES, `prereg verify` = CLEAN, `eval-seal verify` = CURRENT, and a fresh
`verdict-bind bind` + `verify` on the doctored tape = **VERIFIED legs=5/5,
exit 0**. The retry-until-pass history ships clean through every existing
instrument. That is the hole this crate fills.

## Laws (and what each costs you)

`attempt-complete pack` walks the ledger and refuses — naming the rule —
or emits `attempt-complete-pack/v1` listing **every** attempt with its
outcome (the pack cannot hide failures; failure enumeration is the
artifact):

1. **Chain law (exit 10)** — envelope `{seq, ts, measurement, prev_hash,
   sha256}` re-hashed per house rules from the domain-separated genesis
   `sha256("ATTEMPT-COMPLETE-GENESIS")` =
   `5979d53e…c1c3` (never 64 zeros: an attempt ledger cannot masquerade as
   a fleet tape, pinned KAT). Schema violations are integrity failures too.
2. **Attempt-order law (exit 20)** — exactly one PREREG-PIN and one SEAL;
   pin < seal; every attempt strictly inside `(pin, seal)`; unique ids;
   non-decreasing time in ledger order; and the retry-after-success rule:
   **the first OK must be the last attempt** (`OK-THEN-RETRY`).
3. **Completeness law (exit 21)** — two mechanisms:
   - **COUNT (sharp)**: the pin cell may declare `expected_attempts`. The
     pin is chain-pinned, so dropping attempts cannot rewrite the
     declaration — `found < declared` *proves* vanished attempts. This is
     pre-registration discipline made mechanical.
   - **SPAN**: no gap exceeds `max-gap`, resolved CLI `--max-gap-ns` >
     pin `cadence_ns` (DECLARED) > `2 × median(inter-attempt spans +
     last→seal span)` (DERIVED). A DERIVED bound never constrains the
     pin→first rate wait (real windows wait for rate boundaries); a
     DECLARED cadence bounds it too. Documented limit: one dropped attempt
     in a perfectly even ledger makes a span exactly 2× the post-deletion
     median — boundary equality passes. The sharp detector for that shape
     is the COUNT law or a declared cadence; declare at pin time.
4. **Existence law (exit 22)** — zero OK attempts: an all-failed window
   ships no pack (`ALL-FAILED`). Witnessed negatives belong on the tape
     and in the ledger — packs carry successes-with-their-history.

Refusal priority is deterministic: **10 > 20 > 21 > 22**.

## Use

```bash
attempt-complete pack --ledger window.jsonl --out pack.json
attempt-complete verify pack.json --ledger window.jsonl
attempt-complete genesis
```

Ledger cells (JSONL, house envelope; writers never emit floats — every
payload number is an INTEGER unix-ns token):

- `attempt-cell/v1` — `{schema, window, attempt_id, outcome
  OK|FAILED|ABORTED|TIMEOUT, started_at_ns, time_src MEASURED|DERIVED,
  evidence [{ref, sha256}]}`
- `attempt-bound/v1` — `{schema, window, kind PREREG-PIN|SEAL, ts_ns, ref,
  artifact_sha256?, cadence_ns?, expected_attempts?}`

`time_src: DERIVED` is the honest label for timestamps reconstructed from
a documented method (e.g. a published rate-model receipt) rather than a
per-attempt record — the instrument distinguishes *what was witnessed*
from *what was rebuilt*, in the pack itself.

With `--prereg-artifact F` / `--seal-artifact F`, F's sha256 must equal the
cell's pinned `artifact_sha256` (drift = exit 10 `BINDING-TAMPER`), so a
pack can bind the live eval-seal manifest / prereg ledger it claims.

## Real-data acceptance (the house pattern)

The quilt-mhs 0.2.0 publish race (tonight's crates.io rate-window battle)
is the window of record, reconstructed read-only from the live fleet-state
tape (seq 172 `lanes.quilt-mhs-published`, record sha `13614aec…`;
seq 175 `lanes.quilt-trio-published`, `d2bf4e0f…`): pin at the documented
rate-boundary basis (published_at − 600.0 s), four `FAILED` 429 shots
(shot-5-after-4-benign-429s, DERIVED timestamps from the cell's own rate
model v2), one `MEASURED` `OK` at 2027-01-01T02:30:42Z, seal at the tape
cell itself. Pin declares `cadence_ns=600e9`, `expected_attempts=5`.

- the full ledger packs (exit 0; pack enumerates 4 FAILED + 1 OK) and
  round-trip-verifies;
- the theater twin — same chain-valid ledger with the 429s removed — is
  refused exit 21: `pin declares expected_attempts=5, ledger has 1 — 4
  attempt(s) vanished from the post-prereg range`;
- fixtures: `tests/fixtures/race.ledger.jsonl`, `race-drop4.ledger.jsonl`,
  plus the toy `toy2.ledger.jsonl` cross-checked byte-for-byte against the
  independent Python builder (canonical-dialect parity KAT).

## Guarantees

- Zero dependencies, std only, `#![forbid(unsafe_code)]`, MSRV **1.75**
  (`rustup run 1.75.0 cargo test` green; no rustup mutations were made).
- 49 tests, zero warnings; `cargo fmt` + `cargo clippy --all-targets --
  -D warnings` clean.
- sha256 copied from fleet-cell (lineage gguf-mmap → fleet-cell →
  attempt-complete) with standard vectors (empty `e3b0c442…`, `abc`, 1M-a).
- Canonical JSON = the house dialect (sorted keys, compact separators,
  `ensure_ascii` escapes, int/float tokens preserved, Python-repr float
  spelling incl. the round-half-even tie) — copied from verdict-bind;
  Python-builder byte parity pinned by KAT.
- Exit codes: **0** pack emitted/verified · **10** chain/schema/binding
  tamper · **20** attempt-order law · **21** completeness (GAP /
  ATTEMPT-COUNT) · **22** ALL-FAILED · **2** usage/IO.

## Honest limits

- The ledger is self-reported history: the instrument makes curation
  expensive and *usually provable* (count law, span law, enumeration in
  the pack), but a ledger whose pin never declared counts/cadence can
  still hide a single evenly-spaced drop — see law 3's documented
  boundary. Declare at pin time; that's the prereg discipline.
- 0.1.0 does not yet re-walk a fleet **tape** as the ledger's source of
  truth (tape-range → ledger cross-check = the 0.2 anchor law). The
  doctored-tape experiment is reproducible until then — run it yourself
  from `~/attempt-complete-scratch/`.
- No seal-before-first-attempt check against external clocks: the seal
  cell's ts is a claim like every other timestamp — pin it to the
  fleet-state tape (digest refs) for wall-clock anchoring.

## License

MIT OR Apache-2.0. The sha256 and canonical-JSON modules are fleet-house
lineage copies (provenance comments in-file), same dual license.
