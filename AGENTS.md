# attest — working rules for this repo

Evidence-verified vendor security questionnaire attestation. Read `README.md`
first for what it is and why.

## The one rule that outranks the rest

**Never answer without evidence.** A plausible answer is worse than no answer,
because the buyer's security team verifies it and a false answer ends the
client's deal.

Every design decision below follows from that. If a change makes it easier to
produce an answer, it is wrong.

## Invariants

These are enforced by tests. If you break one, the test fails — fix the code,
not the test.

1. **The matrix is exhaustive.** Every control in `controls.py` gets a row,
   evidenced or not. A missing row reads to the buyer as "not checked", which
   is different and much worse than "we looked and found nothing".
2. **The library owns the wording.** A detection rule decides *whether* a
   control is evidenced. It never decides what the answer says — that comes
   from `controls.py`. Otherwise a rule tuned for one control answers another,
   confidently and wrongly.
3. **One control, one rule.** Two rules claiming the same control means the
   answer depends on iteration order.
4. **A control is either detected or explicitly manual.** Never silent. A
   disqualifying control with neither reads as unchecked.
5. **The estate is never written to.** No rule may write inside the client's
   tree, and `--out` must be outside it.
6. **No licensed wording.** No CAIQ v4, SIG Lite, LTAPP or BSI C5 question
   text is copied or redistributed here. `QUESTION_ALIASES` holds short
   generic match keys.

## The false-positive trap

This repo's real risk is not a crash. It is a citation that opens to a file
which does not support the answer. One wrong citation makes the buyer doubt
every other row, which destroys the product's only selling point.

Every rule therefore needs all of:

- **Word boundaries** that exclude hyphens and underscores, so `onboarding`
  does not match inside `restore-from-onboarding.webp`.
- **A file scope** naming the kinds of file that can evidence the control.
  "Backups are scheduled" cannot be evidenced by a UI component.
- **Proximity** when the control describes a relationship between two
  concepts. `retention-days: 1` is a cache setting, not a log retention
  policy.
- **The most authoritative match**, not the first: a CI workflow outranks a
  source file.

When you add a rule, run it against real public repositories and open every
citation it produces. That is how every false positive in this repo was
found — none of them would have been caught by reading the code.

## Commands

```bash
python3 -m unittest discover -s tests          # 43 tests, stdlib only
python3 -m attest inspect <estate>             # report, write nothing
python3 -m attest harvest <estate> --out <dir> --client NAME --by NAME
```

No third-party dependencies. No network at test time. No lockfile.

## Layout

| File | Owns |
|---|---|
| `attest/controls.py` | The domain layer: controls, families, questions, disqualifying set, form mapping. **The source of truth.** |
| `attest/rules.py` | Detection: which files prove which controls. |
| `attest/collectors.py` | The read-only scanners. |
| `attest/evidence.py` | The evidence record and store. |
| `attest/render.py` | Matrix, spot-check sheet, attestation statement. |
| `attest/harvest.py` | One harvest run. |
| `attest/cli.py` | `python3 -m attest` |

`rules.py` may only reference control ids that exist in `controls.py`, and a
test enforces it.

## Extending it

A new control is three steps:

1. Add it to `controls.py` with its family, question, canonical answer and
   disqualifying flag.
2. Add a rule in `rules.py` — or list it in `MANUAL_ONLY` if it cannot be
   detected from source. Never leave it silent.
3. Run it against real repositories and open every citation.

The rule library is the compounding asset: a rule that produces a false
positive is corrected once and never again. That is why engagement five costs
less than engagement one.
