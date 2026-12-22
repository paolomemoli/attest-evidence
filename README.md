# attest

**Evidence-verified vendor security questionnaire attestation.**

Answer a customer's vendor security questionnaire from evidence harvested out
of their own source estate — and show the buyer exactly where each answer
came from.

## Why this exists

Every enterprise software sale dies or stalls on a vendor security
questionnaire: CAIQ v4, SIG Lite, LTAPP, BSI C5, or a 300-row Excel the
buyer's procurement team invented. A 10–60 person software house with no CISO
has to answer it, has nobody whose job that is, and the buyer's security team
*verifies* the answers against the seller's real estate.

Questionnaire automation tools (Apptega, Vanta, Drata, Secureframe, ResponseHub)
generate plausible answers from a configured platform. Plausible is exactly
what fails verification — one false answer ends the deal and the relationship.

So the product's promise is inverted:

> **Never answer without evidence.** A gap is a saleable answer. A plausible
> answer is not.

That is what makes it different, and it is what the buyer pays for: an answer
that can be checked in ten minutes.

## The three artefacts

| File | What it is | Who reads it |
|---|---|---|
| `matrix.csv` | Traceability matrix. Every control, the answer, the status, the source file, its SHA-256. | The buyer's security team |
| `spotcheck.md` | Five answers drawn at random, each citing its evidence. | The buyer, in ten minutes |
| `attestation.md` | The signed statement: what was attested, what was **not**, and the limitations. | The buyer, and the client's risk owner |
| `answers.json` | Machine-readable answer set. | The harvester, on the next engagement |

The spot-check sheet is the carrying artefact. It exists so a buyer can
verify the whole pack by opening five files, rather than reading 200 rows.
No incumbent ships it, and it is the thing that makes a stranger's answers
trustworthy.

## Usage

**As a GitHub Action** (GitHub Marketplace: **Attest Evidence**):

```yaml
- uses: paolomemoli/attest-evidence@v0.1.2
  with:
    client: "Your Client Ltd"
```

The action runs in your own CI on every push, compares the evidence against
the previous commit, writes the summary and fails the build when evidence for
a control is lost. Inputs: `client`, `fail-on-regression`, `baseline`,
`compare` (see `action.yml`). The CLI below does the same on your machine.


```bash
# Report what would be evidenced. Writes nothing.
python3 -m attest inspect /path/to/client/repo

# The readiness review — what can you prove today? This is the sell.
python3 -m attest review /path/to/client/repo --client "Client Ltd"

# Harvest and write the pack.
python3 -m attest harvest /path/to/client/repo \
    --out /path/to/pack \
    --client "Client Ltd" \
    --by "Your Name"

# Find prospects from the public G-Cloud register.
python3 -m attest prospects --limit 40
```

`--out` must not be inside the estate. The pack is meant to go to the
client's buyer, and it must not end up in the client's own source tree.

## What gets sold

The attestation pack is the expensive end. The thing that gets bought first is
the **readiness review**: a 30-minute job that answers one question — if your
buyer's security team asked about your security posture right now, what could
you prove? Its by-product is the pack.

That ordering matters commercially and technically. The review is also the
qualification instrument: a shop that already evidences 25 of 25 technical
controls does not need the service, and the register is full of them.

`docs/TEST-72H.md` is the runbook for the 72-hour test — the list, the
artefact, the email, the price and the bar for calling it a failure.

## Design constraints

**Read-only by construction.** The harvester opens files and reads lines. It
never executes the client's code, never makes a network request, never writes
inside the estate. That is the whole attack surface, and it is what makes it
safe to point at a client's repository.

**No evidence, no answer.** A control with no supporting artefact is reported
as `NOT EVIDENCED` with a note saying it was searched for. The matrix is
exhaustive over the control library: a 41-control form comes back with 41
rows. A missing row would let the buyer confuse "we checked and found
nothing" with "we never looked".

**Every citation must survive being opened.** This is the constraint that
shaped the rule library, and it cost several rounds:

- Patterns are word-boundary anchored. A bare `rto` matches *cor*to* in a
  Spanish locale file; a bare `ttl` matches *thrott*les.
- Hyphens and underscores are inside the boundary, so `onboarding` does not
  match inside `restore-from-onboarding.webp`.
- Rules that describe a *relationship* between two concepts require both
  within a short window. `retention-days: 1` in a CI workflow is a cache
  setting, not a log retention policy.
- Each rule declares which kinds of file may evidence it. "Backups are
  scheduled" cannot be evidenced by a UI component that mentions restoring
  state.
- Translation directories are skipped. A Bulgarian locale file was evidencing
  key rotation because the word for a vault appears in it.
- The collector picks the *most authoritative* match, not the first: a CI
  workflow outranks a source file.

One wrong citation costs more than an honest gap, because it makes the buyer
doubt every other row.

**The library owns the wording.** A detection rule decides *whether* a control
is evidenced. It never decides what the answer says. The answer comes from
`controls.py`, so it always matches its question.

## Layout

```
attest/
  controls.py     # the domain layer: 41 controls, 18 families, questions,
                  # disqualifying triage map, and the customer's-form mapping.
                  # The source of truth.
  rules.py        # detection: which files prove which controls.
  collectors.py   # the read-only scanners.
  evidence.py     # the evidence record and the store.
  render.py       # matrix, spot-check sheet, attestation statement.
  harvest.py      # one harvest run.
  readiness.py    # the readiness review — the verdict and the gap list.
  prospects.py    # the prospect finder over the public G-Cloud register.
  cli.py          # `python3 -m attest`
docs/
  TEST-72H.md     # the 72-hour test: list, artefact, email, price, kill bar.
tests/            # 58 tests, stdlib unittest.
```

## Tests

```bash
python3 -m unittest discover -s tests
```

No third-party dependencies, no lockfile, no network at test time. The tests
that matter are the ones that pin the promises: that an estate with nothing
in it produces no defensible answer, that the matrix is exhaustive, that the
library supplies the wording, and that the harvest leaves the estate
byte-identical.

## Intellectual property

CAIQ v4 and SIG Lite are proprietary Shared Assessments / Cloud Security
Alliance products. LTAPP and BSI C5 are likewise licensed. **No question
wording from any of them is copied or redistributed here.**

The design follows from that: the customer hands us *their* form and we
answer *their* rows. What we own is our own control families with our own
canonical wording, plus a mapping layer (`QUESTION_ALIASES`) that locates
the customer's row. The aliases are short generic industry fragments — match
keys, not reproductions.

## Status

Working. The harvester has been run against real public repositories
(excalidraw, immich) and every citation was audited by opening the file.
The rule library is the compounding asset: a rule that produces a false
positive is corrected once and never again, which is why engagement five
costs less than engagement one.
