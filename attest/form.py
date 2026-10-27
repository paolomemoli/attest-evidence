"""Map a customer's own questionnaire onto our controls, and answer it.

This is the commercial core. The monitor is the funnel; this is the thing a
customer pays for.

The customer hands us THEIR form — CAIQ v4, SIG Lite, LTAPP, BSI C5, or a
300-row spreadsheet their procurement team invented. We answer THEIR rows.
We never redistribute a licensed question bank; we read their copy and map
each row onto the control it is really asking about.

Two jobs:

1. **Map.** Match each of the customer's questions to one of our controls,
   so we know which piece of evidence (if any) answers it. The mapping is
   fuzzy on purpose: a customer's row says "Do you encrypt customer data at
   rest?", and our library says "encryption at rest". Exact lookup fails on
   both of those, so the matcher scores on token overlap instead.

2. **Answer.** Emit the answer, the status and the evidence for every row,
   including the rows we cannot evidence. A row we cannot evidence is
   reported, not skipped: the client needs to know which of their buyer's
   questions they cannot currently support.

Everything here is deterministic and offline. A customer can run the whole
thing on their own infrastructure, which is the point.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from .controls import CONTROL_BY_ID, DISQUALIFYING, QUESTION_ALIASES, normalize_question
from .render import Answer

# Words that carry no signal when matching a question to a control. They
# appear in nearly every security question and would otherwise make
# everything look similar.
STOPWORDS = frozenset(
    """
    a an the is are do does did your you their our we they it its of to for and or
    in on at by with from be been being have has had can could will would shall should
    may might must all any each every other than then when where which who whom whose
    what how if not no yes also such own same so too very just about into over under
    please provide describe explain detail details state states statement list
    """.split()
)

# Words that signal a question is asking about something organisational
# rather than something observable in source. Those rows can never be
# evidenced from a repository, and saying so is more useful than pretending.
ORGANISATIONAL_MARKERS = (
    "policy",
    "policies",
    "training",
    "awareness",
    "background",
    "screening",
    "offboarding",
    "leaver",
    "joiner",
    "access review",
    "periodic",
    "annually",
    "annually",
    "third party",
    "third-party",
    "subprocessor",
    "physical",
    "visitor",
    "business continuity",
    "disaster recovery",
    "penetration test",
    "pen test",
    "certification",
    "iso 27001",
    "soc 2",
    # A written plan or document is evidence a human points at. The harvester
    # can find that a file exists, but it cannot show that the plan is real,
    # current, or followed.
    "incident response plan",
    "incident response",
    "written plan",
    "documented plan",
    "recovery plan",
    "continuity plan",
    "risk assessment",
    "code of conduct",
)


@dataclass(frozen=True)
class FormRow:
    """One question on the customer's form."""

    index: int
    question: str
    required: bool = True
    section: str = ""

    @property
    def normalised(self) -> str:
        return normalize_question(self.question)


@dataclass(frozen=True)
class Match:
    """A customer's question mapped onto one of our controls."""

    row: FormRow
    control_id: str | None
    confidence: float
    method: str

    @property
    def is_matched(self) -> bool:
        return self.control_id is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.row.index,
            "question": self.row.question,
            "control_id": self.control_id,
            "confidence": round(self.confidence, 3),
            "method": self.method,
        }


@dataclass(frozen=True)
class FormAnswer:
    """The answer we give for one of the customer's rows."""

    row: FormRow
    control_id: str | None
    question: str
    answer: str
    status: str
    source_uri: str
    source_sha: str
    rationale: str
    disqualifying: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.row.index,
            "question": self.question,
            "control_id": self.control_id,
            "answer": self.answer,
            "status": self.status,
            "source_uri": self.source_uri,
            "source_sha": self.source_sha,
            "rationale": self.rationale,
            "disqualifying": self.disqualifying,
        }


# Morphological variants that must resolve to the same token. A customer's
# row says "encrypt customer data at rest"; the library says "encryption at
# rest". Without this, the two never meet and the row is wrongly reported
# as unanswerable.
_VARIANTS = {
    "encryption": "encrypt",
    "encrypted": "encrypt",
    "encrypting": "encrypt",
    "retention": "retain",
    "retained": "retain",
    "retaining": "retain",
    "restoration": "restore",
    "restored": "restore",
    "restoring": "restore",
    "logging": "log",
    "logged": "log",
    "backup": "backup",
    "backups": "backup",
    "policies": "policy",
    "policy": "policy",
    "reviews": "review",
    "reviewed": "review",
    "notifications": "notification",
    "notified": "notification",
    "controls": "control",
    "responses": "response",
    "documents": "document",
    "processes": "process",
    "systems": "system",
    "services": "service",
    "requirements": "requirement",
    "tests": "test",
    "testing": "test",
    "audits": "audit",
    "audited": "audit",
    "monitoring": "monitor",
    "monitored": "monitor",
    "scanning": "scan",
    "scanned": "scan",
    "encrypts": "encrypt",
    "retains": "retain",
    "restores": "restore",
    "backed": "backup",
}


def _stem(word: str) -> str:
    """Reduce a word to a comparable form."""
    return _VARIANTS.get(word, word)


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {
        _stem(w)
        for w in words
        if w not in STOPWORDS and len(w) > 1
    }


def _alias_tokens() -> dict[str, set[str]]:
    """Alias keys as token sets, plus the control they point at."""
    out: dict[str, set[str]] = {}
    for key, control_id in QUESTION_ALIASES.items():
        out[key] = _tokens(key)
    return out


def _distinguishes(
    key: str,
    question_tokens: set[str],
    alias_tokens: dict[str, set[str]],
) -> bool:
    """True when the question identifies this alias and not another one.

    The test: does the matched alias share a token with the question that
    no OTHER alias pointing at a DIFFERENT control also shares? "Access" is
    shared by IAM.ACCESS.REVIEW, IAM.MFA.PRIVILEGED and GRC.POLICY, so a
    question that only mentions "access" has not identified any of them.
    "Retention" is shared by LOG.RETENTION and DSP.RETENTION, so it does
    not distinguish either.

    A single-token alias whose word is unique among the whole library is
    distinguishing on its own — "mfa" identifies IAM.MFA.WORKFORCE.
    """
    tokens = alias_tokens.get(key, set())
    matched_control = QUESTION_ALIASES.get(key)

    for shared in tokens & question_tokens:
        competing_controls = {
            control_id
            for other_key, other_tokens in alias_tokens.items()
            if other_key != key
            for control_id in [QUESTION_ALIASES.get(other_key)]
            if control_id is not None
            and control_id != matched_control
            and shared in other_tokens
        }
        if not competing_controls:
            return True
    return False


def match_row(row: FormRow, alias_tokens: dict[str, set[str]] | None = None) -> Match:
    """Map one customer question onto a control.

    Three passes, most reliable first:

    1. Exact normalised alias hit. Unambiguous, so it wins outright.
    2. Alias whose tokens are a subset of the question's tokens. Strong.
    3. Token overlap score. Weakest, and only accepted above a threshold,
       because a wrong match produces a confidently wrong answer — the one
       thing this product must never do.

    Below the threshold the row is left unmatched. That is the correct
    outcome: an unmatched row is an honest gap, and a wrong match is a lie
    with a source citation attached.
    """
    if alias_tokens is None:
        alias_tokens = _alias_tokens()

    normalised = row.normalised
    if normalised in QUESTION_ALIASES:
        return Match(
            row=row,
            control_id=QUESTION_ALIASES[normalised],
            confidence=1.0,
            method="exact-alias",
        )

    question_tokens = _tokens(normalised)

    best_subset: tuple[str, str] | None = None
    for key, tokens in alias_tokens.items():
        if not tokens:
            continue
        if tokens <= question_tokens:
            if best_subset is None or len(tokens) > len(best_subset[1]):
                best_subset = (key, tokens)
    if best_subset is not None and len(best_subset[1]) >= 1:
        key = best_subset[0]
        return Match(
            row=row,
            control_id=QUESTION_ALIASES[key],
            confidence=0.8,
            method="alias-subset",
        )

    best_score = 0.0
    best_key: str | None = None
    for key, tokens in alias_tokens.items():
        if not tokens:
            continue
        overlap = tokens & question_tokens
        if not overlap:
            continue
        # Coverage of the alias, not Jaccard against the whole question. A
        # customer's question is long ("Do you encrypt customer data at
        # rest?") and the alias is short ("encryption at rest"), so Jaccard
        # punishes exactly the rows we most need to match. What matters is
        # how much of the concept the question mentions.
        score = len(overlap) / len(tokens)
        if score > best_score:
            best_score = score
            best_key = key
    if best_key is not None and best_score >= 0.5:
        # A tie on one generic word is not a match. "Access" appears in
        # half the library, and "administrative" appears in one alias. Two
        # different aliases scoring the same on a single shared word means
        # the question has not actually identified a control, and picking
        # one arbitrarily produces a confidently wrong answer — the one
        # thing this product must never do.
        if not _distinguishes(best_key, question_tokens, alias_tokens):
            return Match(row=row, control_id=None, confidence=0.0, method="ambiguous")
        return Match(
            row=row,
            control_id=QUESTION_ALIASES[best_key],
            confidence=best_score,
            method="token-overlap",
        )

    return Match(row=row, control_id=None, confidence=0.0, method="unmatched")


def match_form(
    rows: Iterable[FormRow],
    alias_tokens: dict[str, set[str]] | None = None,
) -> list[Match]:
    """Map every row of a customer's form."""
    if alias_tokens is None:
        alias_tokens = _alias_tokens()
    return [match_row(row, alias_tokens) for row in rows]


def is_organisational(question: str) -> bool:
    """True when a question asks about something source cannot prove.

    Telling the client "this one is not answerable from your code, here is
    what it needs instead" is more useful than a bare gap.
    """
    lowered = question.lower()
    return any(marker in lowered for marker in ORGANISATIONAL_MARKERS)


def answer_form(
    rows: Sequence[FormRow],
    answers: Sequence[Answer],
    alias_tokens: dict[str, set[str]] | None = None,
) -> list[FormAnswer]:
    """Answer a customer's form from the harvested evidence."""
    matches = match_form(rows, alias_tokens)
    by_control = {a.control_id: a for a in answers}

    out: list[FormAnswer] = []
    for match in matches:
        row = match.row
        if not match.is_matched:
            reason = (
                "This row does not map to any control we can evidence. It "
                "needs a human answer."
            )
            if is_organisational(row.question):
                reason = (
                    "This row asks about an organisational practice, which "
                    "cannot be evidenced from source. It needs a policy, a "
                    "process or a record, and a human to point at it."
                )
            out.append(
                FormAnswer(
                    row=row,
                    control_id=None,
                    question=row.question,
                    answer="NOT EVIDENCED",
                    status="NOT EVIDENCED",
                    source_uri="",
                    source_sha="",
                    rationale=reason,
                    disqualifying=False,
                )
            )
            continue

        control_id = match.control_id or ""
        answer = by_control.get(control_id)
        if answer is None:
            # A row that maps to an organisational control needs a different
            # message from one that maps to a technical control. "No
            # evidence was found" implies we looked in the wrong place; the
            # truth is that source cannot show it at all.
            rationale = "Mapped to a control, but no evidence was found for it."
            if is_organisational(row.question):
                rationale = (
                    "This row asks about an organisational practice, which "
                    "cannot be evidenced from source. It needs a policy, a "
                    "process or a record, and a human to point at it."
                )
            out.append(
                FormAnswer(
                    row=row,
                    control_id=control_id,
                    question=row.question,
                    answer="NOT EVIDENCED",
                    status="NOT EVIDENCED",
                    source_uri="",
                    source_sha="",
                    rationale=rationale,
                    disqualifying=control_id in DISQUALIFYING,
                )
            )
            continue

        # An unevidenced answer needs a different message when the question
        # is about something source can never show. "No evidence was found"
        # implies we looked in the wrong place; the truth is that no
        # repository can prove a training programme is real.
        if answer.status != "EVIDENCED" and is_organisational(row.question):
            out.append(
                FormAnswer(
                    row=row,
                    control_id=control_id,
                    question=row.question,
                    answer="NOT EVIDENCED",
                    status="NOT EVIDENCED",
                    source_uri=answer.source_uri,
                    source_sha=answer.source_sha,
                    rationale=(
                        "This row asks about an organisational practice, which "
                        "cannot be evidenced from source. It needs a policy, a "
                        "process or a record, and a human to point at it."
                    ),
                    disqualifying=control_id in DISQUALIFYING,
                )
            )
            continue

        out.append(
            FormAnswer(
                row=row,
                control_id=control_id,
                question=row.question,
                answer=answer.answer,
                status=answer.status,
                source_uri=answer.source_uri,
                source_sha=answer.source_sha,
                rationale=answer.rationale,
                disqualifying=control_id in DISQUALIFYING,
            )
        )
    return out


def render_form_csv(form_answers: Sequence[FormAnswer]) -> str:
    """Render the answered form as CSV, ready to hand back."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "question",
            "answer",
            "status",
            "evidence",
            "evidence_sha256",
            "control",
            "rationale",
        ]
    )
    for item in form_answers:
        writer.writerow(
            [
                item.question,
                item.answer,
                item.status,
                item.source_uri,
                item.source_sha,
                item.control_id or "",
                item.rationale,
            ]
        )
    return buffer.getvalue()


def read_form_csv(path: Path, question_column: str = "question") -> list[FormRow]:
    """Read a customer's form from a CSV.

    The column holding the question is guessed among the common names, and
    the required flag is read if it is there. A customer's form is never
    quite standard, so this is deliberately forgiving.
    """
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []

    candidates = [
        name
        for name in reader.fieldnames
        if name and name.strip().lower() in {
            question_column.lower(),
            "question",
            "control question",
            "requirement",
            "prompt",
            "description",
            "security question",
        }
    ]
    if not candidates:
        return []
    column = candidates[0]

    rows: list[FormRow] = []
    for index, record in enumerate(reader, start=1):
        question = (record.get(column) or "").strip()
        if not question:
            continue
        required = True
        for key in ("required", "mandatory", "must answer"):
            if key in record and str(record[key]).strip().lower() in {"no", "false", "0"}:
                required = False
        section = ""
        for key in ("section", "category", "domain", "control family"):
            if key in record and record[key]:
                section = record[key].strip()
                break
        rows.append(
            FormRow(
                index=index,
                question=question,
                required=required,
                section=section,
            )
        )
    return rows


__all__ = [
    "FormAnswer",
    "FormRow",
    "Match",
    "answer_form",
    "is_organisational",
    "match_form",
    "match_row",
    "read_form_csv",
    "render_form_csv",
]
