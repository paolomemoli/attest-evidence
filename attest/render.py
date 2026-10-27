"""Rendering: the buyer's matrix, the spot-check sheet, the answer set.

Three artefacts come out of one harvest:

1. `matrix.csv`  — the traceability matrix. Every control, the answer, the
   status, and the file it came from. This is what a buyer's security team
   audits.
2. `spotcheck.md` — the carrying artefact. Five randomly chosen answers with
   their evidence, so the buyer can verify the whole pack in ten minutes
   instead of reading 200 rows. No incumbent ships this, and it is the single
   thing that makes a stranger's answers trustworthy.
3. `answers.json` — the machine-readable answer set, so a different
   questionnaire can be filled from the same evidence later.

`xlsx` is deliberately absent: writing a spreadsheet needs a dependency the
estate may not have, and the buyer can open a CSV. Adding it later is a
one-file change.
"""

from __future__ import annotations

import csv
import json
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from .evidence import EVIDENCED, NOT_EVIDENCED, PARTIAL, Evidence, write_atomic

SPOTCHECK_SIZE = 5


@dataclass(frozen=True)
class Answer:
    """A control's answer, and whether it is defensible."""

    control_id: str
    question: str
    answer: str
    status: str
    source_uri: str
    source_sha: str
    rationale: str
    evidence_count: int

    @property
    def is_defensible(self) -> bool:
        """True when the answer rests on evidence the buyer can open.

        PARTIAL is deliberately not defensible: a half-answered control is the
        thing a buyer will fail the pack on.
        """
        return self.status == EVIDENCED and self.evidence_count > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "question": self.question,
            "answer": self.answer,
            "status": self.status,
            "source_uri": self.source_uri,
            "source_sha": self.source_sha,
            "rationale": self.rationale,
            "evidence_count": self.evidence_count,
        }


@dataclass(frozen=True)
class Row:
    """A rendered matrix row."""

    control_id: str
    family: str
    question: str
    answer: str
    status: str
    source_uri: str
    source_sha: str
    rationale: str


def build_answers(
    store,
    control_lookup=None,
    all_control_ids: Sequence[str] | None = None,
    suppressed: set[str] | None = None,
) -> list[Answer]:
    """Turn evidence records into answers.

    `control_lookup` maps a control id to (family_id, question). When it is
    absent, ids are rendered as-is, which keeps the harvester usable on its own
    before the domain layer exists.

    `all_control_ids` makes the result exhaustive. Without it, a control that
    produced no evidence is simply missing from the matrix — and a missing row
    is worse than a gap, because the buyer cannot tell the difference between
    "we checked and found nothing" and "we never looked". A 250-question
    form must come back with 250 rows.

    `suppressed` holds control ids whose claims clients have contradicted
    often enough that the harvester must stop asserting them. A suppressed
    control is reported as not evidenced, with a note saying why. This is the
    self-improvement loop: the rule library gets sharper because clients
    correct it, and no human is involved.
    """
    by_control: dict[str, list[Evidence]] = {}
    for record in store.records:
        by_control.setdefault(record.control_id, []).append(record)

    control_ids = list(by_control)
    if all_control_ids is not None:
        known = set(by_control)
        for control_id in all_control_ids:
            if control_id not in known:
                by_control[control_id] = []
        control_ids = list(all_control_ids)

    answers: list[Answer] = []
    for control_id in control_ids:
        records = by_control.get(control_id, [])
        evidenced = [r for r in records if r.status == EVIDENCED]
        partial = [r for r in records if r.status == PARTIAL]

        is_suppressed = suppressed is not None and control_id in suppressed

        family = ""
        question = control_id
        canonical_answer = ""
        not_evidenced_marker = "NOT EVIDENCED"
        if control_lookup is not None:
            control = control_lookup(control_id)
            if control is not None:
                family = getattr(control, "family_id", "")
                question = getattr(control, "question", control_id)
                # The library owns the wording of every answer. A detection
                # rule decides *whether* a control is evidenced; it never
                # decides what the answer says. Otherwise a rule tuned for one
                # control can end up answering a different one — "access is
                # provisioned through onboarding" attached to a question about
                # MFA on privileged accounts is worse than no answer, because
                # it is confidently wrong.
                canonical_answer = getattr(control, "answer_when_evidenced", "")
                not_evidenced_marker = getattr(
                    control, "not_evidenced_marker", not_evidenced_marker
                )

        if is_suppressed:
            status = NOT_EVIDENCED
            answer = not_evidenced_marker
            rationale = (
                "Clients have repeatedly contradicted this control's evidence, "
                "so it is withheld until the detection rule is fixed. The "
                "underlying evidence is still listed below."
            )
            source_uri = evidenced[0].source_uri if evidenced else ""
            source_sha = evidenced[0].source_sha if evidenced else ""
        elif evidenced:
            status = EVIDENCED
            answer = canonical_answer or evidenced[0].value
            rationale = (
                f"{len(evidenced)} source file(s) support this answer; "
                "the buyer can open each one and confirm."
            )
            source_uri = evidenced[0].source_uri
            source_sha = evidenced[0].source_sha
        elif partial:
            status = PARTIAL
            answer = canonical_answer or partial[0].value
            rationale = (
                "Partial evidence only. A buyer will treat this as a gap; "
                "resolve it before delivery."
            )
            source_uri = partial[0].source_uri
            source_sha = partial[0].source_sha
        else:
            status = NOT_EVIDENCED
            answer = not_evidenced_marker
            rationale = (
                "Searched the source estate and found nothing supporting this "
                "answer. It must be answered from a human before delivery."
            )
            source_uri = ""
            source_sha = ""

        answers.append(
            Answer(
                control_id=control_id,
                question=question,
                answer=answer,
                status=status,
                source_uri=source_uri,
                source_sha=source_sha,
                rationale=rationale,
                evidence_count=len(evidenced),
            )
        )
    return answers


def render_matrix_csv(answers: Sequence[Answer]) -> str:
    """Render the traceability matrix as CSV.

    The column order is the order a reviewer reads it: what was asked, what we
    said, how strong that is, and where to check it.
    """
    buffer = _StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "control_id",
            "question",
            "answer",
            "status",
            "evidence_count",
            "source_uri",
            "source_sha",
            "rationale",
        ]
    )
    for answer in answers:
        writer.writerow(
            [
                answer.control_id,
                answer.question,
                answer.answer,
                answer.status,
                answer.evidence_count,
                answer.source_uri,
                answer.source_sha,
                answer.rationale,
            ]
        )
    return buffer.getvalue()


def render_spotcheck(
    answers: Sequence[Answer],
    seed: int = 1729,
    size: int = SPOTCHECK_SIZE,
) -> str:
    """Render the spot-check sheet.

    The sample is seeded so the same harvest always produces the same sheet —
    a reviewer who comes back tomorrow sees the same five answers.
    """
    defensible = [a for a in answers if a.is_defensible]
    if not defensible:
        return (
            "# Spot-check sheet\n\n"
            "No answer in this pack is supported by evidence, so there is "
            "nothing to spot-check. Do not deliver this pack.\n"
        )

    rng = random.Random(seed)
    sample = rng.sample(defensible, min(size, len(defensible)))

    lines = [
        "# Spot-check sheet",
        "",
        "Five answers were drawn at random from the pack. Each cites the file it",
        "was derived from. Open the file, confirm the statement is true of it, and",
        "the rest of the pack is credible. Ten minutes, five files.",
        "",
    ]
    for index, answer in enumerate(sample, start=1):
        lines.append(f"## {index}. {answer.question}")
        lines.append("")
        lines.append(f"- **Answer:** {answer.answer}")
        lines.append(f"- **Control:** `{answer.control_id}`")
        lines.append(f"- **Evidence:** `{answer.source_uri}`")
        lines.append(f"- **File SHA-256:** `{answer.source_sha}`")
        lines.append(f"- **Supporting sources:** {answer.evidence_count}")
        lines.append("")
    return "\n".join(lines)


def render_attestation_statement(
    answers: Sequence[Answer],
    client_name: str,
    prepared_by: str,
    prepared_at: str,
) -> str:
    """Render the signed statement that goes with the matrix.

    It says exactly what was and was not verified. A statement that claims
    more than the evidence supports is the one thing that ends a client
    relationship, so it is deliberately narrow.
    """
    total = len(answers)
    evidenced = sum(1 for a in answers if a.is_defensible)
    gaps = [a for a in answers if not a.is_defensible]

    lines = [
        "# Vendor security questionnaire attestation",
        "",
        f"**Client:** {client_name}",
        f"**Prepared by:** {prepared_by}",
        f"**Date:** {prepared_at}",
        "",
        "## Scope of this attestation",
        "",
        "This attestation covers the questionnaire responses listed in the "
        "attached traceability matrix. Every response marked EVIDENCED was "
        "derived from a named artefact in the client's source estate, and each "
        "cites that artefact and the SHA-256 of its contents at the time of "
        "collection.",
        "",
        "Responses marked NOT EVIDENCED or PARTIAL are **not** attested. They "
        "are listed so that the reviewer sees exactly what was and was not "
        "checked. A recipient of this pack can independently re-derive any "
        "evidenced answer from the cited file.",
        "",
        "## Summary",
        "",
        f"- Total questionnaire items: **{total}**",
        f"- Supported by source evidence: **{evidenced}**",
        f"- Unsupported or partial, and therefore not attested: **{len(gaps)}**",
        "",
    ]

    if gaps:
        lines.append("## Items not attested")
        lines.append("")
        lines.append("| Control | Item | Status |")
        lines.append("|---|---|---|")
        for answer in gaps:
            lines.append(
                f"| `{answer.control_id}` | {answer.question} | {answer.status} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Limitations",
            "",
            "- This attestation covers source artefacts only. Controls that are "
            "organisational rather than technical (physical security, personnel "
            "screening, training delivery, vendor management) are not evidenced "
            "by source inspection and are listed as gaps.",
            "- Absence of evidence is reported as absence. No answer in this pack "
            "is inferred, plausible, or completed from a template.",
            "- The attestation speaks only to the state of the cited artefacts at "
            "the SHA-256 recorded against them.",
            "",
            "## Signature",
            "",
            "I confirm that I reviewed the evidence cited above and that, to the "
            "best of my knowledge, the evidenced answers are accurate as at the "
            "date of preparation.",
            "",
            f"**Signed:** ..............................................  ",
            f"**Name:** {prepared_by}  ",
            f"**Date:** {prepared_at}",
        ]
    )
    return "\n".join(lines)


def write_pack(
    out_dir: Path,
    answers: Sequence[Answer],
    client_name: str,
    prepared_by: str,
    prepared_at: str,
    seed: int = 1729,
) -> dict[str, Path]:
    """Write the full deliverable pack and return the written paths."""
    out_dir.mkdir(parents=True, exist_ok=True)

    matrix_path = out_dir / "matrix.csv"
    answers_path = out_dir / "answers.json"
    spotcheck_path = out_dir / "spotcheck.md"
    statement_path = out_dir / "attestation.md"

    write_atomic(matrix_path, render_matrix_csv(answers))
    write_atomic(
        answers_path,
        json.dumps([a.to_dict() for a in answers], indent=2, sort_keys=True),
    )
    write_atomic(spotcheck_path, render_spotcheck(answers, seed=seed))
    write_atomic(
        statement_path,
        render_attestation_statement(answers, client_name, prepared_by, prepared_at),
    )

    return {
        "matrix": matrix_path,
        "answers": answers_path,
        "spotcheck": spotcheck_path,
        "statement": statement_path,
    }


class _StringIO:
    """Minimal in-memory text buffer.

    `csv.writer` needs a file-like object with `write`. Using `io.StringIO`
    directly would be fine, but this keeps the import surface obvious and the
    output identical across Python versions.
    """

    def __init__(self) -> None:
        self._parts: list[str] = []

    def write(self, text: str) -> int:
        self._parts.append(text)
        return len(text)

    def getvalue(self) -> str:
        return "".join(self._parts)


__all__ = [
    "Answer",
    "Row",
    "build_answers",
    "render_matrix_csv",
    "render_spotcheck",
    "render_attestation_statement",
    "write_pack",
    "SPOTCHECK_SIZE",
]
