"""Readiness triage: the thing you sell first.

The attestation pack is the expensive end of the product. Nobody buys it on
a first conversation, because nobody knows they have a problem until the
problem arrives as a deadline.

The readiness review is the entry point. It is a 30-minute paid job that
answers one question: *if your buyer's security team asked you about your
security posture right now, what would you be able to prove?*

The output is a verdict, the gap list, and an honest estimate of the time to
close. Its by-product is the evidence pack, which is what gets sold when the
shop decides to act.

This is the instrument that qualifies a prospect too. A shop that already
evidences 25 of 25 technical controls does not need the service; a shop that
evidences 4 and sells to enterprise buyers is the buyer.

The one thing this module must never do is invent a remediation plan. A
buyer punishes a bare "no", but a plan that is not real is worse than
nothing. So gaps are reported as gaps, with the control that failed, and the
plan says only what the evidence supports.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .controls import CONTROL_BY_ID, CONTROL_FAMILIES, DISQUALIFYING

FAMILY_BY_ID = {family.id: family for family in CONTROL_FAMILIES}
from .evidence import EvidenceStore
from .harvest import HarvestResult, harvest
from .render import Answer


@dataclass(frozen=True)
class Gap:
    """One control the shop cannot evidence."""

    control_id: str
    question: str
    why_it_matters: str
    disqualifying: bool

    @property
    def severity(self) -> str:
        return "BLOCKER" if self.disqualifying else "GAP"

    def to_dict(self) -> dict[str, object]:
        return {
            "control_id": self.control_id,
            "question": self.question,
            "why_it_matters": self.why_it_matters,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class Readiness:
    """The verdict for one estate."""

    client_name: str
    answered: int
    evidenced: int
    blockers: tuple[Gap, ...]
    gaps: tuple[Gap, ...]
    weeks_to_pass: int | None

    @property
    def score(self) -> int:
        """Percentage of the questionnaire that can be defended."""
        if self.answered == 0:
            return 0
        return round(100 * self.evidenced / self.answered)

    @property
    def verdict(self) -> str:
        if self.blockers:
            return "NOT READY"
        if self.gaps:
            return "AT RISK"
        return "READY"

    def to_dict(self) -> dict[str, object]:
        return {
            "client": self.client_name,
            "verdict": self.verdict,
            "score": self.score,
            "answered": self.answered,
            "evidenced": self.evidenced,
            "blockers": [g.to_dict() for g in self.blockers],
            "gaps": [g.to_dict() for g in self.gaps],
            "weeks_to_pass": self.weeks_to_pass,
        }


def _gap_from(answer: Answer) -> Gap:
    """Build a gap, borrowing the family's reason when there is one.

    The control library puts `why_it_matters` on the family rather than on
    each control, because a reviewer thinks in families. The readiness
    report shows it as the reason a row matters, which is exactly the
    sentence Paolo would say out loud.
    """
    control = CONTROL_BY_ID.get(answer.control_id)
    why = ""
    family = None
    if control is not None:
        family = FAMILY_BY_ID.get(getattr(control, "family_id", ""))
    if family is not None:
        why = getattr(family, "why_it_matters", "") or ""
    return Gap(
        control_id=answer.control_id,
        question=answer.question,
        why_it_matters=why,
        disqualifying=answer.control_id in DISQUALIFYING,
    )


def assess(result: HarvestResult, client_name: str = "") -> Readiness:
    """Turn a harvest into a readiness verdict."""
    blockers: list[Gap] = []
    gaps: list[Gap] = []
    evidenced = 0

    for answer in result.answers:
        if answer.is_defensible:
            evidenced += 1
            continue
        gap = _gap_from(answer)
        if gap.disqualifying:
            blockers.append(gap)
        else:
            gaps.append(gap)

    # The estimate is deliberately coarse and never promises a date it cannot
    # support. A disqualifying blocker is a document or a decision, which is
    # days of work. An ordinary gap is usually a config change or a line in
    # a policy.
    weeks: int | None
    if not blockers and not gaps:
        weeks = 0
    elif len(blockers) >= 5:
        weeks = None
    else:
        weeks = 1 + len(blockers) * 2 + len(gaps) // 3

    return Readiness(
        client_name=client_name or result.estate_root.name,
        answered=len(result.answers),
        evidenced=evidenced,
        blockers=tuple(blockers),
        gaps=tuple(gaps),
        weeks_to_pass=weeks,
    )


def readiness_report(readiness: Readiness) -> str:
    """Render the review as the client reads it.

    This is a document a founder will forward to their CTO. It has to be
    blunt about the gaps and must not dress them up.
    """
    lines = [
        f"# Security questionnaire readiness review — {readiness.client_name}",
        "",
        f"**Verdict:** {readiness.verdict}  ",
        f"**Defensible answers:** {readiness.evidenced} of {readiness.answered} ({readiness.score}%)",
    ]
    if readiness.weeks_to_pass is not None:
        lines.append(
            f"**Estimated time to a clean pass:** {readiness.weeks_to_pass} week(s)"
        )
    else:
        lines.append(
            "**Estimated time to a clean pass:** not estimable — too many "
            "blockers to give you a number I would stand behind"
        )

    lines.extend(
        [
            "",
            "## What this means",
            "",
            "Your buyer's security team will check these answers against your "
            "actual systems. This review is what you can *prove* today, "
            "harvested from your own source estate. Anything marked as a gap "
            "is something we found nothing to support — which is not the same "
            "as something that is untrue, but it is the same as something "
            "you cannot show.",
            "",
        ]
    )

    if readiness.blockers:
        lines.extend(
            [
                f"## Blockers ({len(readiness.blockers)}) — these fail deals",
                "",
                "| Control | Question | Why it matters |",
                "|---|---|---|",
            ]
        )
        for gap in readiness.blockers:
            lines.append(f"| `{gap.control_id}` | {gap.question} | {gap.why_it_matters} |")
        lines.append("")

    if readiness.gaps:
        lines.extend(
            [
                f"## Gaps ({len(readiness.gaps)}) — weaken the answer",
                "",
                "| Control | Question | Why it matters |",
                "|---|---|---|",
            ]
        )
        for gap in readiness.gaps:
            lines.append(f"| `{gap.control_id}` | {gap.question} | {gap.why_it_matters} |")
        lines.append("")

    lines.extend(
        [
            "## What we did not do",
            "",
            "We did not guess at anything, and we did not write a remediation "
            "plan. Every gap above is a gap in what could be evidenced from "
            "source. If your answer is true but lives somewhere we could not "
            "read — a ticket, an email, a process someone follows — that is a "
            "conversation, not a defect, and it is usually closed in a day.",
            "",
            "This review took 30 minutes and cost nothing to run. If you want "
            "the answers themselves, verified and traceable, that is the next "
            "step and it is a separate piece of work.",
        ]
    )
    return "\n".join(lines)


def review(
    estate_root: Path,
    client_name: str = "",
) -> tuple[Readiness, str]:
    """Run a harvest and return the verdict plus the rendered review.

    Writes nothing. A review that leaves files in the client's tree is not a
    review.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = harvest(
            Path(estate_root),
            Path(tmp),
            client_name=client_name or Path(estate_root).name,
            prepared_by="",
        )
        readiness = assess(result, client_name)
        return readiness, readiness_report(readiness)


__all__ = [
    "Gap",
    "Readiness",
    "assess",
    "readiness_report",
    "review",
]
