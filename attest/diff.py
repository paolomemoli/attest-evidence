"""Diff two harvests: what changed between them.

This is the difference between a report and a service.

A one-shot report tells you what is true now. A diff tells you what BROKE —
which is what a client actually needs, because a control that silently
becomes unevidenced between two questionnaires is how a deal dies six weeks
later with no warning.

The diff is what makes the harvester unattended. Installed once as a CI check,
it fires on every push and says "the evidence for MFA just broke". Nobody has
to look.

Diffing is also where the rule library compounds: every client confirms or
corrects a finding, and every correction sharpens the detector for everyone
else. That is a self-improving asset, which is the only kind of moat that
survives when no human touches the product.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

from .evidence import EvidenceStore
from .harvest import HarvestResult, harvest


@dataclass(frozen=True)
class Change:
    """One control whose status moved between two harvests."""

    control_id: str
    question: str
    before: str
    after: str
    source_uri: str

    @property
    def is_regression(self) -> bool:
        """True when the control lost its evidence.

        Only one direction matters commercially. Gaining evidence is good
        news but nobody is paged for it; losing it is the thing that
        silently kills a deal.
        """
        return self.before == "EVIDENCED" and self.after != "EVIDENCED"

    @property
    def is_improvement(self) -> bool:
        return self.before != "EVIDENCED" and self.after == "EVIDENCED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "question": self.question,
            "before": self.before,
            "after": self.after,
            "source_uri": self.source_uri,
            "regression": self.is_regression,
            "improvement": self.is_improvement,
        }


@dataclass(frozen=True)
class Diff:
    """The full set of changes between two harvests."""

    changes: tuple[Change, ...]

    @property
    def regressions(self) -> tuple[Change, ...]:
        return tuple(c for c in self.changes if c.is_regression)

    @property
    def improvements(self) -> tuple[Change, ...]:
        return tuple(c for c in self.changes if c.is_improvement)

    @property
    def is_clean(self) -> bool:
        return not self.changes

    def to_dict(self) -> dict[str, Any]:
        return {
            "changes": [c.to_dict() for c in self.changes],
            "regressions": len(self.regressions),
            "improvements": len(self.improvements),
        }


def diff_answers(before: Sequence, after: Sequence) -> Diff:
    """Compare two answer sets by control id.

    `before` and `after` are sequences of Answer. A control present in one
    and not the other counts as a change, because "we stopped being able to
    answer this" is exactly the regression the client needs to hear about.
    """
    before_by_id = {a.control_id: a for a in before}
    after_by_id = {a.control_id: a for a in after}

    changes: list[Change] = []
    for control_id in sorted(set(before_by_id) | set(after_by_id)):
        old = before_by_id.get(control_id)
        new = after_by_id.get(control_id)
        old_status = old.status if old else "NOT PRESENT"
        new_status = new.status if new else "NOT PRESENT"
        if old_status == new_status:
            continue
        question = (new or old).question
        source = (new.source_uri if new else "") or (old.source_uri if old else "")
        changes.append(
            Change(
                control_id=control_id,
                question=question,
                before=old_status,
                after=new_status,
                source_uri=source,
            )
        )
    return Diff(changes=tuple(changes))


def diff_harvests(before: HarvestResult, after: HarvestResult) -> Diff:
    """Compare two harvest runs."""
    return diff_answers(before.answers, after.answers)


def render_diff(diff: Diff) -> str:
    """Render the diff as a CI job would print it.

    Regressions come first and are the only thing that should stop a build.
    Improvements are reported but never fail anything.
    """
    if diff.is_clean:
        return (
            "Readiness: no change. "
            "Every control that was evidenced is still evidenced.\n"
        )

    lines = ["Readiness: changes detected.", ""]
    if diff.regressions:
        lines.append(f"REGRESSIONS ({len(diff.regressions)}) — evidence lost:")
        lines.append("")
        for change in diff.regressions:
            lines.append(f"  ✗ {change.control_id}")
            lines.append(f"      {change.question}")
            lines.append(f"      was {change.before}, now {change.after}")
            if change.source_uri:
                lines.append(f"      last seen at {change.source_uri}")
            lines.append("")
    if diff.improvements:
        lines.append(f"IMPROVEMENTS ({len(diff.improvements)}) — evidence gained:")
        lines.append("")
        for change in diff.improvements:
            lines.append(f"  ✓ {change.control_id} — {change.question}")
        lines.append("")
    if diff.regressions:
        lines.append(
            "A regression means a buyer checking this control can no longer "
            "verify the answer you gave them."
        )
    return "\n".join(lines)


def diff_estates(
    before_root: Path,
    after_root: Path,
) -> Diff:
    """Harvest two estates and diff them.

    Both harvests write to a temporary directory, so nothing is written
    inside either estate.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        before = harvest(
            Path(before_root),
            Path(tmp) / "before",
            client_name="before",
            prepared_by="",
        )
        after = harvest(
            Path(after_root),
            Path(tmp) / "after",
            client_name="after",
            prepared_by="",
        )
        return diff_harvests(before, after)


__all__ = [
    "Change",
    "Diff",
    "diff_answers",
    "diff_estates",
    "diff_harvests",
    "render_diff",
]
