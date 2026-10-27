"""CI output: the format a pipeline needs.

A GitHub Action cannot parse a human-readable report and make a decision
from it. It needs three things: a machine-readable payload, a summary the
human sees in the PR, and an exit code that says whether the build should
pass.

That is this module. It is deliberately the smallest possible surface —
a pipeline reads it, decides, and reports. Nothing here needs a person.

The exit code is the part that matters. A regression in the evidence is not
a broken build, it is a business risk, so the default is to FAIL when the
evidence regresses and to PASS otherwise. Repos that want the softer
behaviour can set `fail_on_regression: false` and get a warning instead.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .diff import Diff, diff_estates
from .readiness import Readiness, assess
from .render import render_matrix_csv, render_spotcheck

SEVERITY_ORDER = ("BLOCKER", "GAP")


@dataclass(frozen=True)
class CiResult:
    """Everything a pipeline needs to decide and to report."""

    readiness: Readiness
    diff: Diff
    matrix_csv: str
    spotcheck_markdown: str
    answers_json: str

    @property
    def has_regression(self) -> bool:
        return bool(self.diff.regressions)

    @property
    def exit_code(self) -> int:
        return 1 if self.has_regression else 0

    def to_payload(self) -> dict[str, Any]:
        """The machine-readable result.

        Stable keys, because a pipeline depends on them. A breaking change
        here breaks someone's CI, so treat it as a public interface.
        """
        return {
            "version": 1,
            "readiness": self.readiness.to_dict(),
            "diff": self.diff.to_dict(),
            "regressions": [c.to_dict() for c in self.diff.regressions],
            "improvements": [c.to_dict() for c in self.diff.improvements],
            "exit_code": self.exit_code,
            "matrix_csv": self.matrix_csv,
            "spotcheck_markdown": self.spotcheck_markdown,
            "answers_json": self.answers_json,
        }

    def to_summary(self) -> str:
        """The human-readable summary a PR comment shows.

        Short enough to read in a PR, and it leads with what changed rather
        than with what was always true.
        """
        readiness = self.readiness
        lines = [
            "## Security questionnaire readiness",
            "",
            f"**Verdict:** {readiness.verdict} · "
            f"**{readiness.evidenced}/{readiness.answered} controls evidenced "
            f"({readiness.score}%)**",
            "",
        ]

        if self.diff.regressions:
            lines.append(f"### {len(self.diff.regressions)} regression(s)")
            lines.append("")
            for change in self.diff.regressions:
                lines.append(f"- ✗ `{change.control_id}` — {change.question}")
                lines.append(
                    f"  was {change.before}, now {change.after}"
                    + (f" (last seen at `{change.source_uri}`)" if change.source_uri else "")
                )
            lines.append("")
            lines.append(
                "These answers were previously evidenced and now are not. A "
                "buyer checking them can no longer verify your response."
            )
            lines.append("")

        if self.diff.improvements:
            lines.append(f"### {len(self.diff.improvements)} newly answerable")
            lines.append("")
            for change in self.diff.improvements:
                lines.append(f"- ✓ `{change.control_id}` — {change.question}")
            lines.append("")

        if not self.diff.changes:
            lines.append("No change since the last run.")
            lines.append("")

        if readiness.blockers:
            lines.append(
                f"**{len(readiness.blockers)} blocking control(s)** remain "
                "unevidenced. A gap is a saleable answer; a blocker is a "
                "dead deal."
            )
            lines.append("")

        return "\n".join(lines)


def run_ci(
    estate_root: Path,
    baseline_root: Path | None = None,
    client_name: str = "",
) -> CiResult:
    """Run the readiness assessment and, optionally, diff against a baseline.

    `baseline_root` is the earlier estate — a previous checkout, a tag, or a
    cached copy. Without it there is no diff, and the result is a snapshot
    only.
    """
    import tempfile

    from .harvest import harvest

    with tempfile.TemporaryDirectory() as tmp:
        result = harvest(
            Path(estate_root),
            Path(tmp) / "current",
            client_name=client_name or Path(estate_root).name,
            prepared_by="",
        )
        readiness = assess(result, client_name)

        if baseline_root is not None:
            diff = diff_estates(Path(baseline_root), Path(estate_root))
        else:
            diff = Diff(changes=())

        return CiResult(
            readiness=readiness,
            diff=diff,
            matrix_csv=render_matrix_csv(result.answers),
            spotcheck_markdown=render_spotcheck(result.answers),
            answers_json=json.dumps(
                [a.to_dict() for a in result.answers], indent=2, sort_keys=True
            ),
        )


__all__ = ["CiResult", "run_ci"]
