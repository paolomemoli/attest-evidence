"""Feedback: the rule library improving itself, without a human.

The moat of an unattended product has to compound BY MACHINERY, because no
human is touching the product. A rule library that only improves when Paolo
reads a report and hand-edits a regex is a service, not a product.

So the loop is: the harvester makes a claim, the client confirms or
corrects it, and the correction becomes a signal that sharpens the detector
for every other client.

Two mechanisms, both automatic:

1. **Confirmations** — a client says "yes, that is true" about an evidenced
   answer. The control's pattern is now known to be reliable in the wild.
   That is a per-control confidence score, and it is what lets a confidence
   threshold be applied without asking a human.

2. **Corrections** — a client says "that is false, the answer is actually
   X". The correction is recorded against the control with the evidence that
   was wrong. A rule that keeps producing false evidence gets suppressed
   automatically, and the suppressed-ness is itself reported, so Paolo can
   look at it weeks later rather than in the middle of a delivery.

Both are append-only. Feedback is evidence, and evidence is never edited —
it is superseded. The same discipline as the attestation pack itself.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .evidence import utc_now, write_atomic

CONFIRM = "CONFIRMED"
CORRECT = "CORRECTED"
DISPUTE = "DISPUTED"

FEEDBACK_KINDS = (CONFIRM, CORRECT, DISPUTE)


@dataclass(frozen=True)
class Feedback:
    """One client's response to one claim."""

    control_id: str
    kind: str
    client: str
    note: str = ""
    claimed_source: str = ""
    submitted_at: str = ""

    def __post_init__(self) -> None:
        if self.kind not in FEEDBACK_KINDS:
            raise ValueError(f"unknown feedback kind: {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "kind": self.kind,
            "client": self.client,
            "note": self.note,
            "claimed_source": self.claimed_source,
            "submitted_at": self.submitted_at,
        }


@dataclass
class FeedbackStore:
    """Append-only feedback, plus the derived per-control signal.

    The derived signal is the compounding asset: it is what tells the
    harvester which of its own claims to trust more or less.
    """

    records: list[Feedback] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.records is None:
            self.records = []

    def add(self, feedback: Feedback) -> None:
        self.records.append(feedback)

    def extend(self, items: Iterable[Feedback]) -> None:
        for item in items:
            self.add(item)

    def for_control(self, control_id: str) -> list[Feedback]:
        return [r for r in self.records if r.control_id == control_id]

    def signal(self, control_id: str) -> "ControlSignal":
        """Derive the trust signal for one control."""
        records = self.for_control(control_id)
        confirmations = sum(1 for r in records if r.kind == CONFIRM)
        corrections = sum(1 for r in records if r.kind == CORRECT)
        disputes = sum(1 for r in records if r.kind == DISPUTE)
        return ControlSignal(
            control_id=control_id,
            confirmations=confirmations,
            corrections=corrections,
            disputes=disputes,
        )

    def signals(self) -> dict[str, "ControlSignal"]:
        ids = {r.control_id for r in self.records}
        return {control_id: self.signal(control_id) for control_id in sorted(ids)}

    def suppressed_controls(self, threshold: float = 0.5) -> list[str]:
        """Controls whose claims are being contradicted more often than not.

        A rule that keeps being wrong gets suppressed automatically. The
        client stops being told a shaky answer is evidenced, and Paolo sees
        the suppressed list when he next looks — not in the middle of a
        delivery he is not present for.
        """
        out = []
        for control_id, signal in self.signals().items():
            total = signal.confirmations + signal.corrections + signal.disputes
            if total == 0:
                continue
            if (signal.corrections + signal.disputes) / total >= threshold:
                out.append(control_id)
        return sorted(out)

    def to_json(self) -> str:
        return json.dumps(
            [r.to_dict() for r in self.records],
            indent=2,
            sort_keys=True,
        )

    def write(self, path: Path) -> None:
        write_atomic(path, self.to_json())

    @classmethod
    def load(cls, path: Path) -> "FeedbackStore":
        store = cls()
        if not path.exists():
            return store
        for entry in json.loads(path.read_text(encoding="utf-8")):
            store.add(
                Feedback(
                    control_id=entry["control_id"],
                    kind=entry["kind"],
                    client=entry["client"],
                    note=entry.get("note", ""),
                    claimed_source=entry.get("claimed_source", ""),
                    submitted_at=entry.get("submitted_at", ""),
                )
            )
        return store


@dataclass(frozen=True)
class ControlSignal:
    """How much a control's claims are trusted."""

    control_id: str
    confirmations: int
    corrections: int
    disputes: int

    @property
    def total(self) -> int:
        return self.confirmations + self.corrections + self.disputes

    @property
    def confidence(self) -> float:
        """0.0 to 1.0 — the share of client responses that agreed.

        With no feedback at all this is 1.0, because an unchallenged claim
        is still the best available answer. It only falls when clients
        contradict the harvester.
        """
        if self.total == 0:
            return 1.0
        return self.confirmations / self.total

    @property
    def is_suppressed(self) -> bool:
        return self.total > 0 and self.confidence < 0.5

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "confirmations": self.confirmations,
            "corrections": self.corrections,
            "disputes": self.disputes,
            "confidence": round(self.confidence, 3),
            "suppressed": self.is_suppressed,
        }


def submit(
    store: FeedbackStore,
    control_id: str,
    kind: str,
    client: str,
    note: str = "",
    claimed_source: str = "",
) -> Feedback:
    """Record one client's response to one claim."""
    feedback = Feedback(
        control_id=control_id,
        kind=kind,
        client=client,
        note=note,
        claimed_source=claimed_source,
        submitted_at=utc_now(),
    )
    store.add(feedback)
    return feedback


def render_feedback_report(store: FeedbackStore) -> str:
    """Render the state of the rule library.

    This is the document Paolo reads when he looks, weeks later. It is not
    a delivery artefact and it does not need to be fast.
    """
    signals = store.signals()
    if not signals:
        return (
            "# Rule library feedback\n\n"
            "No client feedback yet. Every claim is still reported at full "
            "confidence, which is the correct default: an unchallenged claim "
            "is the best available answer.\n"
        )

    lines = [
        "# Rule library feedback",
        "",
        "How much each control's claims are trusted, from client responses.",
        "",
        "| Control | Confirmed | Corrected | Disputed | Confidence | Status |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for signal in signals.values():
        status = "SUPPRESSED" if signal.is_suppressed else "active"
        lines.append(
            f"| `{signal.control_id}` | {signal.confirmations} | "
            f"{signal.corrections} | {signal.disputes} | "
            f"{signal.confidence:.0%} | {status} |"
        )
    lines.append("")

    suppressed = store.suppressed_controls()
    if suppressed:
        lines.extend(
            [
                "## Suppressed",
                "",
                "These controls are no longer reported as evidenced until a "
                "rule is fixed:",
                "",
            ]
        )
        for control_id in suppressed:
            lines.append(f"- `{control_id}`")
        lines.append("")

    return "\n".join(lines)


__all__ = [
    "CONFIRM",
    "CORRECT",
    "DISPUTE",
    "ControlSignal",
    "Feedback",
    "FeedbackStore",
    "render_feedback_report",
    "submit",
]
