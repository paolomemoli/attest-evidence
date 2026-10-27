"""Evidence records: the atom of the attestation product.

A questionnaire answer that a buyer's security team can check is worth money; one
they cannot check is worth nothing — and a plausible-but-wrong answer is worse
than no answer at all, because it ends the client's deal.

So the harvester never emits an answer it cannot back with a source. It emits
evidence records: a claim, the value observed, where it was observed, and the
hash of the file it was observed in. Every downstream answer is traceable to
one of these records, or is explicitly marked as unevidenced.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

EVIDENCED = "EVIDENCED"
NOT_EVIDENCED = "NOT EVIDENCED"
PARTIAL = "PARTIAL"

STATUSES = (EVIDENCED, NOT_EVIDENCED, PARTIAL)


class EvidenceError(Exception):
    """Raised when an evidence record is malformed."""


@dataclass(frozen=True)
class Evidence:
    """One observation supporting (or failing to support) one control.

    `source_uri` is repo-relative on purpose. It is what the buyer sees, and it
    must not leak the absolute path of the machine the scan ran on.
    """

    control_id: str
    status: str
    value: str
    source_uri: str
    source_sha: str
    collected_at: str
    collector: str
    note: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise EvidenceError(f"unknown status: {self.status!r}")
        if not self.control_id:
            raise EvidenceError("control_id must not be empty")
        if not self.source_uri:
            raise EvidenceError("source_uri must not be empty")

    @property
    def is_evidenced(self) -> bool:
        return self.status == EVIDENCED

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "status": self.status,
            "value": self.value,
            "source_uri": self.source_uri,
            "source_sha": self.source_sha,
            "collected_at": self.collected_at,
            "collector": self.collector,
            "note": self.note,
        }


@dataclass
class EvidenceStore:
    """Collects evidence records, keyed by control id.

    Later evidence for the same control does not overwrite earlier evidence —
    a control with three sources is better evidenced than one with a single
    source, and the buyer can verify more of it.
    """

    records: list[Evidence] = field(default_factory=list)

    def add(self, evidence: Evidence) -> None:
        self.records.append(evidence)

    def extend(self, evidence: Iterable[Evidence]) -> None:
        for item in evidence:
            self.add(item)

    def for_control(self, control_id: str) -> list[Evidence]:
        return [r for r in self.records if r.control_id == control_id]

    def evidenced(self, control_id: str) -> list[Evidence]:
        return [r for r in self.for_control(control_id) if r.is_evidenced]

    @property
    def covered_controls(self) -> set[str]:
        return {r.control_id for r in self.records}

    def to_json(self) -> str:
        return json.dumps(
            [r.to_dict() for r in self.records],
            indent=2,
            sort_keys=True,
        )

    def write(self, path: Path) -> None:
        """Write atomically: a reader must never see a half-written store."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(self.to_json(), encoding="utf-8")
        os.replace(tmp, path)


def sha256_of(path: Path) -> str:
    """Hash a file's bytes.

    The hash is what makes an attestation checkable: the buyer re-runs the
    hash against their own copy and confirms the answer was derived from the
    version of the file that is in production, not a local edit.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_atomic(path: Path, text: str) -> None:
    """Write text atomically via a temp file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
