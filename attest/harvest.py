"""The harvest run: walk the estate, collect evidence, render the pack.

This is the module the CLI drives. It is deliberately small and synchronous —
a harvest over a mid-size repository is seconds, and async machinery would buy
nothing while making the code harder to audit. Auditability is the feature:
a buyer has to be able to read this and believe it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .collectors import CollectorContext
from .evidence import EvidenceStore, utc_now
from .render import Answer, build_answers, write_pack


@dataclass(frozen=True)
class HarvestResult:
    """Everything a harvest produced."""

    store: EvidenceStore
    answers: list[Answer]
    paths: dict[str, Path]
    estate_root: Path

    @property
    def evidenced_count(self) -> int:
        return sum(1 for a in self.answers if a.is_defensible)

    @property
    def gap_count(self) -> int:
        return len(self.answers) - self.evidenced_count

    def summary(self) -> dict[str, Any]:
        return {
            "estate_root": str(self.estate_root),
            "items_total": len(self.answers),
            "items_evidenced": self.evidenced_count,
            "items_gaps": self.gap_count,
            "evidence_records": len(self.store.records),
            "written": {k: str(v) for k, v in self.paths.items()},
        }


def harvest(
    estate_root: Path,
    out_dir: Path,
    client_name: str,
    prepared_by: str,
    collectors: list | None = None,
    control_lookup=None,
    all_control_ids: list[str] | None = None,
    suppressed: set[str] | None = None,
    seed: int = 1729,
) -> HarvestResult:
    """Harvest an estate and write the deliverable pack.

    `estate_root` is read but never written to. `out_dir` is where the pack
    lands and may be anywhere — it must not be inside the estate, or the
    client ends up shipping our output to their buyer.

    `all_control_ids` makes the matrix exhaustive: every control in the set
    gets a row, evidenced or not.

    By default the control library supplies the questions, the families and
    the full control set, so the matrix carries real questionnaire wording
    rather than bare ids.
    """
    estate_root = Path(estate_root).resolve()
    if not estate_root.is_dir():
        raise NotADirectoryError(f"estate root is not a directory: {estate_root}")

    out_dir = Path(out_dir).resolve()
    if out_dir == estate_root or estate_root in out_dir.parents:
        raise ValueError(
            "out_dir must not be inside the client's estate; the pack would "
            "otherwise ship to the client's buyer as part of their source"
        )

    if collectors is None:
        from .rules import build_collectors

        collectors = build_collectors()

    if control_lookup is None or all_control_ids is None:
        from . import controls as control_library

        if control_lookup is None:

            def control_lookup(control_id: str):
                """Return the library's canonical question wording for a control.

                Unknown ids fall back to None so a rule can never invent
                wording for a control the library does not define.
                """
                return control_library.CONTROL_BY_ID.get(control_id)

        if all_control_ids is None:
            all_control_ids = list(control_library.CONTROL_BY_ID)

    ctx = CollectorContext(root=estate_root)
    store = EvidenceStore()
    for collector in collectors:
        store.extend(collector.collect(ctx))

    answers = build_answers(
        store,
        control_lookup=control_lookup,
        all_control_ids=all_control_ids,
        suppressed=suppressed,
    )
    paths = write_pack(
        out_dir,
        answers,
        client_name=client_name,
        prepared_by=prepared_by,
        prepared_at=utc_now(),
        seed=seed,
    )
    return HarvestResult(
        store=store,
        answers=answers,
        paths=paths,
        estate_root=estate_root,
    )


__all__ = ["HarvestResult", "harvest"]
