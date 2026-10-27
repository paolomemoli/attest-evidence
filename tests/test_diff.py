"""Tests for the diff — the mechanism that makes the harvester unattended.

A report says what is true. A diff says what broke, which is the thing a
client actually needs: a control that silently becomes unevidenced between
two questionnaires is how a deal dies six weeks later with no warning.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.diff import (  # noqa: E402
    diff_answers,
    diff_estates,
    render_diff,
)
from attest.evidence import EVIDENCED, NOT_EVIDENCED, Evidence, EvidenceStore  # noqa: E402
from attest.render import build_answers  # noqa: E402


def _answers(statuses: dict[str, str]):
    store = EvidenceStore()
    for control_id, status in statuses.items():
        store.add(
            Evidence(
                control_id=control_id,
                status=status,
                value="v",
                source_uri=f"{control_id}.md",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
    return build_answers(store)


class DiffTests(unittest.TestCase):
    def test_no_change_is_clean(self) -> None:
        before = _answers({"A": EVIDENCED, "B": NOT_EVIDENCED})
        after = _answers({"A": EVIDENCED, "B": NOT_EVIDENCED})
        diff = diff_answers(before, after)
        self.assertTrue(diff.is_clean)
        self.assertEqual(diff.regressions, ())
        self.assertIn("no change", render_diff(diff))

    def test_losing_evidence_is_a_regression(self) -> None:
        before = _answers({"A": EVIDENCED})
        after = _answers({"A": NOT_EVIDENCED})
        diff = diff_answers(before, after)
        self.assertEqual(len(diff.regressions), 1)
        self.assertEqual(diff.regressions[0].control_id, "A")
        self.assertTrue(diff.regressions[0].is_regression)

    def test_gaining_evidence_is_an_improvement(self) -> None:
        before = _answers({"A": NOT_EVIDENCED})
        after = _answers({"A": EVIDENCED})
        diff = diff_answers(before, after)
        self.assertEqual(len(diff.improvements), 1)
        self.assertEqual(diff.regressions, ())

    def test_a_vanished_control_counts_as_a_regression(self) -> None:
        """Losing the ability to answer is exactly the regression.

        A control present in one harvest and absent from the other must not
        be silently ignored.
        """
        before = _answers({"A": EVIDENCED, "B": EVIDENCED})
        after = _answers({"A": EVIDENCED})
        diff = diff_answers(before, after)
        self.assertEqual(len(diff.regressions), 1)
        self.assertEqual(diff.regressions[0].control_id, "B")

    def test_the_render_names_the_control_and_the_source(self) -> None:
        before = _answers({"IAM.MFA.WORKFORCE": EVIDENCED})
        after = _answers({"IAM.MFA.WORKFORCE": NOT_EVIDENCED})
        text = render_diff(diff_answers(before, after))
        self.assertIn("IAM.MFA.WORKFORCE", text)
        self.assertIn("IAM.MFA.WORKFORCE.md", text)
        self.assertIn("REGRESSIONS", text)


class EstateDiffTests(unittest.TestCase):
    def _estate(self, root: Path, with_policy: bool) -> None:
        root.mkdir(parents=True, exist_ok=True)
        (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\non: [push]\n", encoding="utf-8"
        )
        if with_policy:
            (root / "SECURITY.md").write_text(
                "# Security\n\nReport issues to security@example.com\n",
                encoding="utf-8",
            )

    def test_deleting_the_policy_file_is_a_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            self._estate(before, with_policy=True)
            self._estate(after, with_policy=False)
            diff = diff_estates(before, after)
            self.assertTrue(diff.regressions)
            ids = {r.control_id for r in diff.regressions}
            self.assertIn("SEF.CONTACTS", ids)

    def test_identical_estates_produce_no_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            self._estate(before, with_policy=True)
            self._estate(after, with_policy=True)
            diff = diff_estates(before, after)
            self.assertEqual(diff.regressions, ())

    def test_the_diff_writes_nothing_into_either_estate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            self._estate(before, with_policy=True)
            self._estate(after, with_policy=True)
            before_files = {str(p) for p in before.rglob("*") if p.is_file()}
            after_files = {str(p) for p in after.rglob("*") if p.is_file()}
            diff_estates(before, after)
            self.assertEqual(before_files, {str(p) for p in before.rglob("*") if p.is_file()})
            self.assertEqual(after_files, {str(p) for p in after.rglob("*") if p.is_file()})


if __name__ == "__main__":
    unittest.main()


class CiTests(unittest.TestCase):
    """The pipeline contract: a payload, a summary, and an exit code.

    A GitHub Action cannot parse prose. It needs a stable payload and an
    exit code that says whether the build should pass.
    """

    def _estate(self, root: Path, with_policy: bool) -> None:
        root.mkdir(parents=True, exist_ok=True)
        (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (root / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\non: [push]\n", encoding="utf-8"
        )
        if with_policy:
            (root / "SECURITY.md").write_text(
                "# Security\n\nReport issues to security@example.com\n",
                encoding="utf-8",
            )

    def test_no_baseline_produces_a_snapshot_not_a_diff(self) -> None:
        from attest.ci import run_ci

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root, with_policy=True)
            result = run_ci(root, baseline_root=None, client_name="C")
            self.assertEqual(result.exit_code, 0)
            self.assertTrue(result.diff.is_clean)

    def test_a_regression_exits_nonzero(self) -> None:
        from attest.ci import run_ci

        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            self._estate(before, with_policy=True)
            self._estate(after, with_policy=False)
            result = run_ci(after, baseline_root=before, client_name="C")
            self.assertEqual(result.exit_code, 1)
            self.assertTrue(result.has_regression)

    def test_the_payload_has_stable_keys(self) -> None:
        from attest.ci import run_ci

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root, with_policy=True)
            payload = run_ci(root, client_name="C").to_payload()
            for key in (
                "version",
                "readiness",
                "diff",
                "regressions",
                "improvements",
                "exit_code",
            ):
                self.assertIn(key, payload)

    def test_the_summary_leads_with_what_changed(self) -> None:
        from attest.ci import run_ci

        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before"
            after = Path(tmp) / "after"
            self._estate(before, with_policy=True)
            self._estate(after, with_policy=False)
            summary = run_ci(after, baseline_root=before, client_name="C").to_summary()
            self.assertIn("regression", summary)
            self.assertIn("SECURITY.md", summary)
            self.assertIn("no longer verify", summary)

    def test_ci_writes_artefacts_outside_the_estate(self) -> None:
        from attest.ci import run_ci

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root, with_policy=True)
            before_files = {str(p) for p in root.rglob("*") if p.is_file()}
            run_ci(root, client_name="C")
            self.assertEqual(before_files, {str(p) for p in root.rglob("*") if p.is_file()})
