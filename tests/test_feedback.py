"""Tests for the self-improvement loop.

An unattended product's moat has to compound BY MACHINERY, because no
human touches the product. These tests pin the mechanism that does it.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.feedback import (  # noqa: E402
    CONFIRM,
    CORRECT,
    ControlSignal,
    Feedback,
    FeedbackStore,
    render_feedback_report,
    submit,
)


class FeedbackTests(unittest.TestCase):
    def test_an_unknown_kind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Feedback(control_id="A", kind="MAYBE", client="c")

    def test_an_unchallenged_claim_stays_at_full_confidence(self) -> None:
        """Silence is not a complaint.

        With no feedback the signal must be 1.0, because an unchallenged
        claim is the best available answer. It only falls when clients
        contradict the harvester.
        """
        signal = ControlSignal("A", confirmations=0, corrections=0, disputes=0)
        self.assertEqual(signal.confidence, 1.0)
        self.assertFalse(signal.is_suppressed)

    def test_confirmation_raises_confidence(self) -> None:
        store = FeedbackStore()
        submit(store, "A", CONFIRM, "client1")
        submit(store, "A", CONFIRM, "client2")
        self.assertEqual(store.signal("A").confidence, 1.0)
        self.assertEqual(store.signal("A").confirmations, 2)

    def test_corrections_lower_confidence(self) -> None:
        store = FeedbackStore()
        submit(store, "A", CONFIRM, "client1")
        submit(store, "A", CORRECT, "client2")
        self.assertAlmostEqual(store.signal("A").confidence, 0.5)

    def test_a_heavily_contradicted_control_is_suppressed(self) -> None:
        """A rule that keeps being wrong gets withdrawn automatically.

        The harvester must stop asserting it. Paolo sees the suppressed list
        when he next looks, not in the middle of a delivery he is not
        present for.
        """
        store = FeedbackStore()
        submit(store, "A", CORRECT, "client1")
        submit(store, "A", CORRECT, "client2")
        self.assertTrue(store.signal("A").is_suppressed)
        self.assertIn("A", store.suppressed_controls())

    def test_suppression_does_not_silence_a_healthy_control(self) -> None:
        store = FeedbackStore()
        submit(store, "A", CORRECT, "client1")
        submit(store, "B", CONFIRM, "client2")
        submit(store, "B", CONFIRM, "client3")
        self.assertNotIn("B", store.suppressed_controls())

    def test_the_store_round_trips_through_json(self) -> None:
        store = FeedbackStore()
        submit(store, "A", CONFIRM, "client1", note="looks right")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feedback.json"
            store.write(path)
            loaded = FeedbackStore.load(path)
        self.assertEqual(len(loaded.records), 1)
        self.assertEqual(loaded.records[0].control_id, "A")
        self.assertEqual(loaded.records[0].note, "looks right")

    def test_the_report_names_suppressed_controls(self) -> None:
        store = FeedbackStore()
        submit(store, "A", CORRECT, "client1")
        submit(store, "A", CORRECT, "client2")
        report = render_feedback_report(store)
        self.assertIn("SUPPRESSED", report)
        self.assertIn("`A`", report)


class SuppressionTests(unittest.TestCase):
    def test_a_suppressed_control_is_not_reported_as_evidenced(self) -> None:
        """The loop must actually close.

        A suppressed control that still reads EVIDENCED means the feedback
        is collected and ignored, which is worse than not collecting it.
        """
        from attest.evidence import EVIDENCED, Evidence, EvidenceStore
        from attest.render import build_answers

        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="A",
                status=EVIDENCED,
                value="v",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        answers = build_answers(store, suppressed={"A"})
        self.assertFalse(answers[0].is_defensible)
        self.assertIn("contradicted", answers[0].rationale)

    def test_an_unsuppressed_control_is_unaffected(self) -> None:
        from attest.evidence import EVIDENCED, Evidence, EvidenceStore
        from attest.render import build_answers

        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="A",
                status=EVIDENCED,
                value="v",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        answers = build_answers(store, suppressed={"B"})
        self.assertTrue(answers[0].is_defensible)


if __name__ == "__main__":
    unittest.main()
