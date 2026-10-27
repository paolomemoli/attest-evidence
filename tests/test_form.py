"""Tests for the form matcher.

This is the commercial core: the customer hands us THEIR form and we
answer THEIR rows. The worst possible failure is a confidently wrong
answer, because a wrong answer with a source citation attached is a lie
that the buyer's security team will find.

So the tests here are mostly about NOT matching, not about matching.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.form import (  # noqa: E402
    FormRow,
    answer_form,
    is_organisational,
    match_row,
    read_form_csv,
    render_form_csv,
)

# Real customer phrasings, and the control each one is really asking about.
CUSTOMER_ROWS = [
    ("Do you encrypt customer data at rest?", "CEK.ATREST"),
    ("Is customer data encrypted at rest?", "CEK.ATREST"),
    ("How long do you retain audit logs?", "LOG.RETENTION"),
    ("Are audit logs retained for a defined period?", "LOG.RETENTION"),
    ("Are backups tested on a regular schedule?", "BAK.RESTORE.TEST"),
    ("Do you test restoration of backups?", "BAK.RESTORE.TEST"),
    (
        "Is there a process for removing access on the last day of employment?",
        "IAM.OFFBOARDING",
    ),
    ("Do you perform access reviews for user accounts?", "IAM.ACCESS.REVIEW"),
    ("Is data encrypted in transit?", "CEK.INTRANSIT"),
    ("Do you have a vulnerability disclosure policy?", "VDP.POLICY"),
    ("Is multi factor authentication enforced?", "IAM.MFA.WORKFORCE"),
    ("Do you maintain a documented incident response plan?", "SEF.PLAN"),
    ("Are changes to production code approved?", "AIS.CODE.REVIEW"),
    ("Is a disaster recovery plan in place?", "BCR.PLAN"),
]


class MatcherTests(unittest.TestCase):
    def test_customer_phrasings_map_to_the_right_control(self) -> None:
        for question, expected in CUSTOMER_ROWS:
            with self.subTest(question=question):
                match = match_row(FormRow(index=1, question=question))
                self.assertEqual(
                    match.control_id,
                    expected,
                    f"{question!r} matched {match.control_id}, expected {expected}",
                )

    def test_a_generic_word_does_not_match(self) -> None:
        """"Access" appears in half the library.

        A question that only mentions it has not identified a control, and
        picking one arbitrarily is a confidently wrong answer.
        """
        match = match_row(
            FormRow(index=1, question="How do you manage access to the system?")
        )
        self.assertIsNone(match.control_id)
        self.assertEqual(match.method, "ambiguous")

    def test_a_nonsense_question_is_left_unmatched(self) -> None:
        match = match_row(
            FormRow(index=1, question="What is your favourite programming language?")
        )
        self.assertIsNone(match.control_id)

    def test_an_unmatched_row_is_an_honest_gap(self) -> None:
        from attest.evidence import EvidenceStore
        from attest.render import build_answers

        rows = [FormRow(index=1, question="What is your favourite language?")]
        answers = build_answers(EvidenceStore())
        form_answers = answer_form(rows, answers)
        self.assertEqual(form_answers[0].status, "NOT EVIDENCED")
        self.assertIn("does not map", form_answers[0].rationale)

    def test_an_organisational_row_says_why_it_cannot_be_evidenced(self) -> None:
        """Better than a bare gap: tell them what it needs instead."""
        self.assertTrue(is_organisational("Do you provide security awareness training?"))
        self.assertTrue(is_organisational("Do you have a written security policy?"))
        self.assertFalse(is_organisational("Do you encrypt data at rest?"))

    def test_an_organisational_row_gets_a_specific_rationale(self) -> None:
        from attest.evidence import EvidenceStore
        from attest.render import build_answers

        rows = [FormRow(index=1, question="Do you provide security awareness training?")]
        form_answers = answer_form(rows, build_answers(EvidenceStore()))
        self.assertIn("organisational practice", form_answers[0].rationale)

    def test_the_matcher_is_deterministic(self) -> None:
        row = FormRow(index=1, question="Do you encrypt customer data at rest?")
        first = match_row(row).control_id
        for _ in range(5):
            self.assertEqual(match_row(row).control_id, first)


class FormAnsweringTests(unittest.TestCase):
    def _evidence(self):
        from attest.evidence import EVIDENCED, Evidence, EvidenceStore
        from attest.render import build_answers

        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="CEK.ATREST",
                status=EVIDENCED,
                value="Data at rest is encrypted",
                source_uri="infra/main.tf",
                source_sha="abc123",
                collected_at="now",
                collector="content-rules",
            )
        )
        return build_answers(store)

    def test_an_evidenced_row_carries_its_source(self) -> None:
        rows = [FormRow(index=1, question="Do you encrypt customer data at rest?")]
        form_answers = answer_form(rows, self._evidence())
        self.assertEqual(form_answers[0].status, "EVIDENCED")
        self.assertEqual(form_answers[0].source_uri, "infra/main.tf")
        self.assertEqual(form_answers[0].source_sha, "abc123")

    def test_the_rendered_csv_has_one_row_per_question(self) -> None:
        rows = [
            FormRow(index=1, question="Do you encrypt customer data at rest?"),
            FormRow(index=2, question="Do you perform access reviews?"),
        ]
        text = render_form_csv(answer_form(rows, self._evidence()))
        lines = [line for line in text.splitlines() if line]
        self.assertEqual(len(lines), 3)  # header + two questions

    def test_a_customers_form_is_read_from_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "form.csv"
            path.write_text(
                "question,required,section\n"
                "Do you encrypt customer data at rest?,yes,IAM\n"
                "Do you provide security awareness training?,yes,TRN\n",
                encoding="utf-8",
            )
            rows = read_form_csv(path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].question, "Do you encrypt customer data at rest?")
        self.assertEqual(rows[0].section, "IAM")
        self.assertTrue(rows[0].required)

    def test_an_optional_row_is_marked_optional(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "form.csv"
            path.write_text(
                "question,required\nDo you encrypt data at rest?,no\n",
                encoding="utf-8",
            )
            rows = read_form_csv(path)
        self.assertFalse(rows[0].required)

    def test_a_csv_with_no_question_column_yields_no_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "form.csv"
            path.write_text("colour,size\nred,large\n", encoding="utf-8")
            self.assertEqual(read_form_csv(path), [])


if __name__ == "__main__":
    unittest.main()
