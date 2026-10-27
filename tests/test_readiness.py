"""Tests for the readiness review and the prospect finder.

The network is never touched: the prospect finder is given HTML fixtures, and
the readiness review runs against a temporary estate.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.controls import CONTROL_BY_ID, DISQUALIFYING  # noqa: E402
from attest.prospects import (  # noqa: E402
    classify,
    headcount_of,
    parse_contact,
    parse_suppliers,
)
from attest.readiness import assess, readiness_report, review  # noqa: E402

# A trimmed but structurally faithful copy of the register's markup.
SUPPLIER_INDEX_HTML = """
<html><body>
  <div class="supplier-list">
    <div class="app-search-result">
      <h2 class="govuk-heading-s">
        <a class="govuk-link" href="/g-cloud-15/supplier/700001">SMALL SOFTWARE LTD</a>
      </h2>
      <p class="govuk-body">We build a SaaS platform for clinical scheduling.
        Our team of 14 employees ships every week.</p>
    </div>
    <div class="app-search-result">
      <h2 class="govuk-heading-s">
        <a class="govuk-link" href="/g-cloud-15/supplier/700002">BIG SECURITY FIRM PLC</a>
      </h2>
      <p class="govuk-body">Security audit and assurance, ISO 27001 certification
        body. 800 employees.</p>
    </div>
    <div class="app-search-result">
      <h2 class="govuk-heading-s">
        <a class="govuk-link" href="/g-cloud-15/supplier/700003">CERTIFIED VENDOR LTD</a>
      </h2>
      <p class="govuk-body">A software platform for councils. ISO 27001 and
        Cyber Essentials Plus certified. 40 employees.</p>
    </div>
  </div>
</body></html>
"""

SUPPLIER_DETAIL_HTML = """
<html><body>
  <h2 class="govuk-heading-s govuk-!-margin-bottom-1">Contact</h2>
  <p class="govuk-body">
    <span class="govuk-visually-hidden">SMALL SOFTWARE LTD</span>
    Alex Doyle<br />
    <span class="govuk-visually-hidden">Telephone: </span>
    02070992279<br />
    <a
      href="mailto:tenders@smallsoftware.co.uk"
      data-event-category="Email a supplier"
      data-event-label="SMALL SOFTWARE LTD"
    ><span class="govuk-visually-hidden">Email: </span>tenders@smallsoftware.co.uk</a>
  </p>
</body></html>
"""


class ProspectParsingTests(unittest.TestCase):
    def test_parses_suppliers_from_the_real_markup(self) -> None:
        suppliers = parse_suppliers(SUPPLIER_INDEX_HTML)
        self.assertEqual(len(suppliers), 3)
        names = [s[0] for s in suppliers]
        self.assertIn("SMALL SOFTWARE LTD", names)

    def test_extracts_the_description(self) -> None:
        suppliers = parse_suppliers(SUPPLIER_INDEX_HTML)
        small = next(s for s in suppliers if s[0] == "SMALL SOFTWARE LTD")
        self.assertIn("SaaS platform", small[2])

    def test_builds_an_absolute_url(self) -> None:
        suppliers = parse_suppliers(SUPPLIER_INDEX_HTML)
        small = next(s for s in suppliers if s[0] == "SMALL SOFTWARE LTD")
        self.assertTrue(small[1].startswith("https://"))
        self.assertIn("/g-cloud-15/supplier/700001", small[1])

    def test_extracts_headcount(self) -> None:
        self.assertEqual(headcount_of("Our team of 14 employees ships."), 14)
        self.assertEqual(headcount_of("650+ consultants"), 650)
        self.assertIsNone(headcount_of("no size mentioned"))

    def test_classifies_a_small_software_vendor_as_a_target(self) -> None:
        reasons, disqualifiers = classify(
            "SMALL SOFTWARE LTD", "We build a SaaS platform. 14 employees."
        )
        self.assertIn("ships a software product", reasons)
        self.assertEqual(disqualifiers, ())

    def test_disqualifies_a_security_competitor(self) -> None:
        _, disqualifiers = classify(
            "BIG SECURITY FIRM PLC",
            "Security audit and assurance, ISO 27001 certification body. 800 employees.",
        )
        joined = " ".join(disqualifiers)
        self.assertIn("competitor", joined)
        self.assertIn("headcount", joined)

    def test_disqualifies_an_already_certified_vendor(self) -> None:
        _, disqualifiers = classify(
            "CERTIFIED VENDOR LTD",
            "A software platform. ISO 27001 and Cyber Essentials Plus certified.",
        )
        self.assertIn(
            "already advertises a certification — can self-answer",
            disqualifiers,
        )

    def test_parses_the_contact_block(self) -> None:
        name, email, phone = parse_contact(SUPPLIER_DETAIL_HTML)
        self.assertEqual(name, "Alex Doyle")
        self.assertEqual(email, "tenders@smallsoftware.co.uk")
        self.assertEqual(phone, "02070992279")

    def test_missing_contact_is_not_an_error(self) -> None:
        self.assertEqual(parse_contact("<html><body>nothing</body></html>"), ("", "", ""))


class ReadinessTests(unittest.TestCase):
    def _estate(self, root: Path) -> None:
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")

    def test_an_empty_estate_is_not_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            readiness, report = review(root, "Client Ltd")
            self.assertEqual(readiness.verdict, "NOT READY")
            self.assertEqual(readiness.evidenced, 0)
            self.assertEqual(readiness.score, 0)
            self.assertIn("Client Ltd", report)

    def test_blockers_are_the_disqualifying_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            readiness, _ = review(root, "Client Ltd")
            blocker_ids = {g.control_id for g in readiness.blockers}
            self.assertTrue(blocker_ids)
            self.assertTrue(blocker_ids <= set(DISQUALIFYING))

    def test_too_many_blockers_gives_no_time_estimate(self) -> None:
        """A number the seller cannot stand behind is worse than none."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            readiness, report = review(root, "Client Ltd")
            if len(readiness.blockers) >= 5:
                self.assertIsNone(readiness.weeks_to_pass)
                self.assertIn("not estimable", report)

    def test_the_report_never_invents_a_remediation_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            _, report = review(root, "Client Ltd")
            self.assertIn("We did not guess at anything", report)
            self.assertIn("did not write a remediation plan", report)

    def test_the_report_explains_a_gap_is_not_an_accusation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            _, report = review(root, "Client Ltd")
            self.assertIn("not the same as something that is untrue", report)

    def test_review_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            self._estate(root)
            before = {str(p) for p in root.rglob("*") if p.is_file()}
            review(root, "Client Ltd")
            after = {str(p) for p in root.rglob("*") if p.is_file()}
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
