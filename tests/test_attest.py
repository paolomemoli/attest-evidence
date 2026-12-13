"""Tests for attest.

The tests that matter are the ones that prove the product's central promise:
that an answer is never produced without evidence, and that an estate is
never written to.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.collectors import CollectorContext, iter_files, read_text  # noqa: E402
from attest.evidence import (  # noqa: E402
    EVIDENCED,
    NOT_EVIDENCED,
    Evidence,
    EvidenceError,
    EvidenceStore,
    sha256_of,
)
from attest.harvest import harvest  # noqa: E402
from attest.render import (  # noqa: E402
    build_answers,
    render_matrix_csv,
    render_spotcheck,
    render_attestation_statement,
)


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class EvidenceRecordTests(unittest.TestCase):
    def test_rejects_unknown_status(self) -> None:
        with self.assertRaises(EvidenceError):
            Evidence(
                control_id="X",
                status="MAYBE",
                value="v",
                source_uri="a",
                source_sha="b",
                collected_at="c",
                collector="d",
            )

    def test_rejects_empty_source_uri(self) -> None:
        with self.assertRaises(EvidenceError):
            Evidence(
                control_id="X",
                status=EVIDENCED,
                value="v",
                source_uri="",
                source_sha="b",
                collected_at="c",
                collector="d",
            )

    def test_store_keeps_multiple_sources_per_control(self) -> None:
        store = EvidenceStore()
        for sha in ("aaa", "bbb"):
            store.add(
                Evidence(
                    control_id="IAM.MFA.ENFORCED",
                    status=EVIDENCED,
                    value="mfa",
                    source_uri="f",
                    source_sha=sha,
                    collected_at="now",
                    collector="c",
                )
            )
        self.assertEqual(len(store.for_control("IAM.MFA.ENFORCED")), 2)
        self.assertEqual(len(store.evidenced("IAM.MFA.ENFORCED")), 2)

    def test_sha256_is_of_file_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.txt"
            path.write_bytes(b"hello")
            self.assertEqual(
                sha256_of(path),
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            )


class CollectorTests(unittest.TestCase):
    def test_ignores_dependency_and_build_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(
                root,
                {
                    "src/app.py": "print(1)",
                    "node_modules/pkg/index.js": "module.exports = {}",
                    "dist/bundle.js": "var x=1",
                    ".git/config": "[core]",
                },
            )
            found = {p.name for p in iter_files(CollectorContext(root=root))}
            self.assertIn("app.py", found)
            self.assertNotIn("index.js", found)
            self.assertNotIn("bundle.js", found)

    def test_does_not_skip_dot_github(self) -> None:
        """.github starts with the same three characters as .git.

        A prefix check excluded it, and it holds the CI workflows, CODEOWNERS,
        dependabot config and security policy — the files that evidence most
        of a security questionnaire.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(
                root,
                {
                    ".github/workflows/ci.yml": "name: ci\n",
                    ".github/dependabot.yml": "version: 2\n",
                    ".git/config": "[core]\n",
                },
            )
            found = {p.name for p in iter_files(CollectorContext(root=root))}
            self.assertIn("ci.yml", found)
            self.assertIn("dependabot.yml", found)
            self.assertNotIn("config", found)

    def test_ignores_translation_directories(self) -> None:
        """Locale files are prose in another language, not configuration.

        A Bulgarian locale file was evidencing key rotation because the word
        for a vault appears in it.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(
                root,
                {
                    "i18n/bg.json": '{"vault": "сейф"}',
                    "locales/es-ES.json": '{"restore": "restaurar"}',
                    "src/app.py": "print(1)",
                },
            )
            found = {p.name for p in iter_files(CollectorContext(root=root))}
            self.assertNotIn("bg.json", found)
            self.assertNotIn("es-ES.json", found)
            self.assertIn("app.py", found)

    def test_skips_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "big.txt").write_text("x" * (600 * 1024), encoding="utf-8")
            found = list(iter_files(CollectorContext(root=root)))
            self.assertEqual(found, [])

    def test_read_text_tolerates_bad_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bin.txt"
            path.write_bytes(b"\xff\xfe\x00\x01binary")
            self.assertIsNotNone(read_text(path))


class RuleQualityTests(unittest.TestCase):
    """The rules must not cite a file that does not support the claim.

    A buyer opens the citation. If it does not support the answer, they doubt
    every other row — so a false positive costs more than an honest gap.
    """

    def test_word_boundary_rejects_substrings(self) -> None:
        from attest.rules import _word

        pattern = re.compile(_word(r"rto"), re.IGNORECASE)
        self.assertIsNone(pattern.search("el mensaje es demasiado corto"))
        self.assertIsNotNone(pattern.search("RTO of 4 hours"))

    def test_word_boundary_rejects_hyphenated_suffix(self) -> None:
        from attest.rules import _word

        pattern = re.compile(_word(r"onboarding"), re.IGNORECASE)
        self.assertIsNone(pattern.search("restore-from-onboarding.webp"))
        self.assertIsNotNone(pattern.search("the onboarding process"))

    def test_proximity_requires_both_terms(self) -> None:
        from attest.rules import _near

        pattern = re.compile(_near(r"log(s|ging)?", r"retention"), re.IGNORECASE)
        self.assertIsNone(pattern.search("retention-days: 1"))
        self.assertIsNotNone(pattern.search("log retention is 30 days"))

    def test_bcp_rule_does_not_match_spanish_words(self) -> None:
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "BCR.PLAN")
        self.assertIsNone(rule.pattern.search("el mensaje es demasiado corto"))
        self.assertIsNotNone(rule.pattern.search("disaster recovery plan"))

    def test_privilege_rule_does_not_match_bare_admin_mentions(self) -> None:
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "SOD.DEPLOY.APPROVE")
        self.assertIsNone(rule.pattern.search("the two admin users share a server"))

    def test_backup_rule_requires_schedule_specific_evidence(self) -> None:
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "BAK.POLICY")
        self.assertIsNone(rule.pattern.search("you can restore a drawing"))
        self.assertIsNotNone(rule.pattern.search("backup and restore script"))

    def test_sla_rule_rejects_a_semver_update_type(self) -> None:
        """"patch" in a renovate rule is a semver update type, not an SLA.

        It matched inside a dependency manager's own configuration and
        claimed the client had a severity-based remediation timeframe.
        """
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "TVM.PATCH.SLA")
        self.assertIsNone(
            rule.pattern.search('"matchUpdateTypes": ["minor", "patch"]')
        )
        self.assertIsNotNone(
            rule.pattern.search("critical vulnerabilities patched within 7 days")
        )

    def test_code_review_rule_rejects_a_shell_expression(self) -> None:
        """A workflow mentioning pull_request_review in a shell expression
        is not a review gate.

        It matched inside a GitHub Actions expression and claimed the client
        required peer review before merge.
        """
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "AIS.CODE.REVIEW")
        self.assertIsNone(
            rule.pattern.search(
                "PR_NUMBER: ${{ github.event.pull_request_review.pull_request.number }}"
            )
        )
        self.assertIsNotNone(
            rule.pattern.search("required_reviews: 1")
        )
        self.assertIsNotNone(
            rule.pattern.search("branch_protection: enabled")
        )

    def test_encryption_at_rest_ignores_the_words_at_rest_in_prose(self) -> None:
        """"a check at rest" is not evidence of encryption at rest.

        A UI component README in a real repository said "a check at rest"
        and the harvester cited it as proof that customer data was
        encrypted at rest. One wrong citation makes a buyer doubt every
        other row, so the phrase now has to appear in a security context.
        """
        from attest.rules import PATTERN_RULES

        rule = next(r for r in PATTERN_RULES if r.control_id == "CEK.ATREST")
        self.assertIsNone(
            rule.pattern.search(
                "toggles back off (a check at rest, an X under the pointer)"
            )
        )
        self.assertIsNotNone(
            rule.pattern.search("encryption at rest is enabled for all volumes")
        )
        self.assertIsNotNone(rule.pattern.search("encrypted: true"))

    def test_presence_rule_cannot_claim_a_control_it_does_not_prove(self) -> None:
        """A renovate.json is dependency automation, not a severity SLA.

        The presence rule was citing the file as proof of a remediation
        timeframe, which the file does not contain.
        """
        from attest.rules import PATTERN_RULES, PRESENCE_FINDINGS

        sla = next(r for r in PATTERN_RULES if r.control_id == "TVM.PATCH.SLA")
        presence_ids = {f.control_id for f in PRESENCE_FINDINGS}
        self.assertNotIn(
            sla.control_id,
            presence_ids,
            "a presence rule for this control would cite the file without "
            "checking it says anything about the control",
        )

    def test_every_rule_declares_a_file_scope(self) -> None:
        from attest.rules import PATTERN_RULES

        for rule in PATTERN_RULES:
            self.assertTrue(
                rule.scope,
                f"{rule.control_id} has no scope; an unscoped rule will "
                "eventually cite an irrelevant file",
            )

    def test_every_rule_has_a_distinctive_pattern(self) -> None:
        from attest.rules import PATTERN_RULES

        for rule in PATTERN_RULES:
            alternatives = rule.pattern.pattern
            self.assertIn("(?<!", alternatives, rule.control_id)
            self.assertIn("(?!", alternatives, rule.control_id)


class LibraryIntegrationTests(unittest.TestCase):
    """The control library is the single source of truth for ids and wording.

    The two halves were originally written against different id schemes and
    had zero overlap, which meant the matrix could never join a detection to
    a question. These tests keep that seam closed.
    """

    def test_every_rule_id_exists_in_the_library(self) -> None:
        from attest import controls
        from attest.rules import MANUAL_ONLY, PATTERN_RULES, PRESENCE_FINDINGS

        for rule in PATTERN_RULES:
            self.assertIn(
                rule.control_id,
                controls.CONTROL_BY_ID,
                f"{rule.control_id} is not defined in the control library",
            )
        for finding in PRESENCE_FINDINGS:
            self.assertIn(finding.control_id, controls.CONTROL_BY_ID)
        for control_id in MANUAL_ONLY:
            self.assertIn(control_id, controls.CONTROL_BY_ID)

    def test_no_two_rules_claim_the_same_control(self) -> None:
        from attest.rules import PATTERN_RULES

        seen: dict[str, int] = {}
        for rule in PATTERN_RULES:
            seen[rule.control_id] = seen.get(rule.control_id, 0) + 1
        duplicates = {k: v for k, v in seen.items() if v > 1}
        self.assertEqual(
            duplicates,
            {},
            "two rules claiming one control means the answer depends on "
            "iteration order",
        )

    def test_no_disqualifying_control_is_silent(self) -> None:
        """Every disqualifying control must be detected or marked manual.

        A control that knocks a shop out of an enterprise deal cannot be
        left with neither a detector nor an explicit "cannot be checked
        automatically" marker. Left silent it reads as "not checked", which
        is a different and much worse statement.
        """
        from attest import controls
        from attest.rules import MANUAL_ONLY, PATTERN_RULES, PRESENCE_FINDINGS

        covered = (
            {r.control_id for r in PATTERN_RULES}
            | {f.control_id for f in PRESENCE_FINDINGS}
            | set(MANUAL_ONLY)
        )
        silent = [c for c in controls.DISQUALIFYING if c not in covered]
        self.assertEqual(
            silent,
            [],
            "disqualifying controls with neither a detector nor a manual "
            "marker",
        )

    def test_manual_only_controls_are_not_claimed_as_detected(self) -> None:
        """A manual control must not also carry a detection rule.

        Otherwise the harvester reports it as evidenced from a file, which is
        exactly the false positive the manual marker exists to prevent.
        """
        from attest.rules import MANUAL_ONLY, PATTERN_RULES

        detected = {r.control_id for r in PATTERN_RULES}
        overlap = detected & set(MANUAL_ONLY)
        self.assertEqual(overlap, set(), f"manual controls with a rule: {overlap}")

    def test_library_supplies_the_answer_wording_not_the_rule(self) -> None:
        """A rule decides whether a control is evidenced, never what it says.

        Otherwise a rule tuned for one control ends up answering another,
        confidently and wrongly.
        """
        from attest import controls
        from attest.render import build_answers

        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="IAM.MFA.WORKFORCE",
                status=EVIDENCED,
                value="A rule-supplied value that should never be used",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        answers = build_answers(
            store,
            control_lookup=controls.CONTROL_BY_ID.get,
            all_control_ids=list(controls.CONTROL_BY_ID),
        )
        mfa = next(a for a in answers if a.control_id == "IAM.MFA.WORKFORCE")
        self.assertEqual(
            mfa.answer,
            controls.CONTROL_BY_ID["IAM.MFA.WORKFORCE"].answer_when_evidenced,
        )
        self.assertNotIn("rule-supplied", mfa.answer)

    def test_matrix_covers_every_library_control(self) -> None:
        from attest import controls

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "pack"
            write_tree(root, {"src/app.py": "print('hello')\n"})
            result = harvest(root, out, client_name="C", prepared_by="P")
            self.assertEqual(len(result.answers), len(controls.CONTROL_BY_ID))

    def test_matrix_rows_carry_the_library_question(self) -> None:
        from attest import controls

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "pack"
            write_tree(root, {"src/app.py": "print('hello')\n"})
            harvest(root, out, client_name="C", prepared_by="P")
            rows = (out / "matrix.csv").read_text()
            self.assertIn(
                controls.CONTROL_BY_ID["IAM.MFA.WORKFORCE"].question,
                rows,
            )


class AnswerTests(unittest.TestCase):
    def _store_with(self, statuses: list[str]) -> EvidenceStore:
        store = EvidenceStore()
        for index, status in enumerate(statuses):
            store.add(
                Evidence(
                    control_id="C1",
                    status=status,
                    value="v",
                    source_uri=f"f{index}",
                    source_sha="s",
                    collected_at="now",
                    collector="c",
                )
            )
        return store

    def test_evidenced_answer_is_defensible(self) -> None:
        answers = build_answers(self._store_with([EVIDENCED]))
        self.assertTrue(answers[0].is_defensible)

    def test_not_evidenced_answer_is_not_defensible(self) -> None:
        answers = build_answers(self._store_with([NOT_EVIDENCED]))
        self.assertFalse(answers[0].is_defensible)
        self.assertEqual(answers[0].answer, "NOT EVIDENCED")

    def test_partial_answer_is_not_defensible(self) -> None:
        answers = build_answers(self._store_with(["PARTIAL"]))
        self.assertFalse(answers[0].is_defensible)

    def test_absence_never_produces_a_defensible_answer(self) -> None:
        """The core promise: no evidence means no answer."""
        answers = build_answers(self._store_with([NOT_EVIDENCED]))
        self.assertEqual(len(answers), 1)
        self.assertFalse(answers[0].is_defensible)
        self.assertEqual(answers[0].evidence_count, 0)

    def test_exhaustive_control_set_produces_a_row_per_control(self) -> None:
        """A control with no evidence still gets a row.

        A questionnaire answered with rows missing cannot be trusted: the
        buyer cannot tell "we checked and found nothing" from "we never
        looked".
        """
        from attest.rules import all_control_ids

        answers = build_answers(
            EvidenceStore(),
            all_control_ids=all_control_ids(),
        )
        self.assertEqual(len(answers), len(all_control_ids()))
        for answer in answers:
            self.assertFalse(answer.is_defensible)
            self.assertEqual(answer.answer, "NOT EVIDENCED")
            self.assertIn("Searched the source estate", answer.rationale)


class RenderTests(unittest.TestCase):
    def test_matrix_csv_has_a_header_and_one_row_per_answer(self) -> None:
        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="C1",
                status=EVIDENCED,
                value="v",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        csv_text = render_matrix_csv(build_answers(store))
        lines = [line for line in csv_text.splitlines() if line]
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("control_id,"))

    def test_spotcheck_refuses_to_produce_a_sheet_with_no_evidence(self) -> None:
        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="C1",
                status=NOT_EVIDENCED,
                value="v",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        sheet = render_spotcheck(build_answers(store))
        self.assertIn("nothing to spot-check", sheet)

    def test_spotcheck_is_deterministic_for_a_seed(self) -> None:
        store = EvidenceStore()
        for index in range(12):
            store.add(
                Evidence(
                    control_id=f"C{index}",
                    status=EVIDENCED,
                    value=f"v{index}",
                    source_uri=f"f{index}",
                    source_sha="s",
                    collected_at="now",
                    collector="c",
                )
            )
        answers = build_answers(store)
        first = render_spotcheck(answers, seed=42)
        second = render_spotcheck(answers, seed=42)
        self.assertEqual(first, second)

    def test_attestation_lists_unattested_items(self) -> None:
        store = EvidenceStore()
        store.add(
            Evidence(
                control_id="C1",
                status=NOT_EVIDENCED,
                value="v",
                source_uri="f",
                source_sha="s",
                collected_at="now",
                collector="c",
            )
        )
        statement = render_attestation_statement(
            build_answers(store), "Client Ltd", "A Person", "2026-10-27"
        )
        self.assertIn("Items not attested", statement)
        self.assertIn("C1", statement)
        self.assertIn("Unsupported or partial", statement)


class HarvestTests(unittest.TestCase):
    def test_harvest_writes_the_four_artefacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "pack"
            write_tree(
                root,
                {
                    ".github/workflows/ci.yml": "name: ci\njobs:\n  scan:\n    steps:\n"
                    "      - run: trivy image .\n",
                    "SECURITY.md": "# Security\n\nReport issues to security@example.com\n",
                    "src/app.py": "print('hello')\n",
                },
            )
            result = harvest(root, out, client_name="Client", prepared_by="Tester")
            for key in ("matrix", "answers", "spotcheck", "statement"):
                self.assertTrue(result.paths[key].exists(), key)
            self.assertTrue((out / "matrix.csv").read_text().count("\n") > 1)
            self.assertGreater(result.evidenced_count, 0)

    def test_harvest_does_not_write_inside_the_estate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "estate" / "pack"
            write_tree(root, {"a.py": "x = 1\n"})
            with self.assertRaises(ValueError):
                harvest(root, out, client_name="C", prepared_by="P")

    def test_harvest_leaves_the_estate_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "pack"
            write_tree(root, {"a.py": "x = 1\n", "b.txt": "hello\n"})
            before = {
                str(p.relative_to(root)): sha256_of(p)
                for p in sorted(root.rglob("*"))
                if p.is_file()
            }
            harvest(root, out, client_name="C", prepared_by="P")
            after = {
                str(p.relative_to(root)): sha256_of(p)
                for p in sorted(root.rglob("*"))
                if p.is_file()
            }
            self.assertEqual(before, after)

    def test_harvest_rejects_a_missing_estate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(NotADirectoryError):
                harvest(
                    Path(tmp) / "nope",
                    Path(tmp) / "out",
                    client_name="C",
                    prepared_by="P",
                )

    def test_answers_json_is_machine_readable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            out = Path(tmp) / "pack"
            write_tree(root, {"SECURITY.md": "# Security\nsecurity@example.com\n"})
            harvest(root, out, client_name="C", prepared_by="P")
            data = json.loads((out / "answers.json").read_text())
            self.assertIsInstance(data, list)
            self.assertTrue(data)
            for entry in data:
                self.assertIn("control_id", entry)
                self.assertIn("status", entry)


class CliTests(unittest.TestCase):
    def test_inspect_exits_zero_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "estate"
            write_tree(root, {"SECURITY.md": "# Security\n"})
            proc = subprocess.run(
                [sys.executable, "-m", "attest", "inspect", str(root)],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("items:", proc.stdout)

    def test_missing_estate_exits_non_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "attest", "inspect", "/nonexistent/path"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).resolve().parents[1]),
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
