"""Control library for vendor-security attestations.

WHY: Paolo signs vendor-security questionnaire attestations for 10-60 person
UK/EU software houses with no CISO. The differentiator is that every answer is
verified against the client's *actual* estate - repo, CI/CD, IAM config, infra -
not generated plausibly. This module is the domain half: control families, our
canonical wording, and the evidence patterns the harvester looks for. The
harvester half lives in ``attest.evidence``.

INTELLECTUAL PROPERTY DECISION (read before copying anything in)
---------------------------------------------------------------
CAIQ (v4/v4.1) and SIG Lite are proprietary Shared Assessments / Cloud Security
Alliance products and their question text is licensed. LTAPP and BSI C5 are
likewise licensed. We do NOT copy or redistribute their wording and this module
contains none of it. The design is: the customer hands us *their* form and we
answer *their* rows. We own (a) our own control families with our own canonical
question wording and (b) a mapping layer saying which of our controls map to
which row of a given form. ``QUESTION_ALIASES`` holds short generic industry
fragments ("multi-factor authentication", "audit log"). They are *match keys*
for locating the customer's row, not reproductions of anyone's question bank:
they are the vocabulary of the trade, and the licensed forms are the customer's
to supply.

BEHAVIOUR THE LIBRARY IS BUILT AROUND
--------------------------------------
A buyer-side security reviewer rarely reads an answer; they check it. Three
findings from the research drove the design. (1) Buyers punish a bare "no" -
the guidance is explicit: never answer "we do not have this"; explain what
exists, what is planned, or what compensating control applies. Hence
``not_evidenced_marker`` and ``planned_marker`` are fields on every control.
(2) Reuse is the customer's own bottleneck - teams report reusing ~60% of a
previous questionnaire - so control ids are stable and ``DISQUALIFYING`` is a
small fixed set: a triage map, not the answer key. (3) Technical claims are
checkable, process claims are not, so evidence patterns are biased towards
artefacts a harvester can actually observe.

MARKERS align with ``attest.evidence``: ``NOT_EVIDENCED`` is the same string the
evidence store uses, so a control and its evidence agree without a lookup.

SOURCES (read while building this; all consulted 2026-10-27)
--------------------------------------------------------------
- https://cloudsecurityalliance.org/artifacts/introductory-guidance-to-ccm
- https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1
- https://csf.tools/reference/cloud-controls-matrix/v4-0/
- https://vendict.com/glossary/what-is-caiq
- https://safe.security/resources/templates/caiq-style-cloud-security-questionnaire/
- https://www.dataguard.com/iso-27001/annex-a/
- https://www.vanta.com/resources/categories-of-iso-27001-controls
- https://www.nist.gov/cyberframework
- https://www.cobalt.io/blog/how-to-survive-a-vendor-security-questionnaire
- https://www.blueicon-it.com/services/vendor-security-assessments
- https://www.sagedpw.at/wp-content/uploads/pdf/vendor-assessment-checkliste.pdf
- https://www.drummondgroup.com/blog/six-questions-to-ask-a-penetration-testing-vendor/
- https://owasp.org/www-project-top-ten/
- https://www.cyberessentials.com/

EVIDENCE PATTERN CONVENTION (for the harvester)
------------------------------------------------
Each pattern is a lowercase matcher. A pattern containing ``*`` is a path glob
matched against the repo-relative path; every other pattern is a
case-insensitive substring matched against the path first, then the decoded
text content of candidate files. Patterns are intentionally over-inclusive: a
false positive costs a human five seconds, a false negative costs the client
an answer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

__all__ = [
    "CONTROL_BY_ID",
    "CONTROL_FAMILIES",
    "DISQUALIFYING",
    "QUESTION_ALIASES",
    "Control",
    "ControlFamily",
    "UnknownControlError",
    "family_of",
    "lookup",
    "match_controls",
    "normalize_question",
]

NOT_EVIDENCED: Final[str] = "NOT EVIDENCED"
PLANNED_BY: Final[str] = "PLANNED BY <date>"

_NORMALIZE_RE: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9]+")


class UnknownControlError(KeyError):
    """Raised when a control id is not in the library.

    A KeyError because callers use it as a membership test, but with a message
    naming the unknown id: the realistic failure is a typo in a mapping row,
    which would otherwise surface three call layers away.
    """


@dataclass(frozen=True, slots=True)
class Control:
    """One answerable control, and the evidence that would back it.

    ``disqualifying`` marks the controls where a wrong or missing answer gets a
    small shop excluded from an enterprise vendor review, as opposed to
    controls that merely lower the score. It is the triage map.
    """

    id: str
    family_id: str
    question: str
    evidence_patterns: tuple[str, ...]
    disqualifying: bool
    answer_when_evidenced: str
    not_evidenced_marker: str = NOT_EVIDENCED
    planned_marker: str = PLANNED_BY


@dataclass(frozen=True, slots=True)
class ControlFamily:
    """A group of controls a reviewer thinks about as one area.

    ``why_it_matters`` is in the buyer's voice: it is the sentence Paolo would
    say out loud when a client asks why this row matters.
    """

    id: str
    title: str
    why_it_matters: str
    controls: tuple[Control, ...]


def _c(
    control_id: str,
    family_id: str,
    question: str,
    patterns: tuple[str, ...],
    disqualifying: bool,
    answer: str,
) -> Control:
    """Build a Control without repeating the two marker defaults at every call."""
    return Control(control_id, family_id, question, patterns, disqualifying, answer)


def _f(family_id: str, title: str, why: str, *controls: Control) -> ControlFamily:
    """Build a ControlFamily from its controls."""
    return ControlFamily(family_id, title, why, controls)


CONTROL_FAMILIES: Final[tuple[ControlFamily, ...]] = (
    _f("IAM", "Identity and access management",
       "Reviewers ask who can reach production and what happens when someone leaves.",
       _c("IAM.MFA.WORKFORCE", "IAM",
          "Is MFA enforced for all workforce accounts that can reach production or data?",
          ("*.tf", "okta", "auth0", "totp", "webauthn"), True,
          "MFA is enforced for all workforce accounts with production or data access."),
       _c("IAM.MFA.PRIVILEGED", "IAM",
          "Is MFA enforced specifically for administrative and break-glass accounts?",
          ("iam_policy", "admin", "privilege", "break-glass"), True,
          "MFA is enforced for all administrative and break-glass accounts."),
       _c("IAM.ACCOUNT.UNIQUE", "IAM",
          "Does every workforce member use an individually attributable account?",
          ("sso", "oauth", "oidc", "saml", "unique user"), True,
          "Every workforce member uses an individually attributable account."),
       _c("IAM.OFFBOARDING", "IAM",
          "Is there a documented process that revokes access on the leaver's last day?",
          ("offboard", "deprovision", "joiner", "leaver", "hris"), True,
          "Access is revoked by a documented joiner-mover-leaver process."),
       _c("IAM.ACCESS.REVIEW", "IAM",
          "Are access rights reviewed on a defined cycle, with orphaned accounts removed?",
          ("access review", "entitlement", "orphan", "quarterly review"), False,
          "Access rights are reviewed on a cycle and orphaned accounts removed."),
       ),
    _f("CEK", "Encryption and key management",
       "Reviewers want to know customer data is unreadable to anyone who steals it.",
       _c("CEK.ATREST", "CEK",
          "Is customer data encrypted at rest wherever it is stored?",
          ("aes", "gcm", "encrypted", "encryption at rest", "sse", "kms"), False,
          "Customer data is encrypted at rest in every store that holds it."),
       _c("CEK.INTRANSIT", "CEK",
          "Is all data in transit protected with current TLS?",
          ("tls", "ssl", "https", "hsts", "min_version"), True,
          "All data in transit is protected with current TLS."),
       _c("CEK.SECRETS.MGMT", "CEK",
          "Are API keys and secrets held in a managed secret store, not in source code?",
          ("secretmanager", "vault", "keyvault", "*.pem", ".env"), True,
          "Secrets and API keys are held in a managed secret store, not in source."),
       ),
    _f("DSP", "Data security and privacy lifecycle",
       "Reviewers check data is kept only as long as promised and deleted when asked.",
       _c("DSP.RETENTION", "DSP",
          "Is a retention period defined for each category of customer data?",
          ("retention", "ttl", "delete_after", "purge", "lifecycle"), True,
          "Each category of customer data has a defined retention period."),
       _c("DSP.DELETION", "DSP",
          "Can customer data be deleted on request within a stated timeframe?",
          ("erase", "erasure", "right to be forgotten", "dsar"), True,
          "Customer data is deleted on request within the stated timeframe."),
       _c("DSP.SUBPROCESSORS", "DSP",
          "Is the list of subprocessors and cloud providers handling data current?",
          ("subprocessor", "processor list", "third party list"), False,
          "The list of subprocessors handling customer data is current."),
       ),
    _f("BAK", "Backup and restore",
       "A backup never restored is an assumption, and reviewers assume it is wrong.",
       _c("BAK.POLICY", "BAK",
          "Is there a documented backup policy covering what, how often and for how long?",
          ("backup", "snapshot", "schedule", "rpo"), False,
          "A documented backup policy covers scope, frequency and retention."),
       _c("BAK.RESTORE.TEST", "BAK",
          "Are restores tested on a defined schedule, with the results recorded?",
          ("restore", "drill", "recover test", "backup_test"), True,
          "Restores are tested on a schedule and the results are recorded."),
       ),
    _f("SEF", "Security incident management",
       "Reviewers want to know what happens in the worst week of the company's life.",
       _c("SEF.PLAN", "SEF",
          "Is there a written incident response plan covering detection and recovery?",
          ("incident response", "ir_plan", "runbook", "playbook", "oncall"), True,
          "A written incident response plan covers detection through recovery."),
       _c("SEF.NOTIFICATION", "SEF",
          "Is there a committed timeline for notifying affected customers of an incident?",
          ("notification", "breach", "72 hour", "incident notice"), True,
          "A committed timeline exists for notifying affected customers."),
       _c("SEF.CONTACTS", "SEF",
          "Are security incident contacts and an escalation path published?",
          ("security@", "abuse@", "security contact", "escalation"), False,
          "Security incident contacts and an escalation path are published."),
       ),
    _f("TVM", "Threat and vulnerability management",
       "Reviewers want proof that known-bad dependencies are found before attackers find them.",
       _c("TVM.DEP.SCAN", "TVM",
          "Is dependency scanning run in CI, failing the build on critical findings?",
          ("npm audit", "pip-audit", "snyk", "trivy", "dependabot", "osv"), True,
          "Dependency scanning runs in CI and critical findings fail the build."),
       _c("TVM.PATCH.SLA", "TVM",
          "Is there a defined remediation timeframe by severity for security patches?",
          ("sla", "patch", "remediation", "severity"), False,
          "A remediation timeframe by severity exists for security patches."),
       _c("TVM.PENTEST", "TVM",
          "Has an independent penetration test been carried out in the last 12 months?",
          ("pen test", "penetration test", "pentest", "bugcrowd"), True,
          "An independent penetration test was done in the last 12 months."),
       ),
    _f("LOG", "Logging and monitoring",
       "Without logs there is no answer to 'who did what', and reviewers ask that first.",
       _c("LOG.ADMIN", "LOG",
          "Are administrative and security-relevant events recorded?",
          ("audit_log", "audit log", "logger", "structured log", "eventlog"), True,
          "Administrative and security-relevant events are recorded."),
       _c("LOG.RETENTION", "LOG",
          "Are logs retained long enough to reconstruct an incident found late?",
          ("retention", "log_retention", "index retention", "archive"), False,
          "Logs are retained long enough to reconstruct a late-found incident."),
       _c("LOG.ALERTING", "LOG",
          "Is there real-time alerting on security-relevant events?",
          ("alert", "alerting", "sentry", "datadog", "pagerduty"), False,
          "Real-time alerting on security-relevant events is in place."),
       ),
    _f("AIS", "Application security and secure development",
       "Reviewers want to know the code was written on purpose, not shipped and patched later.",
       _c("AIS.SDLC", "AIS",
          "Is security review part of the defined development lifecycle?",
          ("sdlc", "security review", "threat model", "design review"), False,
          "Security review is part of the defined development lifecycle."),
       _c("AIS.CODE.REVIEW", "AIS",
          "Is every change to production code approved by someone other than the author?",
          ("code review", "pull request", "protected branch", "reviewer"), True,
          "Every production change is approved by someone other than its author."),
       _c("AIS.SECRETS.INREPO", "AIS",
          "Is scanning in place to prevent secrets being committed to source control?",
          ("gitleaks", "trufflehog", "detect-secrets", "secret scanning"), True,
          "Automated secret scanning prevents credentials entering source control."),
       ),
    _f("CCC", "Change control and configuration management",
       "Reviewers want to know that what runs in production is what was approved.",
       _c("CCC.APPROVAL", "CCC",
          "Are changes to production reviewed and approved before they are applied?",
          ("change approval", "change request", "cab", "approval"), False,
          "Production changes are reviewed and approved before being applied."),
       _c("CCC.PIPELINE", "CCC",
          "Is the build and deployment pipeline protected from unauthorised modification?",
          ("workflow", "github actions", "ci/cd", "pipeline", "oidc"), False,
          "The build and deployment pipeline is protected from modification."),
       ),
    _f("SOD", "Segregation of duties",
       "One person approving their own deploy is the pattern reviewers look for without a CISO.",
       _c("SOD.DEPLOY.APPROVE", "SOD",
          "Is the person who deploys prevented from approving the change?",
          ("segregation", "sod", "four eyes", "maker-checker", "dual control"), True,
          "The person who deploys cannot approve the change."),
       ),
    _f("STA", "Third-party and supply chain risk",
       "Your buyer asks about your suppliers, so your suppliers answer for you.",
       _c("STA.SUBPROCESSOR.LIST", "STA",
          "Is there a published, maintained list of third parties processing customer data?",
          ("subprocessor", "processor list", "third party list"), False,
          "A published list of third parties processing customer data exists."),
       ),
    _f("HRS", "Personnel security",
       "Reviewers check who can be trusted with customer data before they check what you built.",
       _c("HRS.BACKGROUND", "HRS",
          "Are background checks performed for staff in roles with access to sensitive data?",
          ("background check", "dbs", "vetting", "screening"), False,
          "Background checks are performed for staff with sensitive access."),
       _c("HRS.CONFIDENTIALITY", "HRS",
          "Do all staff with access to customer data sign a confidentiality agreement?",
          ("nda", "confidentiality", "non-disclosure"), False,
          "Staff with customer data access sign a confidentiality agreement."),
       ),
    _f("GRC", "Governance, risk and compliance",
       "A published policy is the cheapest evidence a small shop can produce, and the easiest.",
       _c("GRC.POLICY", "GRC",
          "Is there a published security policy describing how customer data is protected?",
          ("security policy", "trust center", "trust centre", "security.md"), True,
          "A published security policy describes how customer data is protected."),
       _c("GRC.CERTIFICATIONS", "GRC",
          "Are the security certifications the buyer asks for held and in date?",
          ("iso 27001", "iso27001", "soc 2", "soc2", "cyber essentials"), True,
          "The security certifications the buyer asks for are held and in date."),
       ),
    _f("BCR", "Business continuity and resilience",
       "Reviewers ask what the service looks like when one region or one provider is down.",
       _c("BCR.PLAN", "BCR",
          "Is there a business continuity and disaster recovery plan for the service?",
          ("bcp", "drp", "disaster recovery", "continuity plan"), False,
          "A business continuity and disaster recovery plan covers the service."),
       _c("BCR.DR.TEST", "BCR",
          "Has the disaster recovery plan been tested in the last 12 months?",
          ("failover test", "drill", "restore drill", "chaos"), False,
          "The disaster recovery plan was tested in the last 12 months."),
       ),
    _f("PHY", "Physical security",
       "Small shops are mostly N/A here, and saying so accurately beats inventing an answer.",
       _c("PHY.ACCESS", "PHY",
          "Is access to offices and any on-site systems controlled and logged?",
          ("badge", "visitor", "access control", "reception"), False,
          "Access to offices and on-site systems is controlled and logged."),
       ),
    _f("TRN", "Security awareness and training",
       "Reviewers want evidence that people, not just systems, are part of the control set.",
       _c("TRN.SECURITY.AWARENESS", "TRN",
          "Do all staff complete security awareness training on a defined cycle?",
          ("security awareness", "training", "learning", "course"), False,
          "All staff complete security awareness training on a defined cycle."),
       ),
    _f("VDP", "Vulnerability disclosure",
       "A reporting channel is the cheapest way to show outsiders are not the only ones looking.",
       _c("VDP.POLICY", "VDP",
          "Is there a published vulnerability disclosure policy with a reporting channel?",
          ("vulnerability disclosure", "responsible disclosure", "security.txt"), False,
          "A published vulnerability disclosure policy exists with a reporting channel."),
       _c("VDP.SLA", "VDP",
          "Is there a committed timeframe for fixing reported vulnerabilities?",
          ("sla", "acknowledg", "triage within", "remediation timeframe"), False,
          "A committed timeframe exists for fixing reported vulnerabilities."),
       ),
    _f("AUD", "Audit and assurance",
       "The buyer is auditing you; bring the artefacts they are going to ask for.",
       _c("AUD.INDEPENDENT.TEST", "AUD",
          "Has the service been independently tested or audited in the last 12 months?",
          ("pen test", "penetration test", "iso 27001", "soc 2", "audit report"), True,
          "The service was independently tested or audited in the last 12 months."),
       _c("AUD.EVIDENCE.PACK", "AUD",
          "Is there an assembled evidence pack a reviewer can inspect directly?",
          ("evidence pack", "trust center", "compliance report"), False,
          "An assembled evidence pack is available for a reviewer to inspect."),
       ),
)

CONTROL_BY_ID: Final[dict[str, Control]] = {
    control.id: control
    for family in CONTROL_FAMILIES
    for control in family.controls
}

# The triage map: fail one of these and you are excluded, not merely
# down-scored. Deliberately small - a triage list that is the whole library is
# not a triage list.
DISQUALIFYING: Final[tuple[str, ...]] = (
    "IAM.MFA.WORKFORCE",
    "IAM.MFA.PRIVILEGED",
    "IAM.ACCOUNT.UNIQUE",
    "IAM.OFFBOARDING",
    "CEK.INTRANSIT",
    "CEK.SECRETS.MGMT",
    "DSP.RETENTION",
    "DSP.DELETION",
    "BAK.RESTORE.TEST",
    "SEF.PLAN",
    "SEF.NOTIFICATION",
    "TVM.DEP.SCAN",
    "TVM.PENTEST",
    "LOG.ADMIN",
    "AIS.CODE.REVIEW",
    "AIS.SECRETS.INREPO",
    "SOD.DEPLOY.APPROVE",
    "GRC.POLICY",
    "GRC.CERTIFICATIONS",
    "AUD.INDEPENDENT.TEST",
)

# Match keys, not reproductions: short generic fragments of trade vocabulary
# used to locate the customer's row for a given control. Keys are normalised at
# import, so "multi-factor authentication" and "multi factor authentication"
# both reach the same control.
_ALIAS_ROWS: Final[tuple[tuple[str, str], ...]] = (
    ("multi-factor authentication", "IAM.MFA.WORKFORCE"),
    ("two-factor", "IAM.MFA.WORKFORCE"),
    ("mfa", "IAM.MFA.WORKFORCE"),
    ("privileged access", "IAM.MFA.PRIVILEGED"),
    ("administrative access", "IAM.MFA.PRIVILEGED"),
    ("unique user id", "IAM.ACCOUNT.UNIQUE"),
    ("shared account", "IAM.ACCOUNT.UNIQUE"),
    ("offboarding", "IAM.OFFBOARDING"),
    ("joiner mover leaver", "IAM.OFFBOARDING"),
    ("last day of employment", "IAM.OFFBOARDING"),
    ("removing access", "IAM.OFFBOARDING"),
    ("revoking access", "IAM.OFFBOARDING"),
    ("access review", "IAM.ACCESS.REVIEW"),
    ("encryption at rest", "CEK.ATREST"),
    ("encrypted at rest", "CEK.ATREST"),
    ("encrypt customer data", "CEK.ATREST"),
    ("encryption in transit", "CEK.INTRANSIT"),
    ("tls", "CEK.INTRANSIT"),
    ("secret management", "CEK.SECRETS.MGMT"),
    ("secret store", "CEK.SECRETS.MGMT"),
    ("secrets managed", "CEK.SECRETS.MGMT"),
    ("hardcoded credentials", "CEK.SECRETS.MGMT"),
    ("data retention", "DSP.RETENTION"),
    ("retention period", "DSP.RETENTION"),
    ("right to erasure", "DSP.DELETION"),
    ("deletion of data", "DSP.DELETION"),
    ("sub-processor", "DSP.SUBPROCESSORS"),
    ("subprocessor", "DSP.SUBPROCESSORS"),
    ("third party service provider", "DSP.SUBPROCESSORS"),
    ("backup", "BAK.POLICY"),
    ("backup policy", "BAK.POLICY"),
    ("backups are scheduled", "BAK.POLICY"),
    ("backups are scheduled", "BAK.POLICY"),
    ("backups are tested", "BAK.RESTORE.TEST"),
    ("tested on a regular schedule", "BAK.RESTORE.TEST"),
    ("restoration", "BAK.RESTORE.TEST"),
    ("restore test", "BAK.RESTORE.TEST"),
    ("test restoration", "BAK.RESTORE.TEST"),
    ("incident response", "SEF.PLAN"),
    ("incident management", "SEF.PLAN"),
    ("breach notification", "SEF.NOTIFICATION"),
    ("security contact", "SEF.CONTACTS"),
    ("vulnerability scanning", "TVM.DEP.SCAN"),
    ("dependency scanning", "TVM.DEP.SCAN"),
    ("patch management", "TVM.PATCH.SLA"),
    ("penetration test", "TVM.PENTEST"),
    ("audit logging", "LOG.ADMIN"),
    ("logging and monitoring", "LOG.ADMIN"),
    ("log retention", "LOG.RETENTION"),
    ("retain audit logs", "LOG.RETENTION"),
    ("secure development lifecycle", "AIS.SDLC"),
    ("code review", "AIS.CODE.REVIEW"),
    ("change management", "CCC.APPROVAL"),
    ("segregation of duties", "SOD.DEPLOY.APPROVE"),
    ("access control policy", "GRC.POLICY"),
    ("security policy", "GRC.POLICY"),
    ("certifications", "GRC.CERTIFICATIONS"),
    ("business continuity", "BCR.PLAN"),
    ("disaster recovery", "BCR.PLAN"),
    ("physical security", "PHY.ACCESS"),
    ("security awareness training", "TRN.SECURITY.AWARENESS"),
    ("vulnerability disclosure", "VDP.POLICY"),
)

QUESTION_ALIASES: Final[dict[str, str]] = {
    _NORMALIZE_RE.sub(" ", alias.lower()).strip(): control_id
    for alias, control_id in _ALIAS_ROWS
}


def normalize_question(text: str) -> str:
    """Lower-case and strip punctuation so a pasted form row can be matched.

    Rows arrive as "Is MFA enforced for all users? (Yes/No)" or "Multi-Factor
    Authentication - describe your approach". Matching on raw text is
    hopeless; matching on normalised text with short aliases works because the
    aliases are ordinary vocabulary.
    """
    return _NORMALIZE_RE.sub(" ", text.lower()).strip()


def lookup(control_id: str) -> Control:
    """Return the control with this id, or raise a named error.

    The error names the id because the realistic failure is a typo in a mapping
    row, and a bare KeyError would be found three call layers away.
    """
    try:
        return CONTROL_BY_ID[control_id]
    except KeyError:
        raise UnknownControlError(
            f"unknown control id {control_id!r}; "
            f"the library holds {len(CONTROL_BY_ID)} controls"
        ) from None


def family_of(control_id: str) -> str:
    """Return the family id that owns this control."""
    return lookup(control_id).family_id


def match_controls(question: str) -> tuple[str, ...]:
    """Return the control ids whose alias appears in this question row.

    More than one can match: a licensed form routinely folds two of our
    controls into a single row, and the renderer needs to know that so it can
    answer partially rather than silently picking a winner.
    """
    normalized = normalize_question(question)
    if not normalized:
        return ()
    hits: list[str] = []
    for alias, control_id in QUESTION_ALIASES.items():
        if alias in normalized and control_id not in hits:
            hits.append(control_id)
    return tuple(hits)
