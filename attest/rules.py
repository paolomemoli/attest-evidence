"""The detection rules: which files prove which controls.

This is the part that gets better with every engagement. A rule that turns out
to produce a false positive is corrected once and never again; a control
nobody has written a rule for yet is a gap. That accumulation is the reason
engagement five costs less than engagement one.

Two disciplines keep the evidence honest, and both were learned the hard way
by running the harvester against real public repositories:

1. **Word boundaries.** A bare `rto` matches *cor*to* in a Spanish locale
   file. A bare `ttl` matches *thrott*les. A bare `change_log` matches
   CHANGE*LOG*.md. Every pattern below is anchored so it can only match the
   thing it names.

2. **File scope.** Some controls can only be evidenced by configuration or
   policy — you cannot prove "backups are scheduled" from a UI component that
   mentions restoring state. Each rule declares which kinds of file may
   evidence it, and the collector picks the most authoritative match within
   that scope.

A citation the buyer opens and finds irrelevant costs more than an honest
gap: it makes them doubt every other row in the matrix.
"""

from __future__ import annotations

import re

from .collectors import (
    AbsenceCollector,
    PatternRule,
    PresenceCollector,
    PresenceFinding,
    RegexCollector,
)

# --- Control ids ------------------------------------------------------------
# Stable ids shared with controls.py. Kept as literals here so this module has
# no import cycle with the domain layer.

IAM = "IAM.MFA.WORKFORCE"
IAM_SSO = "IAM.ACCOUNT.UNIQUE"
ACCESS_REVIEW = "IAM.ACCESS.REVIEW"
PRIVILEGED = "SOD.DEPLOY.APPROVE"

ENC_AT_REST = "CEK.ATREST"
ENC_IN_TRANSIT = "CEK.INTRANSIT"

BACKUP = "BAK.POLICY"
BACKUP_RESTORE = "BAK.RESTORE.TEST"

IR_PLAN = "SEF.PLAN"
IR_TEST = "BCR.DR.TEST"
IR_CONTACT = "SEF.CONTACTS"

VULN_SCAN = "TVM.DEP.SCAN"
DEP_MGMT = "TVM.PATCH.SLA"
SECRETS = "AIS.SECRETS.INREPO"
SAST = "AIS.SDLC"

LOGGING = "LOG.ADMIN"
LOG_RETENTION = "LOG.RETENTION"

SDLC = "AIS.CODE.REVIEW"
CHANGE_MGMT = "CCC.APPROVAL"

DATA_RETENTION = "DSP.RETENTION"
DATA_DELETION = "DSP.DELETION"
ENCRYPTION_KEYS = "CEK.SECRETS.MGMT"

THIRD_PARTY = "STA.SUBPROCESSOR.LIST"
BCP = "BCR.PLAN"
PHYSICAL = "PHY.ACCESS"
TRAINING = "TRN.SECURITY.AWARENESS"
DISCLOSURE = "VDP.POLICY"
HIRING = "HRS.BACKGROUND"
ONBOARDING = "IAM.OFFBOARDING"
IAM_MFA_PRIVILEGED = "IAM.MFA.PRIVILEGED"
SEF_NOTIFICATION = "SEF.NOTIFICATION"
GRC_POLICY = "GRC.POLICY"
GRC_CERTIFICATIONS = "GRC.CERTIFICATIONS"
TVM_PENTEST = "TVM.PENTEST"
AUD_INDEPENDENT_TEST = "AUD.INDEPENDENT.TEST"
OFFBOARDING = "IAM.OFFBOARDING"


# --- File scopes ------------------------------------------------------------
# Only these kinds of file may evidence the control.

CONFIG_SCOPE = (
    "*.yml",
    "*.yaml",
    "*.json",
    "*.toml",
    "*.ini",
    "*.cfg",
    "*.conf",
    "*.tf",
    "*.tfvars",
    "*.sh",
    "*.bash",
    "*.properties",
    "*.xml",
    "*.env",
    "Dockerfile",
    "*.md",
    "*.txt",
)

# Policy and documentation only. An organisational control cannot be proved
# by a source file, and pretending otherwise is how you produce a wrong answer.
POLICY_SCOPE = ("*.md", "*.txt", "*.rst", "*.adoc", "*.pdf", "*.docx")

# CI and pipeline definitions only.
CI_SCOPE = (
    "*.yml",
    "*.yaml",
    "Jenkinsfile",
    "*.groovy",
    "*.json",
    "*.toml",
    "*.sh",
    "*.ps1",
)


def _re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


def _word(*alternatives: str) -> str:
    """Join alternatives into a word-boundary-anchored pattern.

    Anchoring is what stops `rto` matching inside "corto" and `ttl` matching
    inside "throttle". Every alternative is wrapped so it can only match a
    whole word or a whole hyphen/underscore-joined phrase.

    The boundary excludes hyphens and underscores as well as alphanumerics.
    That matters: with a plain alphanumeric boundary, "onboarding" matches
    inside "restore-from-onboarding.webp", and an image filename becomes
    evidence that the client has an onboarding process.
    """
    return r"(?<![A-Za-z0-9_\-])(?:" + "|".join(alternatives) + r")(?![A-Za-z0-9_\-])"


def _near(first: str, second: str, window: int = 60) -> str:
    """Require two concepts to appear close together, in either order.

    A single keyword is not enough to evidence a control that is about a
    relationship between two things. "retention-days" in a CI workflow is a
    cache setting, not a log retention policy; "onboarding" in a backup guide
    is a link, not an access provisioning process. Requiring both terms
    within a short window of each other is what separates the control from
    the coincidence.
    """
    a = _word(first)
    b = _word(second)
    gap = r"[^.\n]{0,%d}" % window
    return f"(?:{a}{gap}{b}|{b}{gap}{a})"


# --- Pattern rules ----------------------------------------------------------

PATTERN_RULES: list[PatternRule] = [
    PatternRule(
        control_id=IAM,
        pattern=_re(
            _word(
                r"mfa",
                r"multi[\-_ ]?factor",
                r"two[\-_ ]?factor",
                r"2fa",
                r"totp",
                r"require[_ ]?mfa",
                r"mfa[_ ]?required",
                r"enforce[_ ]?mfa",
            )
        ),
        value="Multi-factor authentication is enforced for all workforce access",
        note="MFA referenced in configuration or documentation.",
        scope=CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=IAM_SSO,
        pattern=_re(
            _near(
                r"sso|saml|oidc|okta|azure[ _]ad|google[ _]?workspace|onelogin|jumpcloud|single[ _]?sign[ _]?on",
                r"individually[ _\-]?attributable|individual[ _\-]?account|named[ _\-]?account|per[ _\-]?user[ _\-]?account|unique[ _\-]?account|shared[ _\-]?account|no[ _\-]?shared",
                window=70,
            )
        ),
        value="Every workforce member uses an individually attributable account",
        note="Centralised identity and per-user accounts found together.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=ENC_AT_REST,
        pattern=_re(
            _word(
                r"encrypted[\s:=]*(true|yes|1)",
                r"encryption[\s:=]*(aes|kms|smb|sse)",
                r"server[ _]side[ _]?encryption",
                r"kms[ _]?key",
                r"storage[ _]?encrypted",
                r"encrypt[\s:=]*true",
                r"cipher",
            )
            # "at rest" only means encryption in a security context. On its own
            # it matches prose — a UI component README said "a check at rest"
            # and it was cited as proof that customer data was encrypted at
            # rest. The phrase now has to appear next to something that
            # makes it about storage rather than about a resting state.
            + "|"
            + _near(
                r"at[ _\-]?rest",
                r"encrypt(ion|ed|ing|s)?|storage|stored|data|database|disk|volume|bucket|file",
                window=40,
            )
        ),
        value="Data at rest is encrypted using industry-standard algorithms",
        note="Encryption at rest configured.",
        scope=CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=ENC_IN_TRANSIT,
        pattern=_re(
            _word(
                r"tls[_\- ]?1\.[23]",
                r"ssl[ _]?cert",
                r"https[ _]?only",
                r"force[ _]?ssl",
                r"min[ _]?tls",
                r"sslverify",
                r"strict[ _]?tls",
                r"in[ _]?transit",
            )
        ),
        value="Data in transit is protected by TLS 1.2 or above",
        note="TLS enforcement found.",
        scope=CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=BACKUP,
        pattern=_re(
            _word(
                r"pg[ _]?dump",
                r"mysqldump",
                r"snapshot[ _]?schedule",
                r"restic",
                r"velero",
                r"rclone[ _]?sync",
                r"backup[ _]?(schedule|job|policy|rotation|retention)",
                r"automated[ _]?backup",
                r"daily[ _]?backup",
                r"weekly[ _]?backup",
                r"scheduled[ _]?backup",
                r"backup[ _]?restore",
                r"backup[ _]?and[ _]?restore",
            )
        ),
        value="Automated backups are scheduled for production data stores",
        note="Backup job or snapshot schedule found.",
        scope=CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=BACKUP_RESTORE,
        pattern=_re(
            _word(
                r"restore[ _\-]?test",
                r"test[ _\-]?restore",
                r"backup[ _\-]?test",
                r"disaster[ _\-]?recovery[ _\-]?(test|drill|exercise)",
                r"restore[ _\-]?drill",
                r"recovery[ _\-]?drill",
            )
        ),
        value="Restores are tested on a documented schedule",
        note="Restore test or DR drill found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=IR_PLAN,
        pattern=_re(
            _word(
                r"incident[ _\-]?response[ _\-]?plan",
                r"incident[ _\-]?response",
                r"security[ _\-]?incident",
                r"breach[ _\-]?procedure",
                r"incident[ _\-]?playbook",
            )
        ),
        value="A documented incident response plan exists",
        note="Incident response document found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=IR_TEST,
        pattern=_re(
            _word(
                r"tabletop[ _\-]?exercise",
                r"incident[ _\-]?drill",
                r"simulation[ _\-]?exercise",
                r"fire[ _\-]?drill",
                r"red[ _\-]?team[ _\-]?exercise",
                r"breach[ _\-]?simulation",
            )
        ),
        value="Incident response is exercised at least annually",
        note="Exercise artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=IR_CONTACT,
        pattern=_re(
            _word(
                r"security[ _\-]?contact",
                r"report[ _\-]?a?[ _\-]?vulnerabilit",
                r"disclosure[ _\-]?contact",
                r"security[ _\-]?txt",
                r"escalation[ _\-]?(path|contact)",
            )
            # An email address is the common case: "security@example.com".
            # The word-boundary lookahead rejects a trailing "@", so the
            # address has to be matched as a whole rather than as a bare
            # token. Restricted to security mailboxes — matching every
            # address in the estate would evidence the control from a
            # contributor's email in a README.
            + r"|(?:security|abuse|vulnerability|vuln|psirt|security-admin)"
            r"[A-Za-z0-9._%+\-]*@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}"
        ),
        value="A published security contact channel exists",
        note="Security contact referenced.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=VULN_SCAN,
        pattern=_re(
            _word(
                r"nuclei",
                r"trivy",
                r"grype",
                r"snyk",
                r"trivyfs",
                r"vuln(erability)?[ _\-]?scan",
                r"container[ _\-]?scan",
                r"image[ _\-]?scan",
            )
        ),
        value="Vulnerability scanning is automated",
        note="Scanner configuration found.",
        scope=CI_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=DEP_MGMT,
        pattern=_re(
            _near(
                r"critical|severe|severity[ _\-]?based|high[ _\-]?severity",
                r"\d+\s*(hour|day|week)s?|within[ _\-]?\d+|sla[ _\-]?(target|window)?|patch[ _\-]?window|remediation[ _\-]?(time|window)|due[ _\-]?within",
                window=90,
            )
        ),
        value="A remediation timeframe by severity exists for security patches",
        note="Severity and remediation timeframe found together.",
        scope=CI_SCOPE + CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=SECRETS,
        pattern=_re(
            _word(
                r"gitleaks",
                r"trufflehog",
                r"detect[ _\-]?secrets",
                r"secret[ _\-]?scann?(er|ing)?",
                r"ggshield",
            )
        ),
        value="Secret scanning runs against the repository",
        note="Secret scanner found.",
        scope=CI_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=SAST,
        pattern=_re(
            _word(
                r"semgrep",
                r"codeql",
                r"sonar",
                r"checkmarx",
                r"veracode",
                r"bandit",
                r"brakeman",
                r"gosec",
                r"spotbugs",
                r"static[ _\-]?analysis",
            )
        ),
        value="Static analysis runs in the delivery pipeline",
        note="SAST tool found.",
        scope=CI_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=LOGGING,
        pattern=_re(
            _word(
                r"audit[ _\-]?log(ging|s)?",
                r"access[ _\-]?log(ging|s)?",
                r"structured[ _\-]?log(ging|s)?",
                r"cloudtrail",
                r"audit[ _\-]?trail",
                r"log[ _\-]?destination",
                r"centrali[sz]ed[ _\-]?log(ging|s)?",
            )
        ),
        value="Security-relevant events are logged",
        note="Logging configuration found.",
        scope=CI_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=LOG_RETENTION,
        pattern=_re(
            _near(
                r"log(s|ging)?",
                r"retention",
                window=50,
            )
            + "|"
            + _word(
                r"log[ _\-]?retention",
                r"keep[ _\-]?logs?",
                r"retain[ _\-]?logs?",
                r"logs?[ _\-]?kept[ _\-]?for",
            )
        ),
        value="A documented log retention period exists",
        note="Retention setting found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=SDLC,
        pattern=_re(
            _near(
                r"pull[ _\-]?request|merge[ _\-]?request|branch[ _\-]?protection|code[ _\-]?owners|review",
                r"required[ _\-]?(review|approvals?)|approver|reviewed[ _\-]?by|must[ _\-]?be[ _\-]?approved|at[ _\-]?least[ _\-]?\d+[ _\-]?approv",
                window=60,
            )
            + "|"
            + # Snake_case config keys are exactly the evidence wanted here
            # ("required_reviews: 1"), so the underscore-inside-the-word rule
            # used elsewhere does not apply to these terms.
            r"(?<![A-Za-z0-9\-])(?:required_reviews|required_approvals|"
            r"required_reviewers|branch_protection|codeowners)(?![A-Za-z0-9\-])"
        ),
        value="Changes to source are subject to review before merge",
        note="Review control found.",
        scope=CI_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=CHANGE_MGMT,
        pattern=_re(
            _word(
                r"change[ _\-]?management",
                r"change[ _\-]?control",
                r"approval[ _\-]?matrix",
                r"change[ _\-]?approval",
                r"change[ _\-]?request[ _\-]?process",
            )
        ),
        value="Production changes follow an approved process",
        note="Change management artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=DATA_RETENTION,
        pattern=_re(
            _near(
                r"data|records|customer|personal|user",
                r"retention",
                window=50,
            )
            + "|"
            + _word(
                r"data[ _\-]?retention",
                r"retention[ _\-]?(policy|schedule|period)",
                r"lifecycle[ _\-]?rule",
                r"delete[ _\-]?after",
                r"purge[ _\-]?after",
            )
        ),
        value="A data retention schedule is defined",
        note="Retention configuration found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=DATA_DELETION,
        pattern=_re(
            _word(
                r"right[ _\-]?to[ _\-]?erasure",
                r"delete[ _\-]?subject",
                r"data[ _\-]?subject[ _\-]?request",
                r"erasure[ _\-]?request",
                r"deletion[ _\-]?request",
                r"gdpr[ _\-]?erasure",
            )
        ),
        value="A process exists to delete personal data on request",
        note="Deletion handling found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=ENCRYPTION_KEYS,
        pattern=_re(
            _word(
                r"key[ _\-]?rotation",
                r"rotate[ _\-]?keys?",
                r"kms[ _\-]?rotation",
                r"key[ _\-]?management",
                r"vault",
                r"secrets[ _\-]?manager",
            )
        ),
        value="Encryption keys are rotated on a defined schedule",
        note="Key management artefact found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=THIRD_PARTY,
        pattern=_re(
            _word(
                r"vendor[ _\-]?(risk|assessment|due[ _\-]?diligence|review)",
                r"third[ _\-]?party[ _\-]?risk",
                r"sub[ _\-]?processor[ _\-]?register",
                r"supplier[ _\-]?(assessment|review|security)",
                r"third[ _\-]?party[ _\-]?assessment",
            )
        ),
        value="Third-party and sub-processor risk is assessed",
        note="Vendor risk artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=BCP,
        pattern=_re(
            _word(
                r"business[ _\-]?continuity",
                r"disaster[ _\-]?recovery",
                r"continuity[ _\-]?plan",
                r"continuity[ _\-]?policy",
                r"recovery[ _\-]?time[ _\-]?objective",
                r"recovery[ _\-]?point[ _\-]?objective",
                r"rto[ _\-]?\d",
                r"rpo[ _\-]?\d",
            )
        ),
        value="Business continuity and disaster recovery are documented",
        note="Continuity artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=TRAINING,
        pattern=_re(
            _word(
                r"security[ _\-]?awareness",
                r"security[ _\-]?training",
                r"annual[ _\-]?training",
                r"training[ _\-]?completion",
                r"phishing[ _\-]?(training|simulation|exercise)",
                r"security[ _\-]?education",
            )
        ),
        value="Security awareness training is delivered on a defined cycle",
        note="Training artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=DISCLOSURE,
        pattern=_re(
            _word(
                r"vulnerability[ _\-]?disclosure",
                r"responsible[ _\-]?disclosure",
                r"security[ _\-]?policy",
                r"coordinated[ _\-]?vulnerability[ _\-]?disclosure",
                r"\bcvd\b",
            )
        ),
        value="A vulnerability disclosure policy is published",
        note="Disclosure policy found.",
        scope=POLICY_SCOPE,
    ),
    PatternRule(
        control_id=HIRING,
        pattern=_re(
            _word(
                r"background[ _\-]?check",
                r"reference[ _\-]?check",
                r"dbs[ _\-]?check",
                r"employment[ _\-]?screening",
                r"pre[ _\-]?employment[ _\-]?screening",
            )
        ),
        value="Background checks are performed for personnel with access",
        note="Screening artefact found.",
        scope=POLICY_SCOPE,
    ),
    PatternRule(
        control_id=IAM_MFA_PRIVILEGED,
        pattern=_re(
            _near(
                r"mfa|multi[\-_ ]?factor|two[\-_ ]?factor|2fa|totp|webauthn",
                r"admin|break[\-_ ]?glass|privileged|root|elevated|production[ _\-]?access",
                window=70,
            )
        ),
        value="MFA is enforced on administrative and break-glass accounts",
        note="MFA and privileged-access terms found together.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=SEF_NOTIFICATION,
        pattern=_re(
            _near(
                r"notif(y|ication)|breach|incident[ _\-]?notice|inform(ed|ation)",
                r"\d+\s*(hour|day|week)s?|within[ _\-]?\d+|72|regulator|customer[s]?",
                window=80,
            )
        ),
        value="A committed timeline exists for notifying affected customers of an incident",
        note="Notification timeline found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=GRC_CERTIFICATIONS,
        pattern=_re(
            _word(
                r"iso[ _\-]?27001",
                r"soc[ _\-]?2",
                r"cyber[ _\-]?essentials",
                r"certificate[ _\-]?of[ _\-]?(registration|compliance)",
            )
        ),
        value="Security certifications are held and evidenced in the repository",
        note="Certification reference found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=OFFBOARDING,
        pattern=_re(
            _word(
                r"off[ _\-]?boarding",
                r"leaver[ _\-]?process",
                r"leaver[ _\-]?checklist",
                r"revoke[ _\-]?access",
                r"deprovision",
                r"termination[ _\-]?checklist",
                r"joiner[ _\-]?mover[ _\-]?leaver",
            )
        ),
        value="Access is revoked on a defined leaver process",
        note="Offboarding artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=PRIVILEGED,
        pattern=_re(
            _word(
                r"just[ _\-]?in[ _\-]?time",
                r"jit[ _\-]?access",
                r"privileged[ _\-]?access",
                r"break[ _\-]?glass",
                r"dual[ _\-]?control",
                r"two[ _\-]?person",
                r"four[ _\-]?eyes",
                r"separate[ _\-]?admin(istrator)?[ _\-]?account",
            )
        ),
        value="Privileged access is time-bound or dual-controlled",
        note="Privileged access control found.",
        scope=CONFIG_SCOPE + POLICY_SCOPE,
    ),
    PatternRule(
        control_id=ACCESS_REVIEW,
        pattern=_re(
            _word(
                r"access[ _\-]?review",
                r"entitlement[ _\-]?review",
                r"quarterly[ _\-]?review",
                r"user[ _\-]?access[ _\-]?audit",
                r"sod[ _\-]?review",
                r"privilege[ _\-]?review",
            )
        ),
        value="Access rights are reviewed on a defined schedule",
        note="Access review artefact found.",
        scope=POLICY_SCOPE + CONFIG_SCOPE,
    ),
    PatternRule(
        control_id=PHYSICAL,
        pattern=_re(
            _word(
                r"physical[ _\-]?security",
                r"visitor[ _\-]?(log|badge|management|policy)",
                r"badge[ _\-]?system",
                r"secure[ _\-]?area",
                r"escort[ _\-]?policy",
                r"tail[ _\-]?gat",
            )
        ),
        value="Physical access to offices is controlled",
        note="Physical security artefact found.",
        scope=POLICY_SCOPE,
    ),
]


# --- Presence rules ---------------------------------------------------------
# For these controls, the artefact's existence is most of the evidence.

PRESENCE_FINDINGS: list[PresenceFinding] = [
    PresenceFinding(
        control_id=IR_PLAN,
        glob="**/{incident-response,incident_response,IR,ir,security-incident,incident-response-plan}*",
        value="A documented incident response plan exists",
        note="Incident response document.",
    ),
    PresenceFinding(
        control_id=DISCLOSURE,
        glob="**/{SECURITY,security}.md",
        value="A published security policy exists",
        note="Security policy document.",
    ),
    PresenceFinding(
        control_id=IR_CONTACT,
        glob="**/.well-known/security.txt",
        value="A published security contact channel exists",
        note="RFC 9116 security.txt.",
    ),
    PresenceFinding(
        control_id=SDLC,
        glob="**/.github/CODEOWNERS",
        value="Changes to source are subject to review before merge",
        note="CODEOWNERS review control.",
    ),
    PresenceFinding(
        control_id=SDLC,
        glob="**/.gitlab/**/merge_request*",
        value="Changes to source are subject to review before merge",
        note="Merge request template.",
    ),
    PresenceFinding(
        control_id=SAST,
        glob="**/.github/workflows/codeql-analysis.{yml,yaml}",
        value="Static analysis runs in the delivery pipeline",
        note="CodeQL workflow.",
    ),
    PresenceFinding(
        control_id=SAST,
        glob="**/{.semgrep.yml,.semgrep.yaml,.codeql/**}",
        value="Static analysis runs in the delivery pipeline",
        note="SAST configuration.",
    ),
    PresenceFinding(
        control_id=SECRETS,
        glob="**/{.gitleaks.toml,.gitleaks.yml,.trufflehog.yml,.pre-commit-config.yaml}",
        value="Secret scanning runs against the repository",
        note="Secret scanner configuration.",
    ),
    PresenceFinding(
        control_id=BCP,
        glob="**/{business-continuity,BCP,disaster-recovery,DR}*",
        value="Business continuity and disaster recovery are documented",
        note="Continuity document.",
    ),
    PresenceFinding(
        control_id=GRC_POLICY,
        glob="**/{SECURITY,security,security-policy,SECURITY-POLICY}.md",
        value="A published security policy exists",
        note="Published security policy document.",
    ),
    PresenceFinding(
        control_id=GRC_CERTIFICATIONS,
        glob="**/{iso-27001,iso27001,soc2,soc-2,cyber-essentials}*",
        value="Security certifications are held and evidenced in the repository",
        note="Certification artefact.",
    ),
]


# --- Controls with no automatic detection ----------------------------------
# These cannot be evidenced from source, because they are organisational facts.
# The harvester must say so rather than guess — a missing answer here is a
# question for the client, not a failure.

MANUAL_ONLY: list[str] = [
    TVM_PENTEST,
    AUD_INDEPENDENT_TEST,
]


def all_control_ids() -> list[str]:
    """Every control the harvester can speak to.

    The matrix must be exhaustive over this set. A row that is missing reads
    to the buyer as "not checked", and a questionnaire answered with rows
    missing cannot be trusted at all — so a control with no evidence appears
    as NOT EVIDENCED rather than being omitted.
    """
    ids = [rule.control_id for rule in PATTERN_RULES]
    ids.extend(finding.control_id for finding in PRESENCE_FINDINGS)
    ids.extend(MANUAL_ONLY)
    seen: dict[str, None] = {}
    for control_id in ids:
        seen.setdefault(control_id, None)
    return list(seen)


def build_collectors() -> list:
    """Assemble the collector set used by a harvest run."""
    return [
        RegexCollector("content-rules", PATTERN_RULES),
        PresenceCollector("file-presence", PRESENCE_FINDINGS),
        AbsenceCollector(
            "absence-check",
            MANUAL_ONLY,
            searched="source repository, CI configuration and published policy documents",
        ),
    ]


__all__ = [
    "PATTERN_RULES",
    "PRESENCE_FINDINGS",
    "MANUAL_ONLY",
    "build_collectors",
    "all_control_ids",
    "IAM",
    "IAM_SSO",
    "ACCESS_REVIEW",
    "PRIVILEGED",
    "CEK.ATREST",
    "CEK.INTRANSIT",
    "BAK.POLICY",
    "BAK.RESTORE.TEST",
    "SEF.PLAN",
    "BCR.DR.TEST",
    "SEF.CONTACTS",
    "TVM.DEP.SCAN",
    "TVM.PATCH.SLA",
    "AIS.SECRETS.INREPO",
    "AIS.SDLC",
    "LOG.ADMIN",
    "LOG_RETENTION",
    "AIS.CODE.REVIEW",
    "CCC.APPROVAL",
    "DSP.RETENTION",
    "DSP.DELETION",
    "CEK.SECRETS.MGMT",
    "STA.SUBPROCESSOR.LIST",
    "BCR.PLAN",
    "PHY.ACCESS",
    "TRN.SECURITY.AWARENESS",
    "VDP.POLICY",
    "HRS.BACKGROUND",
    "IAM.MFA.PRIVILEGED",
    "IAM.OFFBOARDING",
]
