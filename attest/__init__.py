"""attest — evidence-verified vendor security questionnaire attestation.

The product in one sentence: answer a customer's vendor security
questionnaire from evidence harvested out of their own source estate, and
show the buyer exactly where each answer came from.

The design constraint that makes it different from every questionnaire
automation tool: **never answer without evidence**. A plausible answer is
worse than no answer, because the buyer's security team verifies it and a
false answer ends the client's deal.

Read-only by construction. The harvester opens files and reads lines; it never
executes the client's code, never makes a network request, and never writes
inside the client's estate.
"""

from __future__ import annotations

from .evidence import (
    EVIDENCED,
    NOT_EVIDENCED,
    PARTIAL,
    Evidence,
    EvidenceError,
    EvidenceStore,
    sha256_of,
    utc_now,
    write_atomic,
)

__version__ = "0.1.0"

__all__ = [
    "EVIDENCED",
    "NOT_EVIDENCED",
    "PARTIAL",
    "Evidence",
    "EvidenceError",
    "EvidenceStore",
    "sha256_of",
    "utc_now",
    "write_atomic",
    "__version__",
]
