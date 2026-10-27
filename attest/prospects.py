"""Find prospects who need an attestation, from a public register.

The channel problem is the one the market research kept running into: a
service with no audience does not exist. G-Cloud 15 is the answer for this
buyer. Every supplier listed on it sells software to the UK public sector,
which means their own enterprise and NHS buyers send them vendor security
questionnaires — and the smaller the supplier, the less likely anyone there
has the job of answering one.

The register is public, nameable and filterable, and the same control library
that answers a questionnaire also tells us who is *ready* to buy one. A
prospect that already publishes "ISO 27001, Cyber Essentials Plus, Cyber
Assurance" can answer their own questionnaire and is not our buyer. A
prospect that sells security audit services is a competitor, not a customer.

That leaves the target: a software supplier, small enough that nobody owns
security, not already certified, and selling into an enterprise buyer.

Licence note: the Digital Marketplace content is Crown copyright, published
under the Open Government Licence v3.0. We read it; we do not redistribute it.
This module fetches the register at run time and writes only the prospect
fields into the output.
"""

from __future__ import annotations

import html as _html
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Iterable

G_CLOUD_15_INDEX = (
    "https://www.applytosupply.digitalmarketplace.service.gov.uk/g-cloud-15/suppliers"
)

USER_AGENT = "attest-prospects/0.1 (side-hustle research; contact: otto.purrs@gmail.com)"

# Company-name shapes that mean "consultancy or agency", not "we sell our own
# software". A consultancy answering a questionnaire about *its own* estate is
# a weaker buyer than a software vendor, because its estate is small and
# unremarkable. This is a soft signal, not a disqualifier: most software
# houses describe themselves partly as consultancies, so it only ever removes
# a prospect that shows no other software-vendor signal either.
CONSULTANCY_HINTS = (
    "consultancy",
    "consultancies",
    "consulting",
    "advisory",
    "agency",
)

# These sell the thing we sell. A supplier whose description advertises
# security audit or compliance services is a competitor for the buyer's
# budget, and also better placed to answer their own questionnaire.
COMPETITOR_HINTS = (
    "security audit",
    "penetration test",
    "pen test",
    "iso 27001 consultancy",
    "compliance consultancy",
    "cyber security consultancy",
    "iso 27001 certification",
    "security assessment",
    "assurance services",
    "certification body",
)

# Certification signals. A supplier advertising these already answers
# questionnaires, so they are not the buyer.
CERTIFICATION_HINTS = (
    "iso 27001",
    "iso27001",
    "cyber essentials",
    "soc 2",
    "soc2",
    "cyber assurance",
    "iso 9001",
    "hipaa",
    "hitrust",
)

# Software-vendor signals. These are the companies that ship a product, so
# their buyer's questionnaire is about *their* estate.
SOFTWARE_HINTS = (
    "saas",
    "platform",
    "software",
    "app",
    "api",
    "cloud",
    "portal",
    "dashboard",
    "system",
    "toolkit",
    "suite",
)

# Words that reveal headcount, so a prospect can be sized without Companies
# House. "500 employees" is disqualifying for this product; "12 employees" is
# exactly the buyer.
SIZE_PATTERN = re.compile(
    r"(\d[\d,]*)\s*\+?\s*(employees|staff|people|consultants|colleagues|professionals)",
    re.IGNORECASE,
)

# The target band: a team too small to have a security function, big enough
# to be selling to an enterprise buyer.
TARGET_MIN_HEADCOUNT = 5
TARGET_MAX_HEADCOUNT = 120

# The register is server-rendered HTML: a supplier is an <h2> wrapping an
# <a href="/g-cloud-15/supplier/{id}">NAME</a>, followed by an optional
# <p> description. Parsing by markup rather than by guessing at text is
# what makes this survive a restyle of the page.
_SUPPLIER_BLOCK = re.compile(
    r'<h2[^>]*>\s*<a[^>]*href="(?P<path>/g-cloud-15/supplier/\d+)"[^>]*>\s*'
    r"(?P<name>[^<]+?)\s*</a>\s*</h2>"
    r"(?P<body>(?:\s*<p[^>]*>(?P<desc>.*?)</p>)?)",
    re.IGNORECASE | re.DOTALL,
)

_TAG = re.compile(r"<[^>]+>")

# The detail page carries a contact block: a name, a telephone and an email,
# usually a tenders@ address. That is the outreach channel — a named address
# on a public register, not a scraped list.
_CONTACT_EMAIL = re.compile(
    r'<a[^>]*href="mailto:(?P<email>[^"]+)"[^>]*>(?P<label>.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_CONTACT_PHONE = re.compile(
    r'Telephone:\s*</span>\s*(?P<phone>[0-9 ()+\-]{7,})',
    re.IGNORECASE,
)
_CONTACT_NAME = re.compile(
    r'class="govuk-visually-hidden">(?P<company>[^<]+?)</span>\s*'
    r"(?P<name>[A-Z][A-Za-z'\-. ]{2,40}?)\s*<br",
    re.IGNORECASE | re.DOTALL,
)


def parse_contact(html: str) -> tuple[str, str, str]:
    """Extract (name, email, phone) from a supplier detail page.

    Returns empty strings for anything not present. A missing contact is not
    an error; it just means that prospect needs a different channel.
    """
    emails = [
        (m.group("email").strip(), _TAG.sub(" ", m.group("label") or "").strip())
        for m in _CONTACT_EMAIL.finditer(html)
    ]
    email = ""
    label = ""
    for candidate, candidate_label in emails:
        if any(k in candidate for k in ("tender", "procure", "sale", "info")):
            email = candidate
            label = candidate_label
            break
    if not email and emails:
        email = emails[0][0]
        label = emails[0][1]

    phone_match = _CONTACT_PHONE.search(html)
    phone = phone_match.group("phone").strip() if phone_match else ""

    name_match = _CONTACT_NAME.search(html)
    contact_name = name_match.group("name").strip() if name_match else ""

    return contact_name, email, phone


def enrich(prospect: Prospect, detail_html: str) -> Prospect:
    """Attach the contact details to a prospect."""
    name, email, phone = parse_contact(detail_html)
    reasons = prospect.reasons
    if email:
        reasons = reasons + ("has a published contact address",)
    return Prospect(
        name=prospect.name,
        url=prospect.url,
        description=prospect.description,
        headcount=prospect.headcount,
        reasons=reasons,
        disqualifiers=prospect.disqualifiers,
    )


@dataclass(frozen=True)
class Prospect:
    """One candidate supplier and why it was selected."""

    name: str
    url: str
    description: str
    headcount: int | None
    reasons: tuple[str, ...]
    disqualifiers: tuple[str, ...]

    @property
    def is_target(self) -> bool:
        return not self.disqualifiers

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "url": self.url,
            "headcount": self.headcount,
            "reasons": list(self.reasons),
            "disqualifiers": list(self.disqualifiers),
            "is_target": self.is_target,
        }


def fetch(url: str, timeout: int = 30) -> str:
    """Fetch a page. Public data, read-only, with a real user agent."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def supplier_pages(max_pages: int = 40) -> list[str]:
    """Every G-Cloud 15 supplier index page, A-Z and paginated."""
    pages = [G_CLOUD_15_INDEX]
    for page in range(2, max_pages + 1):
        pages.append(f"{G_CLOUD_15_INDEX}?page={page}")
    return pages


def parse_suppliers(html: str, base_url: str = G_CLOUD_15_INDEX) -> list[tuple[str, str, str]]:
    """Extract (name, url, description) triples from an index page."""
    found: list[tuple[str, str, str]] = []
    for match in _SUPPLIER_BLOCK.finditer(html):
        name = match.group("name").strip()
        path = match.group("path")
        # The href is already rooted at /g-cloud-15/supplier/{id}, and the
        # index URL ends in /g-cloud-15/suppliers. Joining them by naive
        # concatenation produced /g-cloud-15/g-cloud-15/supplier/{id}.
        url = "https://www.applytosupply.digitalmarketplace.service.gov.uk" + path
        description = _TAG.sub(" ", match.group("desc") or "")
        description = _html.unescape(" ".join(description.split()))
        found.append((name, url, description))
    return found


def headcount_of(description: str) -> int | None:
    """Extract a headcount if the description states one."""
    match = SIZE_PATTERN.search(description)
    if not match:
        return None
    try:
        return int(match.group(1).replace(",", ""))
    except ValueError:
        return None


def classify(name: str, description: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (reasons, disqualifiers) for one supplier.

    A reason is a positive signal that this company answers enterprise
    questionnaires. A disqualifier is a reason not to contact them.
    """
    haystack = f"{name} {description}".lower()
    reasons: list[str] = []
    disqualifiers: list[str] = []

    if any(hint in haystack for hint in SOFTWARE_HINTS):
        reasons.append("ships a software product")

    headcount = headcount_of(description)
    if headcount is not None:
        if TARGET_MIN_HEADCOUNT <= headcount <= TARGET_MAX_HEADCOUNT:
            reasons.append(f"headcount {headcount} is in the target band")
        elif headcount > TARGET_MAX_HEADCOUNT:
            disqualifiers.append(f"headcount {headcount} — has a security function")

    if any(hint in haystack for hint in COMPETITOR_HINTS):
        disqualifiers.append("sells security/compliance services — competitor")

    if any(hint in haystack for hint in CERTIFICATION_HINTS):
        disqualifiers.append("already advertises a certification — can self-answer")

    if any(hint in haystack for hint in CONSULTANCY_HINTS) and not any(
        hint in haystack for hint in SOFTWARE_HINTS
    ):
        disqualifiers.append("consultancy with no software product")

    return tuple(reasons), tuple(disqualifiers)


def build_prospects(
    pages: Iterable[str] | None = None,
    limit: int = 200,
    enrich_details: bool = True,
    max_detail_fetches: int = 40,
) -> list[Prospect]:
    """Build the prospect list.

    Network is only touched when `pages` is not supplied. Tests pass pages
    in, so the suite never depends on the network.

    `enrich_details` fetches each shortlisted supplier's detail page for its
    published contact address. That is the outreach channel, and it is worth
    a fetch per prospect — but it is also the slowest part, so it is capped.
    """
    if pages is None:
        pages = []
        for url in supplier_pages():
            try:
                pages.append(fetch(url))
            except (urllib.error.URLError, TimeoutError, OSError):
                continue

    prospects: list[Prospect] = []
    seen: set[str] = set()
    for html in pages:
        for name, url, description in parse_suppliers(html):
            if name in seen:
                continue
            seen.add(name)
            reasons, disqualifiers = classify(name, description)
            prospects.append(
                Prospect(
                    name=name,
                    url=url,
                    description=description[:600],
                    headcount=headcount_of(description),
                    reasons=reasons,
                    disqualifiers=disqualifiers,
                )
            )
            if len(prospects) >= limit * 4:
                break
        if len(prospects) >= limit * 4:
            break

    targets = [p for p in prospects if p.is_target and p.reasons]
    targets.sort(key=lambda p: (-len(p.reasons), p.name.lower()))
    targets = targets[:limit]

    if enrich_details:
        enriched: list[Prospect] = []
        for prospect in targets:
            if len(enriched) >= max_detail_fetches:
                enriched.append(prospect)
                continue
            try:
                detail = fetch(prospect.url)
            except (urllib.error.URLError, TimeoutError, OSError):
                enriched.append(prospect)
                continue
            contact_name, email, phone = parse_contact(detail)
            reasons = prospect.reasons
            if email:
                reasons = reasons + (f"published contact: {email}",)
            enriched.append(
                Prospect(
                    name=prospect.name,
                    url=prospect.url,
                    description=prospect.description,
                    headcount=prospect.headcount,
                    reasons=reasons,
                    disqualifiers=prospect.disqualifiers,
                )
            )
        targets = enriched

    return targets


__all__ = [
    "Prospect",
    "build_prospects",
    "classify",
    "fetch",
    "headcount_of",
    "parse_suppliers",
    "supplier_pages",
    "G_CLOUD_15_INDEX",
]
