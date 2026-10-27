"""Read-only collectors that turn a client's source estate into evidence.

Design rule, enforced by every collector here: **read only, never execute,
never reach outside the estate**. A harvester that runs the client's code or
fetches a URL is a harvester that can exfiltrate the client's data and a
harvester that can be pointed at something it should not touch. Collectors open
files and read lines. That is the whole attack surface.

Every collector returns Evidence records that name the file they came from and
the hash of that file, so a buyer can verify the observation themselves.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Protocol

from .evidence import EVIDENCED, NOT_EVIDENCED, PARTIAL, Evidence, sha256_of, utc_now

# Directories that are never the client's estate: dependencies, build output,
# and version-control internals. Scanning them is slow and finds nothing real.
IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "out",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".nuxt",
        ".cache",
        "coverage",
        ".terraform",
        ".gradle",
        ".idea",
        ".vscode",
        # Translation files are not configuration. They are prose in another
        # language, and they were the source of the worst false positives in
        # testing: a Bulgarian locale file evidencing key rotation, because the
        # word for a vault happens to appear in it.
        "i18n",
        "locale",
        "locales",
        "lang",
        "langs",
        "translation",
        "translations",
        "messages",
    }
)

# Files above this size are not configuration; reading them risks both time
# and accidentally slurping a data dump into an evidence record.
MAX_FILE_BYTES = 512 * 1024

TEXT_SUFFIXES = frozenset(
    {
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".md",
        ".txt",
        ".tf",
        ".tfvars",
        ".sh",
        ".bash",
        ".zsh",
        ".env",
        ".properties",
        ".xml",
        ".js",
        ".ts",
        ".py",
        ".rb",
        ".go",
        ".rs",
        ".java",
        ".sql",
        ".html",
        ".css",
        ".gitignore",
        ".dockerignore",
    }
)

# Filenames with no suffix that still matter.
TEXT_FILENAMES = frozenset(
    {
        "Dockerfile",
        "Makefile",
        "Jenkinsfile",
        "Procfile",
        "SECURITY",
        "CODEOWNERS",
    }
)


@dataclass(frozen=True)
class CollectorContext:
    """What a collector is allowed to see.

    `root` is the client's estate. `rel(path)` renders a path repo-relative,
    which is the only form allowed into an evidence record.
    """

    root: Path

    def rel(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            # A collector that strays outside the root has made a mistake; name
            # it by basename rather than leaking an absolute path.
            return path.name


class Collector(Protocol):
    """A read-only evidence source."""

    name: str

    def collect(self, ctx: CollectorContext) -> Iterable[Evidence]: ...


def _is_ignored(parts: tuple[str, ...]) -> bool:
    """True when a path component means "not the client's estate".

    The comparison is exact, not a prefix match. `.github` starts with the
    same three characters as `.git` and is one of the most valuable
    directories in the repository — CI workflows, CODEOWNERS, dependabot
    config, the security policy. A prefix check excluded it and silently cost
    most of the evidence.
    """
    return any(part in IGNORED_DIRS for part in parts)


def iter_files(ctx: CollectorContext) -> Iterable[Path]:
    """Yield candidate text files under the estate root, skipping noise."""
    for path in sorted(ctx.root.rglob("*")):
        if not path.is_file():
            continue
        if _is_ignored(path.relative_to(ctx.root).parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in TEXT_FILENAMES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def read_text(path: Path) -> str | None:
    """Read a file as UTF-8, tolerating encoding errors.

    A binary file that slipped past the suffix filter decodes to junk rather
    than raising; skipping it is the correct behaviour for a harvester.
    """
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def evidence_for(
    ctx: CollectorContext,
    path: Path,
    control_id: str,
    value: str,
    collector: str,
    note: str = "",
    status: str = EVIDENCED,
) -> Evidence:
    """Build an Evidence record anchored to a real file."""
    return Evidence(
        control_id=control_id,
        status=status,
        value=value,
        source_uri=ctx.rel(path),
        source_sha=sha256_of(path),
        collected_at=utc_now(),
        collector=collector,
        note=note,
    )


@dataclass(frozen=True)
class PatternRule:
    """Maps a regex to a control id and the value to record on a match.

    `value` is what the evidence says — e.g. "MFA is enforced for all
    production access" — and is what ends up in the answer.

    `scope` restricts which files may evidence the control. It exists because
    a bare keyword matches far more than the thing it names: `rto` matches
    *cor*to* in a Spanish locale file, `ttl` matches *thrott*les. A rule whose
    evidence could come from any file in the tree will eventually be evidenced
    by the wrong file, and one wrong citation destroys the buyer's trust in
    every other row of the matrix.

    `path_priority` ranks files within the scope. Configuration and policy
    documents outrank source code, because "there is a restore test" is
    evidenced by a CI workflow or a runbook, not by a UI component that
    mentions restoring state.
    """

    control_id: str
    pattern: re.Pattern[str]
    value: str
    note: str = ""
    status: str = EVIDENCED
    scope: tuple[str, ...] = ()
    path_priority: tuple[str, ...] = ()


# Directory and file kinds, most authoritative first. The order is the
# priority: a match in a CI workflow is better evidence than the same match in
# a source file.
AUTHORITY_ORDER: tuple[str, ...] = (
    ".github/workflows",
    ".gitlab",
    ".circleci",
    "infra",
    "terraform",
    "deploy",
    "docs",
    "doc",
    "policies",
    "policy",
    "runbooks",
    "security",
    "tests",
    "test",
    "spec",
)


def path_authority(path: Path) -> int:
    """Rank a file by how authoritative it is as evidence. Lower is better."""
    posix = path.as_posix().lower()
    for index, marker in enumerate(AUTHORITY_ORDER):
        if marker in posix:
            return index
    return len(AUTHORITY_ORDER)


def in_scope(path: Path, scope: tuple[str, ...]) -> bool:
    """True when the path is allowed to evidence the control.

    An empty scope means "any file", which is only safe for rules whose
    pattern is distinctive enough that a stray match is implausible.
    """
    if not scope:
        return True
    posix = path.as_posix().lower()
    for pattern in scope:
        if _match_glob(posix, pattern):
            return True
    return False


def _match_glob(posix: str, pattern: str) -> bool:
    """Match a glob against a posix path, case-insensitively.

    `pathlib.PurePosixPath.match` treats `**` inconsistently, and the scope
    patterns here are simple enough to match by hand.
    """
    from fnmatch import fnmatch

    if fnmatch(posix, pattern):
        return True
    # A pattern like "*.yml" should also match a path ending in ".yml".
    if not pattern.startswith("*") and posix.endswith(pattern.lstrip("*")):
        return True
    return False


class RegexCollector:
    """Collects evidence by matching patterns against file contents.

    One collector covers many controls, which matters: the compounding asset is
    the library, and the collector is the cheap part that runs it.

    For each rule the collector picks the single most authoritative matching
    file. Emitting every match instead would let a stray hit in a locale file
    outrank the CI workflow that actually proves the control.
    """

    def __init__(self, name: str, rules: list[PatternRule]) -> None:
        self.name = name
        self.rules = rules

    def collect(self, ctx: CollectorContext) -> Iterable[Evidence]:
        files = list(iter_files(ctx))
        for rule in self.rules:
            best: tuple[int, str, Path, str] | None = None
            for path in files:
                if not in_scope(path, rule.scope):
                    continue
                text = read_text(path)
                if text is None:
                    continue
                match = rule.pattern.search(text)
                if match is None:
                    continue
                rank = path_authority(path)
                candidate = (rank, ctx.rel(path), path, match.group(0))
                if best is None or (candidate[0], candidate[1]) < (best[0], best[1]):
                    best = candidate
            if best is None:
                continue
            _, _, path, raw = best
            snippet = raw.strip()
            if len(snippet) > 200:
                snippet = snippet[:200] + "..."
            yield evidence_for(
                ctx,
                path,
                rule.control_id,
                rule.value,
                self.name,
                note=f"{rule.note}{' ' if rule.note else ''}matched: {snippet}".strip(),
                status=rule.status,
            )


class AbsenceCollector:
    """Records that a control was looked for and NOT found.

    This is the counterweight to the harvester's optimism. A control with no
    matching file is reported as NOT EVIDENCED with a note saying it was
    searched for — not silently omitted. The buyer can then see exactly which
    questions were checked and came up empty, which is the difference between a
    report and a guess.
    """

    def __init__(self, name: str, control_ids: list[str], searched: str) -> None:
        self.name = name
        self.control_ids = control_ids
        self.searched = searched

    def collect(self, ctx: CollectorContext) -> Iterable[Evidence]:
        # An absence has no source file, so it anchors to the estate root
        # itself. The sha is of the root marker file when present.
        anchor = ctx.root / ".git" / "HEAD"
        if not anchor.exists():
            anchor = ctx.root
        source_sha = (
            sha256_of(anchor)
            if anchor.is_file()
            else "not-a-file:estate-root"
        )
        for control_id in self.control_ids:
            yield Evidence(
                control_id=control_id,
                status=NOT_EVIDENCED,
                value="no matching artefact found",
                source_uri=ctx.rel(ctx.root) or ".",
                source_sha=source_sha,
                collected_at=utc_now(),
                collector=self.name,
                note=f"searched: {self.searched}",
            )


@dataclass(frozen=True)
class PresenceFinding:
    """A file whose existence is itself the evidence."""

    control_id: str
    glob: str
    value: str
    note: str = ""


class PresenceCollector:
    """Collects evidence from the presence of a file by name.

    Branch protection config, a SECURITY.md, a CI workflow, a dependency
    manifest — for many controls the artefact's presence is the whole answer.
    """

    def __init__(self, name: str, findings: list[PresenceFinding]) -> None:
        self.name = name
        self.findings = findings

    def collect(self, ctx: CollectorContext) -> Iterable[Evidence]:
        for finding in self.findings:
            matches = _glob_expanded(ctx.root, finding.glob)
            if not matches:
                continue
            first = matches[0]
            yield evidence_for(
                ctx,
                first,
                finding.control_id,
                finding.value,
                self.name,
                note=f"{finding.note} found {len(matches)} match(es)".strip(),
            )


def combine(*collectors: Collector) -> Collector:
    """Compose collectors into one."""

    class _Combined:
        name = "combined"

        def collect(self, ctx: CollectorContext) -> Iterable[Evidence]:
            for collector in collectors:
                yield from collector.collect(ctx)

    return _Combined()


def _expand_braces(pattern: str) -> list[str]:
    """Expand brace groups into their alternatives.

    `pathlib.Path.glob` does not do brace expansion, and the detection rules
    need it: one rule should cover `{incident-response,incident_response,IR}`.
    Groups may nest; the first complete group is expanded and the rest is
    handled by recursion.
    """
    start = pattern.find("{")
    if start == -1:
        return [pattern]

    depth = 0
    end = -1
    for index in range(start, len(pattern)):
        char = pattern[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    if end == -1:
        return [pattern]

    prefix = pattern[:start]
    suffix = pattern[end + 1 :]
    options = pattern[start + 1 : end].split(",")

    expanded: list[str] = []
    for option in options:
        expanded.extend(_expand_braces(prefix + option + suffix))
    return expanded


def _glob_expanded(root: Path, pattern: str) -> list[Path]:
    """Glob with brace expansion, de-duplicated and ordered."""
    seen: dict[str, Path] = {}
    for expanded in _expand_braces(pattern):
        for path in root.glob(expanded):
            if path.is_file():
                seen.setdefault(str(path), path)
    return [seen[key] for key in sorted(seen)]


__all__ = [
    "Collector",
    "CollectorContext",
    "PatternRule",
    "RegexCollector",
    "PresenceCollector",
    "PresenceFinding",
    "AbsenceCollector",
    "combine",
    "iter_files",
    "read_text",
    "evidence_for",
    "PARTIAL",
]
