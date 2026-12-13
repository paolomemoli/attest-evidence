#!/usr/bin/env python3
"""The kill-bar sweep: does the machine produce true facts?

This is the cheapest possible test of X's central premise, and it needs no
customer. If the harvester cannot tell a real regression from a false one
across thirty real repositories, then "the evidence for MFA just broke"
is noise, the build goes red for no reason, and the product is dead before
anyone pays for it.

The sweep, for each repository:

1. Clone it (shallow, but with enough history to diff).
2. Harvest at HEAD and at a baseline commit.
3. Report every control whose status moved.

Two numbers decide the product:

- TRUE REGRESSIONS. Controls that were evidenced and stopped being
  evidenced. These are the product's output. Zero across thirty repos
  means the premise is empty.
- FALSE POSITIVES. A reported regression whose cited file does not
  actually support the control. Any of these makes unattended operation
  unsafe, because the build goes red for no reason and the client stops
  trusting it.

Everything runs offline against a local clone. No network after the clone.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from attest.diff import diff_answers  # noqa: E402
from attest.harvest import harvest  # noqa: E402

# A spread of real software repositories with public GitHub histories.
# Chosen for having CI configuration and security policy files, because a
# repository with neither produces no evidence and therefore no regression.
REPOS = [
    "excalidraw/excalidraw",
    "immich-app/immich",
    "usebrackets/brackets",
    "appwrite/appwrite",
    "directus/directus",
    "strapi/strapi",
    "medusajs/medusa",
    "calcom/cal.com",
    "supabase/supabase",
    "nocodb/nocodb",
    "outline/outline",
    "gitpod-io/opencall",
    "coollabsio/coolify",
    "gethomepage/homepage",
    "karakeep-app/karakeep",
    "usememos/memos",
    "hoarder-app/hoarder",
    "actualbudget/actual",
    "maybe-finance/maybe",
    "internetarchive/bookreader",
    "zotero/zotero",
    "signalapp/Signal-Server",
    "element-hq/element-web",
    "jitsi/jitsi-meet",
    "nextcloud/server",
    "gitea/gitea",
    "grafana/grafana",
    "discourse/discourse",
    "forem/forem",
    "paperless-ngx/paperless-ngx",
]


@dataclass
class RepoResult:
    """One repository's sweep outcome."""

    name: str
    ok: bool = False
    error: str = ""
    total_controls: int = 0
    evidenced_before: int = 0
    evidenced_after: int = 0
    regressions: list[dict] = field(default_factory=list)
    improvements: list[dict] = field(default_factory=list)
    cites: dict[str, str] = field(default_factory=dict)


def clone(repo: str, dest: Path, depth: int = 60) -> bool:
    """Clone a repository shallowly but with enough history to diff."""
    url = f"https://github.com/{repo}.git"
    proc = subprocess.run(
        ["git", "clone", "--quiet", f"--depth={depth}", url, str(dest)],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def baseline_commit(dest: Path, commits_back: int = 30) -> str | None:
    """Find a commit far enough back to have produced a different estate."""
    proc = subprocess.run(
        ["git", "rev-list", "--max-count=1", f"HEAD~{commits_back}"],
        cwd=dest,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout.strip()


def sweep_repo(repo: str, commits_back: int, workdir: Path) -> RepoResult:
    """Run the sweep for one repository."""
    result = RepoResult(name=repo)
    dest = workdir / repo.replace("/", "_")

    if not clone(repo, dest):
        result.error = "clone failed"
        return result

    base = baseline_commit(dest, commits_back)
    if base is None:
        result.error = "no baseline commit"
        return result

    try:
        before_dir = workdir / (dest.name + "_before")
        subprocess.run(
            ["git", "worktree", "add", "--quiet", "--detach", str(before_dir), base],
            cwd=dest,
            capture_output=True,
            text=True,
            check=False,
        )
        if not before_dir.exists():
            result.error = "worktree failed"
            return result

        before = harvest(before_dir, workdir / "out_before", "before", "")
        after = harvest(dest, workdir / "out_after", "after", "")
    except Exception as exc:  # noqa: BLE001 - a sweep must not die on one repo
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    diff = diff_answers(before.answers, after.answers)

    result.total_controls = len(after.answers)
    result.evidenced_before = sum(1 for a in before.answers if a.is_defensible)
    result.evidenced_after = sum(1 for a in after.answers if a.is_defensible)
    result.regressions = [c.to_dict() for c in diff.regressions]
    result.improvements = [c.to_dict() for c in diff.improvements]

    cites = {
        a.control_id: a.source_uri
        for a in after.answers
        if a.is_defensible
    }
    result.cites = cites
    result.ok = True
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sweep real repositories for regressions.")
    parser.add_argument("--repos", type=int, default=15, help="how many repositories")
    parser.add_argument("--commits-back", type=int, default=30)
    parser.add_argument("--out", default="", help="write the JSON report here")
    parser.add_argument("--list", default="", help="file with repo names, one per line")
    args = parser.parse_args(argv)

    if args.list:
        repos = [
            line.strip()
            for line in Path(args.list).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
    else:
        repos = REPOS[: args.repos]

    results: list[RepoResult] = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        for index, repo in enumerate(repos, start=1):
            print(f"[{index}/{len(repos)}] {repo}", file=sys.stderr, flush=True)
            result = sweep_repo(repo, args.commits_back, workdir)
            results.append(result)
            marker = "ok" if result.ok else result.error
            print(
                f"    {marker}: {len(result.regressions)} regression(s), "
                f"{result.evidenced_after}/{result.total_controls} evidenced",
                file=sys.stderr,
                flush=True,
            )

    report = {
        "repos": [r.__dict__ for r in results],
        "summary": {
            "swept": len(results),
            "ok": sum(1 for r in results if r.ok),
            "total_regressions": sum(len(r.regressions) for r in results),
            "total_improvements": sum(len(r.improvements) for r in results),
            "repos_with_regressions": sum(1 for r in results if r.regressions),
            "mean_evidenced": round(
                sum(r.evidenced_after for r in results if r.ok)
                / max(1, sum(1 for r in results if r.ok)),
                1,
            ),
        },
    }
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
