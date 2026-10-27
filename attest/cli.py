"""Command-line interface for attest.

    python3 -m attest harvest <estate> --out <dir> --client NAME --by NAME
    python3 -m attest inspect <estate>

`harvest` writes the pack. `inspect` runs the harvest with no output and
prints what would be found — which is what you want before telling a client
"we can evidence 14 of your 31 answers".
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .harvest import harvest


def _cmd_harvest(args: argparse.Namespace) -> int:
    result = harvest(
        Path(args.estate),
        Path(args.out),
        client_name=args.client,
        prepared_by=args.by,
        seed=args.seed,
    )
    summary = result.summary()
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"estate:    {summary['estate_root']}")
        print(f"items:     {summary['items_total']}")
        print(f"evidenced: {summary['items_evidenced']}")
        print(f"gaps:      {summary['items_gaps']}")
        print("written:")
        for key, path in summary["written"].items():
            print(f"  {key:9} {path}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = harvest(
            Path(args.estate),
            Path(tmp),
            client_name="(inspect)",
            prepared_by="(inspect)",
            seed=args.seed,
        )
        summary = result.summary()
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0

        print(f"estate:    {summary['estate_root']}")
        print(f"items:     {summary['items_total']}")
        print(f"evidenced: {summary['items_evidenced']}")
        print(f"gaps:      {summary['items_gaps']}")
        print()
        for answer in result.answers:
            mark = "+" if answer.is_defensible else "."
            print(f"{mark} {answer.control_id:28} {answer.status:14} {answer.answer[:60]}")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    from .readiness import review

    readiness, report = review(Path(args.estate), client_name=args.client)
    if args.json:
        print(json.dumps(readiness.to_dict(), indent=2, sort_keys=True))
        return 0
    print(report)
    if args.out:
        from .evidence import write_atomic

        path = Path(args.out)
        write_atomic(path, report)
        print(f"\nwritten: {path}", file=sys.stderr)
    return 0


def _cmd_prospects(args: argparse.Namespace) -> int:
    from .prospects import build_prospects

    prospects = build_prospects(limit=args.limit)
    if args.json:
        print(json.dumps([p.to_dict() for p in prospects], indent=2, sort_keys=True))
        return 0
    print(f"targets: {len(prospects)}")
    for prospect in prospects:
        reasons = "; ".join(prospect.reasons)
        print(f"  {prospect.name[:48]:50} {reasons}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    from .diff import diff_estates, render_diff

    diff = diff_estates(Path(args.before), Path(args.after))
    if args.json:
        print(json.dumps(diff.to_dict(), indent=2, sort_keys=True))
    else:
        print(render_diff(diff))
    # A regression must fail the build. That is the whole point of running
    # this in CI: something breaks, the pipeline goes red, the client is told
    # before their buyer's security team finds it.
    return 1 if diff.regressions else 0


def _cmd_ci(args: argparse.Namespace) -> int:
    from .ci import run_ci

    result = run_ci(
        Path(args.path),
        baseline_root=Path(args.baseline) if args.baseline else None,
        client_name=args.client,
    )

    out_dir = Path(args.out) if args.out else None
    if out_dir is not None:
        from .evidence import write_atomic

        out_dir.mkdir(parents=True, exist_ok=True)
        write_atomic(out_dir / "summary.md", result.to_summary())
        write_atomic(
            out_dir / "payload.json",
            json.dumps(result.to_payload(), indent=2, sort_keys=True),
        )
        write_atomic(out_dir / "matrix.csv", result.matrix_csv)
        write_atomic(out_dir / "spotcheck.md", result.spotcheck_markdown)
        write_atomic(out_dir / "answers.json", result.answers_json)

    if args.json:
        print(json.dumps(result.to_payload(), indent=2, sort_keys=True))
    else:
        print(result.to_summary())
    return result.exit_code


def _cmd_answer(args: argparse.Namespace) -> int:
    """Answer a customer's own questionnaire from the harvested evidence.

    This is the paid deliverable: the customer's form, answered, with a
    source citation on every evidenced row and an honest gap on every row
    we cannot support.
    """
    from .evidence import write_atomic
    from .form import answer_form, read_form_csv, render_form_csv
    from .harvest import harvest

    rows = read_form_csv(Path(args.form))
    if not rows:
        print(
            "attest: no questions found in the form. Pass --question-column "
            "if the column holding the question has an unusual name.",
            file=sys.stderr,
        )
        return 2

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = harvest(
            Path(args.estate),
            Path(tmp) / "pack",
            client_name=args.client or Path(args.estate).name,
            prepared_by="",
        )
        form_answers = answer_form(rows, result.answers)

    csv_text = render_form_csv(form_answers)
    if args.out:
        write_atomic(Path(args.out), csv_text)

    evidenced = sum(1 for a in form_answers if a.status == "EVIDENCED")
    print(f"questions: {len(form_answers)}")
    print(f"answered:  {evidenced}")
    print(f"gaps:      {len(form_answers) - evidenced}")
    if args.out:
        print(f"written:   {args.out}")
    if args.json:
        print(
            json.dumps(
                [a.to_dict() for a in form_answers],
                indent=2,
                sort_keys=True,
            )
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="attest",
        description="Evidence-verified vendor security questionnaire attestation.",
    )
    parser.add_argument("--seed", type=int, default=1729, help="spot-check sampling seed")
    sub = parser.add_subparsers(dest="command", required=True)

    h = sub.add_parser("harvest", help="harvest an estate and write the pack")
    h.add_argument("estate", help="path to the client's source estate")
    h.add_argument("--out", required=True, help="output directory for the pack")
    h.add_argument("--client", required=True, help="client name for the statement")
    h.add_argument("--by", required=True, help="attestor name for the signature")
    h.add_argument("--json", action="store_true", help="emit JSON summary")
    h.set_defaults(func=_cmd_harvest)

    i = sub.add_parser("inspect", help="report what would be evidenced, write nothing")
    i.add_argument("estate", help="path to the client's source estate")
    i.add_argument("--json", action="store_true", help="emit JSON summary")
    i.set_defaults(func=_cmd_inspect)

    r = sub.add_parser("review", help="readiness review: what can you prove today")
    r.add_argument("estate", help="path to the client's source estate")
    r.add_argument("--client", default="", help="client name for the review")
    r.add_argument("--out", default="", help="write the review to this path")
    r.add_argument("--json", action="store_true", help="emit JSON summary")
    r.set_defaults(func=_cmd_review)

    p = sub.add_parser("prospects", help="find prospects from the G-Cloud register")
    p.add_argument("--limit", type=int, default=25, help="maximum prospects to return")
    p.add_argument("--json", action="store_true", help="emit JSON summary")
    p.set_defaults(func=_cmd_prospects)

    d = sub.add_parser("diff", help="compare two estates; exits 1 on a regression")
    d.add_argument("before", help="the earlier estate (a commit, a tag, a copy)")
    d.add_argument("after", help="the current estate")
    d.add_argument("--json", action="store_true", help="emit JSON summary")
    d.set_defaults(func=_cmd_diff)

    c = sub.add_parser("ci", help="readiness + diff, for a pipeline")
    c.add_argument("path", nargs="?", default=".", help="repository root to assess")
    c.add_argument("--baseline", default="", help="previous checkout to diff against")
    c.add_argument("--client", default="", help="client name for the report")
    c.add_argument("--out", default="", help="directory for the written artefacts")
    c.add_argument("--json", action="store_true", help="emit the JSON payload")
    c.set_defaults(func=_cmd_ci)

    a = sub.add_parser("answer", help="answer a customer's questionnaire")
    a.add_argument("form", help="the customer's form, as CSV")
    a.add_argument("estate", help="the customer's source estate")
    a.add_argument("--out", default="", help="write the answered form here")
    a.add_argument("--client", default="", help="client name")
    a.add_argument("--json", action="store_true", help="emit JSON")
    a.set_defaults(func=_cmd_answer)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (NotADirectoryError, ValueError) as exc:
        print(f"attest: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
