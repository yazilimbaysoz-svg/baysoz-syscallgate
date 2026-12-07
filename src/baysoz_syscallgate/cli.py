"""Command-line interface for the Baysöz Labs seccomp conformance oracle.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from baysoz_syscallgate import catalog
from baysoz_syscallgate.analysis import analyze
from baysoz_syscallgate.model import (
    ATTRIBUTION,
    PROJECT_URL,
    AnalysisResult,
    ProfileError,
    Severity,
    __version__,
)
from baysoz_syscallgate.parser import load_profile
from baysoz_syscallgate.report import overall_verdict, render_json, render_sarif, render_text

_SEVERITY_NAMES = [severity.value for severity in Severity]
_FAIL_ON = ["none", *_SEVERITY_NAMES]


def _version_string() -> str:
    return f"baysoz-syscallgate {__version__} — {ATTRIBUTION} — {PROJECT_URL}"


def _fail_on(value: str) -> Severity | None:
    if value == "none":
        return None
    return Severity(value)


def _expand_paths(paths: list[str]) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    errors: list[str] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            discovered = sorted(
                candidate for candidate in path.glob("*.json") if candidate.is_file()
            )
            if not discovered:
                errors.append(f"{path}: directory contains no *.json profiles")
            files.extend(discovered)
        elif path.is_file():
            files.append(path)
        else:
            errors.append(f"{path}: no such file or directory")
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique, errors


def _scan(args: argparse.Namespace) -> int:
    fail_on = _fail_on(args.fail_on)
    min_severity = Severity(args.min_severity)
    files, errors = _expand_paths(args.paths)
    if not files:
        for error in errors:
            sys.stderr.write(f"error: {error}\n")
        return 2

    results: list[AnalysisResult] = []
    for path in files:
        try:
            parsed = load_profile(path)
        except ProfileError as exc:
            sys.stderr.write(f"error: {exc}\n")
            errors.append(str(exc))
            continue
        if parsed.profile is None:
            errors.append(f"{path}: no profile produced")
            continue
        results.append(analyze(parsed.profile, parsed.findings))

    if not results:
        for error in errors:
            sys.stderr.write(f"error: {error}\n")
        return 2

    if args.format == "json":
        rendered = render_json(results, fail_on)
    elif args.format == "sarif":
        rendered = render_sarif(results, fail_on)
    else:
        rendered = render_text(results, fail_on, min_severity)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        sys.stdout.write(rendered + "\n")

    if errors:
        for error in errors:
            sys.stderr.write(f"error: {error}\n")
        return 2

    passed, _ = overall_verdict(results, fail_on)
    return 0 if passed else 1


def _catalog(args: argparse.Namespace) -> int:
    entries = catalog.catalog()
    grouped = catalog.categories()
    if args.format == "json":
        document = {
            "tool": "baysoz-syscallgate",
            "version": __version__,
            "attribution": ATTRIBUTION,
            "homepage": PROJECT_URL,
            "count": len(entries),
            "categories": {
                category: names for category, names in sorted(grouped.items())
            },
            "entries": [
                {
                    "name": name,
                    "category": risk.category,
                    "severity": risk.severity.value,
                    "rationale": risk.rationale,
                }
                for name, risk in sorted(entries.items())
            ],
        }
        sys.stdout.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
        return 0

    lines = [_version_string()]
    lines.append(
        f"dangerous syscall catalog: {len(entries)} entries across {len(grouped)} categories"
    )
    for name, risk in sorted(entries.items()):
        lines.append(
            f"{risk.severity.value.upper():8} {name:24} {risk.category:22} {risk.rationale}"
        )
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        f"Attribution: {ATTRIBUTION}\n"
        f"Project: {PROJECT_URL}\n"
        "Exit codes: 0 pass, 1 gate failure, 2 usage or parse error."
    )
    parser = argparse.ArgumentParser(
        prog="baysoz-syscallgate",
        description=(
            "Offline OCI/Docker seccomp conformance and privilege-escalation oracle with "
            f"text, JSON and SARIF 2.1.0 CI gates. {ATTRIBUTION}."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", "-V", action="version", version=_version_string())
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="scan one or more seccomp profiles or OCI config.json files",
        description=(
            "Analyze seccomp profiles for conformance defects, dangerous reachability and "
            "CI-gate violations."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("paths", nargs="+", help="profile files, OCI bundles or directories")
    scan.add_argument(
        "--format",
        "-f",
        choices=["text", "json", "sarif"],
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--output",
        "-o",
        default=None,
        help="write the report to this file instead of stdout",
    )
    scan.add_argument(
        "--fail-on",
        choices=_FAIL_ON,
        default="high",
        help="minimum severity that fails the gate (default: high; none disables the gate)",
    )
    scan.add_argument(
        "--min-severity",
        choices=_SEVERITY_NAMES,
        default="info",
        help="minimum severity shown in text output (default: info)",
    )
    scan.add_argument("--version", "-V", action="version", version=_version_string())
    scan.set_defaults(handler=_scan)

    cat = subparsers.add_parser(
        "catalog",
        help="print the dangerous-syscall catalog",
        description="Print the curated dangerous-syscall catalog with categories and rationale.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    cat.add_argument(
        "--format",
        "-f",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    cat.add_argument("--version", "-V", action="version", version=_version_string())
    cat.set_defaults(handler=_catalog)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
