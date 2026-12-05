"""Command-line interface and output formatters for qnx-portwise."""

import argparse
import json
import os
import sys
from pathlib import Path

from .fixes import apply_fixes, format_plan, plan_fixes
from .rules import RULES_BY_ID
from .scanner import scan
from .version import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/adamlawcce-source/qnx-portwise"
SARIF_LEVEL = {"blocker": "error", "warning": "warning", "info": "note"}
FORMATS = {"text": None, "json": None, "sarif": None}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="qnx-portwise",
        description="Scan a Linux C/C++ project for QNX SDP 8.0 porting issues.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser(
        "scan", help="scan a project directory and print porting findings"
    )
    scan_parser.add_argument("project", help="project directory to scan")
    scan_parser.add_argument(
        "--format",
        choices=sorted(FORMATS),
        default="text",
        help="report format (default: text)",
    )
    scan_parser.add_argument(
        "--sdp",
        default=None,
        help="QNX SDP root (contains target/ and host/) used to verify rules; "
        "defaults to the root derived from $QNX_TARGET",
    )
    scan_parser.add_argument(
        "--arch",
        choices=["aarch64le", "x86_64"],
        default="aarch64le",
        help="target architecture whose lib directory is checked (default: aarch64le)",
    )
    scan_parser.add_argument(
        "--probe",
        action="store_true",
        help="compile/link a minimal qcc probe for each rule that has one "
        "(requires an SDP; prove or contradict the finding)",
    )
    scan_parser.add_argument(
        "--fix",
        action="store_true",
        help="apply safe, mechanical fixes to build files, then re-scan",
    )
    scan_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="with --fix: print unified diffs and write nothing",
    )
    return parser


def _rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, "/")


def format_text(result):
    """Render a ScanResult as the text report."""
    lines = []
    for index, (path, findings) in enumerate(result.by_file().items()):
        if index:
            lines.append("")
        for finding in findings:
            suffix = " [SDP-verified]" if finding.sdp_status == "verified" else ""
            if finding.probe_status == "proven":
                suffix += " [qcc-proven]"
            lines.append(
                "%s:%d: [%s] %s %s%s"
                % (
                    finding.path,
                    finding.line,
                    finding.severity.upper(),
                    finding.rule_id,
                    finding.title,
                    suffix,
                )
            )
            lines.append("    " + finding.explanation)
            lines.append("    fix: " + finding.fix)
    if not lines:
        lines.append("No findings.")
    lines.append("")
    lines.append(
        "%d blockers, %d warnings, %d info in %d files"
        % (
            result.blocker_count,
            result.warning_count,
            result.info_count,
            result.files_scanned,
        )
    )
    if result.sdp is not None:
        lines.append(
            "SDP: %s (%s) \u2014 %d of %d findings SDP-verified, %d contradicted"
            % (
                result.sdp.root,
                result.sdp.arch,
                result.sdp_verified_count,
                len(result.findings),
                result.sdp_contradicted_count,
            )
        )
    if result.probe is not None:
        lines.append(result.probe.summary(result.findings, result.sdp.arch))
    return "\n".join(lines) + "\n"


def format_json(result):
    """Render a ScanResult as one JSON document."""
    payload = {
        "tool": "qnx-portwise",
        "version": __version__,
        "sdp": (
            {"path": str(result.sdp.root), "arch": result.sdp.arch}
            if result.sdp is not None
            else None
        ),
        "summary": {
            "blockers": result.blocker_count,
            "warnings": result.warning_count,
            "info": result.info_count,
            "files": result.files_scanned,
            "sdp_verified": result.sdp_verified_count,
            "sdp_contradicted": result.sdp_contradicted_count,
            "qcc_probes": (
                {
                    "proven": result.probe_proven_count,
                    "contradicted": result.probe_contradicted_count,
                    "errors": result.probe_error_count,
                    "unchecked": result.probe_unchecked_count,
                    "error": result.probe.error or None,
                }
                if result.probe is not None
                else None
            ),
        },
        "findings": [
            {
                "file": _rel(f.path, result.root),
                "line": f.line,
                "rule": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "explanation": f.explanation,
                "fix": f.fix,
                "confidence": f.confidence,
                "sdp_status": f.sdp_status,
                "probe_status": f.probe_status,
                "guarded": f.guarded,
            }
            for f in result.findings
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _sarif_message(finding):
    message = "%s\n\nfix: %s" % (finding.explanation, finding.fix)
    if finding.sdp_status == "verified":
        message += " (SDP-verified against installed SDP)"
    if finding.probe_status == "proven":
        message += " (qcc-proven against installed SDP)"
    elif finding.probe_status == "contradicted":
        message += " (qcc probe contradicted this rule; downgraded)"
    elif finding.probe_status == "error":
        message += " (qcc probe could not run)"
    return message


def format_sarif(result):
    """Render a ScanResult as SARIF 2.1.0."""
    fired_ids = []
    for finding in result.findings:
        if finding.rule_id not in fired_ids:
            fired_ids.append(finding.rule_id)
    rules = []
    for rule_id in fired_ids:
        rule = RULES_BY_ID[rule_id]
        rules.append(
            {
                "id": rule.id,
                "name": rule.key,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.explanation},
                "help": {"text": "fix: " + rule.fix},
                "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            }
        )
    results = [
        {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": _sarif_message(finding)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _rel(finding.path, result.root),
                        },
                        "region": {"startLine": finding.line},
                    }
                }
            ],
        }
        for finding in result.findings
    ]
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qnx-portwise",
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


FORMATTERS = {
    "text": format_text,
    "json": format_json,
    "sarif": format_sarif,
}


def _resolve_sdp(args):
    """Explicit --sdp wins; otherwise derive the SDP root from $QNX_TARGET."""
    if args.sdp:
        return Path(args.sdp)
    qnx_target = os.environ.get("QNX_TARGET")
    if qnx_target:
        # QNX_TARGET is <sdp>/target/qnx
        return Path(qnx_target).parent.parent
    return None


def _valid_sdp(path):
    return (path / "target" / "qnx" / "usr" / "include").is_dir()


def _change_lines(changes, root):
    lines = []
    for change in changes:
        rel = os.path.relpath(str(change.path), root).replace(os.sep, "/")
        detail = "; ".join(change.descriptions) or "updated"
        lines.append("fixed %s: %s" % (rel, detail))
    return lines


def _skipped_lines(skipped):
    return ["skipped %s: %s" % (key, reason) for key, reason in skipped]


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.project)
        if not target.is_dir():
            print("error: not a directory: %s" % target, file=sys.stderr)
            return 2

        if args.dry_run and not args.fix:
            print("error: --dry-run requires --fix", file=sys.stderr)
            return 2

        sdp_path = _resolve_sdp(args)
        if args.probe and sdp_path is None:
            print(
                "error: --probe requires a QNX SDP (--sdp or $QNX_TARGET)",
                file=sys.stderr,
            )
            return 2
        if sdp_path is not None and not _valid_sdp(sdp_path):
            print(
                "error: not a QNX SDP root (missing target/qnx/usr/include): %s"
                % sdp_path,
                file=sys.stderr,
            )
            return 2

        result = scan(
            target, sdp=sdp_path, arch=args.arch, probe=args.probe
        )
        if not args.fix:
            sys.stdout.write(FORMATTERS[args.format](result))
            return 1 if result.blocker_count else 0

        # --fix: plan, then either print diffs (--dry-run) or write and
        # re-scan.  The change log goes to stderr for machine formats so
        # stdout stays a single parseable document.
        log = sys.stderr if args.format != "text" else sys.stdout
        plan = plan_fixes(result)
        if args.dry_run:
            diff = format_plan(plan, result.root)
            if diff:
                log.write(diff)
                if not diff.endswith("\n"):
                    log.write("\n")
            else:
                log.write("no safe fixes to apply\n")
            log.write("dry run: no files written\n")
            log.flush()
            sys.stdout.write(FORMATTERS[args.format](result))
            return 1 if result.blocker_count else 0

        applied = apply_fixes(plan)
        for line in _change_lines(applied, result.root):
            log.write(line + "\n")
        for line in _skipped_lines(plan.skipped):
            log.write(line + "\n")
        if not applied:
            log.write("no safe fixes to apply\n")
        log.flush()

        result = scan(
            target, sdp=sdp_path, arch=args.arch, probe=args.probe
        )
        sys.stdout.write(FORMATTERS[args.format](result))
        return 1 if result.blocker_count else 0

    parser.print_usage(sys.stderr)
    return 2
