"""Discovery, matching and guard tracking for qnx-portwise.

The scanner is deliberately formatter-agnostic: it returns ``Finding``
objects and a ``ScanResult``; rendering to text/json/sarif happens elsewhere.
"""

import os
import re
from dataclasses import dataclass, replace
from pathlib import Path

from .probes import ProbeReport, run_probes
from .rules import INFO, RULES, RULES_BY_ID, Rule

CODE_EXTS = {".c", ".h", ".cpp", ".hpp", ".cc", ".cxx"}

_LINUX_GUARD_RE = re.compile(
    r"#\s*(?P<kw>ifdef|ifndef|if|elif|else|endif)\b(?P<rest>.*)"
)
_LINUX_MACRO_RE = re.compile(r"\b__linux__\b")
_LINK_FLAG_RE = re.compile(r"(?<![\w-])-l\s*([A-Za-z0-9_+.\-]+)")
_CMAKE_TLL_RE = re.compile(r"target_link_libraries\s*\(([^)]*)\)", re.S)
_CMAKE_TLL_SKIP = {
    "public", "private", "interface", "debug", "optimized", "general",
}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule_id: str
    title: str
    severity: str
    confidence: str
    explanation: str
    fix: str
    guarded: bool = False
    sdp_status: str = "unchecked"  # verified | contradicted | unchecked
    probe_status: str = "unchecked"  # proven | contradicted | error | unchecked

    def as_dict(self):
        return {
            "file": self.path,
            "line": self.line,
            "rule": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "explanation": self.explanation,
            "fix": self.fix,
            "guarded": self.guarded,
            "sdp_status": self.sdp_status,
            "probe_status": self.probe_status,
        }


@dataclass
class ScanResult:
    root: str
    findings: list
    files_scanned: int
    sdp: object = None  # Sdp verifier, or None outside SDP mode
    probe: object = None  # ProbeReport when --probe ran, else None

    @property
    def blocker_count(self):
        return sum(1 for f in self.findings if f.severity == "blocker")

    @property
    def warning_count(self):
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def info_count(self):
        return sum(1 for f in self.findings if f.severity == "info")

    @property
    def file_count(self):
        return len({f.path for f in self.findings})

    @property
    def sdp_verified_count(self):
        return sum(1 for f in self.findings if f.sdp_status == "verified")

    @property
    def sdp_contradicted_count(self):
        return sum(1 for f in self.findings if f.sdp_status == "contradicted")

    @property
    def probe_proven_count(self):
        return sum(1 for f in self.findings if f.probe_status == "proven")

    @property
    def probe_contradicted_count(self):
        return sum(
            1 for f in self.findings if f.probe_status == "contradicted"
        )

    @property
    def probe_error_count(self):
        return sum(1 for f in self.findings if f.probe_status == "error")

    @property
    def probe_unchecked_count(self):
        return sum(1 for f in self.findings if f.probe_status == "unchecked")

    def by_file(self):
        grouped = {}
        for finding in sorted(
            self.findings, key=lambda f: (f.path, f.line, f.rule_id)
        ):
            grouped.setdefault(finding.path, []).append(finding)
        return grouped


def is_code_file(name):
    return Path(name).suffix.lower() in CODE_EXTS


def is_build_file(name):
    return (
        name.startswith("Makefile")
        or name.endswith(".mk")
        or name == "CMakeLists.txt"
        or name.endswith(".cmake")
    )


def _is_scanned(name):
    return is_code_file(name) or is_build_file(name)


def discover_files(root):
    """Return (path, is_build) for every scannable file under *root*."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            if _is_scanned(name):
                found.append((Path(dirpath) / name, is_build_file(name)))
    return found


def _read_text(path):
    """Return decoded text, or None for binary files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _linux_guard_map(lines):
    """Per-line flag: is this line inside a __linux__-only branch?

    A very small preprocessor nesting tracker: it records every conditional so
    #endif matching is correct, but only __linux__ conditions create a linux
    branch.  #else/#elif on a linux branch switches it off (those lines run on
    QNX, not Linux).
    """
    stack = []  # [is_linux, branch_active]
    states = []
    for line in lines:
        states.append(any(f[0] and f[1] for f in stack))
        match = _LINUX_GUARD_RE.match(line.strip())
        if not match:
            continue
        keyword, rest = match.group("kw"), match.group("rest")
        if keyword in ("ifdef", "ifndef", "if"):
            is_linux = False
            if keyword != "ifndef" and _LINUX_MACRO_RE.search(rest):
                negated = re.match(r"\s*[!(]", rest) or re.search(
                    r"!\s*defined\s*\(\s*__linux__", rest
                )
                is_linux = not negated
            stack.append([is_linux, True])
        elif keyword in ("else", "elif"):
            if stack and stack[-1][0]:
                stack[-1][1] = False
        elif keyword == "endif":
            if stack:
                stack.pop()
    return states


_UNDEF_LINE_RE = re.compile(r"[ \t]*#[ \t]*undef\b")


def _strip_header_noise(text):
    """Return header text as the preprocessor would effectively see it.

    Symbol checks must not count a mention inside a C comment as a
    declaration (``/* #define SA_RESTART ... */``), and an ``#undef SYMBOL``
    line deliberately removes a macro the header may still name elsewhere.
    Block comments are replaced by their newlines so offsets keep their
    line structure.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            if end == -1:
                break
            i = end  # keep the newline itself
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            segment = text[i : n if end == -1 else end + 2]
            out.append("\n" * segment.count("\n"))
            i = n if end == -1 else end + 2
        else:
            out.append(text[i])
            i += 1
    return "".join(
        line
        for line in "".join(out).splitlines(keepends=True)
        if not _UNDEF_LINE_RE.match(line)
    )


def _line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def _first_matches(text, patterns, guard_states, kind="pattern", min_size=0):
    """Earliest qualifying match inside and outside a __linux__ guard.

    Returns a list of (line, guarded) pairs, at most one per guard state, so a
    guarded use cannot hide an unguarded one (they are reported separately).
    """
    best = {}
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.MULTILINE):
            if kind == "array_size" and int(match.group(1)) < min_size:
                continue
            line = _line_of(text, match.start())
            guarded = (
                guard_states[line - 1] if line - 1 < len(guard_states) else False
            )
            if guarded not in best or line < best[guarded][0]:
                best[guarded] = (line, guarded)
    return [best[key] for key in sorted(best)]


def _make_finding(path, line, rule, guarded=False, extra=""):
    explanation = rule.explanation
    if extra:
        explanation = explanation + " " + extra
    severity = rule.severity
    if guarded:
        explanation += " (inside __linux__ guard)"
        severity = INFO
    return Finding(
        path=str(path),
        line=line,
        rule_id=rule.id,
        title=rule.title,
        severity=severity,
        confidence=rule.confidence,
        explanation=explanation,
        fix=rule.fix,
        guarded=guarded,
    )


def collect_link_flags(build_texts):
    """Collect lower-case library names from all build files in the project."""
    flags = set()
    for text in build_texts:
        for match in _LINK_FLAG_RE.finditer(text):
            flags.add(match.group(1).lower())
        for match in _CMAKE_TLL_RE.finditer(text):
            for token in re.split(r"[\s;]+", match.group(1)):
                token = token.strip().lower()
                if (
                    not token
                    or token in _CMAKE_TLL_SKIP
                    or token.startswith("$")
                    or "::" in token
                ):
                    continue
                flags.add(token)
    return flags


def _scan_rule(rule, path, text, guard_states):
    """Apply one rule to one file's text; return its findings."""
    if rule.kind == "pair":
        if not re.search(rule.pair_pattern, text, re.MULTILINE):
            return []
        hits = _first_matches(text, rule.patterns, guard_states)
    else:
        hits = _first_matches(
            text,
            rule.patterns,
            guard_states,
            kind=rule.kind,
            min_size=rule.min_size,
        )
    return [_make_finding(path, line, rule, guarded=guarded) for line, guarded in hits]


def _link_findings(rule, code_texts, link_flags, build_text):
    """Cross-file link/static rules: report at the first use site."""
    if rule.kind == "link":
        if rule.link_flag.lower() in link_flags:
            return []
        extra = (
            "No `-l %s` was found in this project's build files." % rule.link_flag
        )
    elif rule.kind == "static":
        if not re.search(r"(?<![\w-])-static\b", build_text):
            return []
        extra = "This project links with `-static`."
    else:
        return []
    for path, text in code_texts:
        hits = _first_matches(text, rule.patterns, [False] * (text.count("\n") + 1))
        if hits:
            return [_make_finding(path, hits[0][0], rule, extra=extra)]
    return []


class Sdp:
    """Self-verification against an installed QNX SDP tree.

    ``root`` is the directory containing ``target/`` and ``host/``; headers are
    read from ``target/qnx/usr/include`` and libraries from
    ``target/qnx/<arch>/lib``.
    """

    def __init__(self, root, arch="aarch64le"):
        self.root = Path(root)
        self.arch = arch
        self.include_dir = self.root / "target" / "qnx" / "usr" / "include"
        self.lib_dir = self.root / "target" / "qnx" / arch / "lib"
        self._header_cache = {}
        self._symbol_cache = {}

    def is_valid(self):
        return self.include_dir.is_dir()

    def _header_text(self, rel_path):
        if rel_path not in self._header_cache:
            path = self.include_dir / rel_path
            try:
                self._header_cache[rel_path] = path.read_text(errors="replace")
            except OSError:
                self._header_cache[rel_path] = None
        return self._header_cache[rel_path]

    def _symbol_text(self, rel_path):
        """Header text with comments and ``#undef`` lines removed."""
        if rel_path not in self._symbol_cache:
            text = self._header_text(rel_path)
            self._symbol_cache[rel_path] = (
                None if text is None else _strip_header_noise(text)
            )
        return self._symbol_cache[rel_path]

    def _lib_present(self, name):
        path = self.lib_dir / name
        return path.exists() or path.is_symlink()

    def status(self, rule):
        """Return verified | contradicted | unchecked for one rule."""
        kind, arg = rule.check_kind, rule.check_arg
        if not kind:
            return "unchecked"
        if kind == "header_absent":
            return "contradicted" if self._header_text(arg) is not None else "verified"
        if kind == "header_present":
            return "verified" if self._header_text(arg) is not None else "contradicted"
        if kind == "lib_present":
            return "verified" if self._lib_present(arg) else "contradicted"
        if kind == "lib_absent":
            return "contradicted" if self._lib_present(arg) else "verified"
        if kind in ("symbol_absent_in_header", "symbol_present_in_header"):
            header, _, symbol = arg.partition(":")
            text = self._symbol_text(header)
            if text is None:
                found = False
            else:
                found = re.search(r"\b%s\b" % re.escape(symbol), text) is not None
            if kind == "symbol_absent_in_header":
                return "contradicted" if found else "verified"
            return "verified" if found else "contradicted"
        return "unchecked"


def _apply_sdp(findings, sdp):
    """Annotate findings with their SDP status; downgrade contradictions."""
    annotated = []
    for finding in findings:
        rule = RULES_BY_ID[finding.rule_id]
        status = sdp.status(rule)
        if status == "contradicted":
            finding = replace(
                finding,
                severity=INFO,
                sdp_status="contradicted",
                explanation=finding.explanation
                + " (SDP check: claim contradicted by installed SDP, downgraded)",
            )
        else:
            finding = replace(finding, sdp_status=status)
        annotated.append(finding)
    return annotated


def scan(project_dir, sdp=None, arch="aarch64le", probe=False):
    """Scan *project_dir* and return a ScanResult.

    When *sdp* is given it must point at an SDP root (or an Sdp instance); each
    finding is then self-verified against that installation.  With *probe*
    true the installed qcc is asked to compile/link a minimal probe for every
    finding whose rule has one; that requires an SDP.
    """
    root = Path(project_dir)
    verifier = sdp if isinstance(sdp, Sdp) else (Sdp(sdp, arch) if sdp else None)
    if probe and verifier is None:
        raise ValueError("--probe requires a QNX SDP")
    sources = []  # (path, is_build, text)
    for path, is_build in discover_files(root):
        text = _read_text(path)
        if text is not None:
            sources.append((path, is_build, text))

    code_texts = [(p, t) for p, is_build, t in sources if not is_build]
    build_texts = [t for _p, is_build, t in sources if is_build]
    link_flags = collect_link_flags(build_texts)
    build_text = "\n".join(build_texts)

    findings = []
    for path, is_build, text in sources:
        if is_build:
            guard_states = [False] * (text.count("\n") + 1)
        else:
            guard_states = _linux_guard_map(text.splitlines())
        for rule in RULES:
            if rule.kind in ("link", "static"):
                continue
            if rule.scope == "build" and not is_build:
                continue
            if rule.scope == "code" and is_build:
                continue
            findings.extend(_scan_rule(rule, path, text, guard_states))

    for rule in RULES:
        if rule.kind in ("link", "static"):
            findings.extend(_link_findings(rule, code_texts, link_flags, build_text))

    findings = _dedupe(findings)
    if verifier is not None:
        findings = _apply_sdp(findings, verifier)
    probe_report = None
    if probe:
        findings, probe_report = run_probes(findings, verifier.root, arch)
    return ScanResult(
        root=str(root),
        findings=findings,
        files_scanned=len(sources),
        sdp=verifier,
        probe=probe_report,
    )


def _dedupe(findings):
    """Keep one finding per (file, rule, guarded) at its first line.

    Guarded and unguarded hits stay separate so a real blocker is never hidden
    by an earlier `#ifdef __linux__` occurrence.
    """
    seen = {}
    for finding in findings:
        key = (finding.path, finding.rule_id, finding.guarded)
        if key not in seen or finding.line < seen[key].line:
            seen[key] = finding
    return sorted(
        seen.values(), key=lambda f: (f.path, f.line, f.rule_id)
    )
