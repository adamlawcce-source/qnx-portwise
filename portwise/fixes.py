"""Safe, mechanical auto-fixes for qnx-portwise build files.

Only files the scanner already treats as build files are edited, and only in
ways that are mechanical and reversible:

* remove ``-lrt`` / ``-ldl`` / ``-lpthread`` tokens from Makefile-style link
  lines (rules QNX041-QNX043),
* append ``-l fsnotify`` / ``-l socket`` / ``-l regex`` when the matching
  cross-file link rule fired and a Makefile link variable exists,
* bump ``-std=c++11/14`` and ``CMAKE_CXX_STANDARD 11/14`` to 17.

C/C++ sources are never rewritten, untouched lines are never reformatted,
file permissions and line endings are preserved, no ``.bak`` files are left
behind, and the same plan run twice produces no second change.
"""

import difflib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rules import RULES_BY_ID

REMOVE_FLAGS = {
    "librt": "-lrt",
    "libdl": "-ldl",
    "libpthread": "-lpthread",
}

ADD_FLAGS = {
    "inotify-link": "fsnotify",
    "socket-link": "socket",
    "regex-link": "regex",
}

#: Rules the scanner can fix but this module deliberately leaves alone, with the
#: reason printed by --fix.
NOT_AUTO_FIXED = {
    "pkg-config": (
        "pkg-config needs a toolchain/sysroot configuration, not a safe "
        "mechanical text edit"
    ),
}

_ASSIGN_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P<op>[ \t]*[:?+]?=)"
)
_CMAKE_TLL_RE = re.compile(r"target_link_libraries\s*\(([^)]*)\)", re.S)
_CMAKE_SKIP = {
    "public", "private", "interface", "debug", "optimized", "general",
}
_LIBS_USE_RE = re.compile(r"\$[({](?:LDLIBS|LIBS)[)}]")
_CXX_FLAG_RE = re.compile(r"-std=(gnu\+\+|c\+\+)(11|14)\b")
_CXX_CMAKE_RE = re.compile(r"(\bCMAKE_CXX_STANDARD[ \t]+)\"?1[14]\"?\b")


@dataclass
class FileChange:
    path: Path
    old_text: str
    new_text: str
    descriptions: list = field(default_factory=list)

    @property
    def changed(self):
        return self.old_text != self.new_text


@dataclass
class FixPlan:
    changes: list = field(default_factory=list)
    skipped: list = field(default_factory=list)  # (rule key, reason)

    def __bool__(self):
        return bool(self.changes)


def _read(path):
    """Read a build file byte-for-byte (line endings included)."""
    return path.read_bytes().decode("utf-8", "surrogateescape")


def _remove_flag(text, flag):
    """Remove every standalone *flag* token from Makefile-style lines."""
    pattern = re.compile(r"[ \t]*(?<![\w-])%s\b" % re.escape(flag))
    out = []
    changed = False
    for line in text.splitlines(keepends=True):
        new = pattern.sub("", line)
        if new != line:
            changed = True
            # Do not leave trailing blanks before the newline.
            new = re.sub(r"[ \t]+(\r?\n)$", r"\1", new)
        out.append(new)
    return "".join(out), changed


def _libs_assignment(lines):
    for index, line in enumerate(lines):
        if line.endswith("\\\n") or line.rstrip().endswith("\\"):
            continue
        match = _ASSIGN_RE.match(line)
        if match and match.group("name").upper().endswith("LIBS"):
            return index, match
    return None, None


def _add_flag_to_makefile(text, flag):
    """Append ``-l flag`` to the first LIBS/LDLIBS assignment, if safe."""
    lines = text.splitlines(keepends=True)
    index, match = _libs_assignment(lines)
    if index is not None:
        line = lines[index]
        end = len(line.rstrip("\r\n"))
        line = line[:end] + " -l " + flag + line[end:]
        lines[index] = line
        return "".join(lines), "appended `-l %s` to %s" % (
            flag, match.group("name"),
        )
    if _LIBS_USE_RE.search(text):
        if not re.search(r"(?<![\w-])-l\s*%s\b" % re.escape(flag), text):
            suffix = "" if text.endswith("\n") else "\n"
            return (
                text + suffix + "LIBS += -l " + flag + "\n",
                "added `LIBS += -l %s` for the link rule" % flag,
            )
        return text, ""
    return text, ""


def _add_flag_to_cmake(text, flag):
    match = _CMAKE_TLL_RE.search(text)
    if not match:
        return text, ""
    body = match.group(1) + " " + flag
    return (
        text[: match.start(1)] + body + text[match.end(1):],
        "appended `%s` to the first target_link_libraries()" % flag,
    )


def _bump_cxx(text):
    new = _CXX_FLAG_RE.sub(r"-std=\g<1>17", text)
    new = _CXX_CMAKE_RE.sub(r"\g<1>17", new)
    return new


def _build_files(project):
    from .scanner import is_build_file

    found = []
    for dirpath, dirnames, filenames in os.walk(project):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            if is_build_file(name):
                found.append(Path(dirpath) / name)
    return found


def _pick_addition_target(build_files):
    """Makefile first (its link variables are explicit), then CMake."""
    makefiles = [p for p in build_files if "CMakeLists.txt" not in p.name]
    cmakes = [p for p in build_files if p.name == "CMakeLists.txt"]
    return (makefiles or cmakes or [None])[0]


def plan_fixes(result):
    """Compute the safe fixes for a ScanResult without touching disk."""
    project = Path(result.root)
    build_files = _build_files(project)
    texts = {}
    planned = {}
    descriptions = {}
    skipped = []
    seen = set()

    def current(path):
        if path not in texts:
            texts[path] = _read(path)
        return planned.get(path, texts[path])

    blocker_findings = sorted(
        (f for f in result.findings if f.severity == "blocker"),
        key=lambda f: (f.path, f.line, f.rule_id),
    )
    for finding in blocker_findings:
        rule = RULES_BY_ID[finding.rule_id]
        key = rule.key

        if key in REMOVE_FLAGS:
            path = Path(finding.path)
            if (key, path) in seen:
                continue
            seen.add((key, path))
            flag = REMOVE_FLAGS[key]
            new_text, changed = _remove_flag(current(path), flag)
            if changed:
                planned[path] = new_text
                descriptions.setdefault(path, []).append(
                    "removed `%s` from the link line" % flag
                )
            else:
                skipped.append((key, "%s no longer contains `%s`" % (
                    path.name, flag,
                )))
            continue

        if key in ADD_FLAGS:
            if key in {k for k, _ in skipped}:
                continue
            if finding.sdp_status == "contradicted":
                skipped.append((
                    key,
                    "the installed SDP contradicts this rule, so adding the "
                    "flag was not attempted",
                ))
                continue
            target = _pick_addition_target(build_files)
            if target is None:
                skipped.append((key, "no build file exists to edit"))
                continue
            flag = ADD_FLAGS[key]
            if (key, target) in seen:
                continue
            seen.add((key, target))
            text = current(target)
            if target.name == "CMakeLists.txt":
                new_text, note = _add_flag_to_cmake(text, flag)
            else:
                new_text, note = _add_flag_to_makefile(text, flag)
            if new_text != text and note:
                planned[target] = new_text
                descriptions.setdefault(target, []).append(note)
            else:
                skipped.append((
                    key,
                    "could not add `-l %s` mechanically to %s"
                    % (flag, target.name),
                ))
            continue

        if key == "cxx-standard":
            path = Path(finding.path)
            if (key, path) in seen:
                continue
            seen.add((key, path))
            new_text = _bump_cxx(current(path))
            if new_text != current(path):
                planned[path] = new_text
                descriptions.setdefault(path, []).append(
                    "raised the C++ standard to C++17"
                )
            continue

        if key in NOT_AUTO_FIXED and key not in {k for k, _ in skipped}:
            skipped.append((key, NOT_AUTO_FIXED[key]))

    changes = []
    for path in sorted(planned, key=str):
        if planned[path] != texts[path]:
            changes.append(
                FileChange(
                    path=path,
                    old_text=texts[path],
                    new_text=planned[path],
                    descriptions=descriptions.get(path, []),
                )
            )
    return FixPlan(changes=changes, skipped=skipped)


def format_plan(plan, root):
    """Render a plan as unified diffs (used by --dry-run)."""
    lines = []
    for change in plan.changes:
        rel = os.path.relpath(str(change.path), root).replace(os.sep, "/")
        diff = difflib.unified_diff(
            change.old_text.splitlines(keepends=True),
            change.new_text.splitlines(keepends=True),
            fromfile="a/" + rel,
            tofile="b/" + rel,
        )
        for line in diff:
            if not line.endswith("\n"):
                line += "\n\\ No newline at end of file\n"
            lines.append(line)
    for key, reason in plan.skipped:
        lines.append("# skipped %s: %s\n" % (key, reason))
    return "".join(lines)


def apply_fixes(plan):
    """Write every planned change, preserving mode; return the changes."""
    applied = []
    for change in plan.changes:
        change.path.write_bytes(
            change.new_text.encode("utf-8", "surrogateescape")
        )
        applied.append(change)
    return applied
