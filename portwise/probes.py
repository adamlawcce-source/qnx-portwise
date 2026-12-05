"""qcc compile/link probes for qnx-portwise.

Some rule claims can be tested by the real cross compiler instead of a header
grep: either by compiling a minimal program that should be rejected (the API
does not exist / the library is not there), or by compiling one that should be
accepted once the rule's remedy is applied (a link rule's missing flag).

The table below is deliberately plain data, one entry per rule key, so an
auditor can read every probe and compare it with the rule it backs:

``must-fail``
    The probe must NOT compile+link.  A non-zero qcc exit is ``proven``;
    a zero exit is ``contradicted`` (the installed SDP contradicts the rule).

``must-succeed``
    The probe is the rule's own remedy (e.g. inotify + ``-l fsnotify``).  A
    zero exit is ``proven`` (the suggested link flag works on this SDP); a
    non-zero exit is ``contradicted`` (the remedy did not work, so the rule's
    advice is not confirmed).

Any failure to *run* qcc at all (missing binary, broken license, timeout) is
an ``error`` and never counts as proof.
"""

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

from .rules import RULES_BY_ID

QCC_REL = os.path.join("host", "linux", "x86_64", "usr", "bin", "qcc")
VARIANTS = {
    "aarch64le": "gcc_ntoaarch64le",
    "x86_64": "gcc_ntox86_64",
}
DEFAULT_TIMEOUT = 30

#: Trivial program used to prove the toolchain itself works before trusting a
#: probe's non-zero exit.  Spelled exactly this way so tests can fake it.
CONTROL_SOURCE = "int main(void) { return 0; }\n"

MUST_FAIL = "must-fail"
MUST_SUCCEED = "must-succeed"


@dataclass(frozen=True)
class Probe:
    key: str             # rule key (see rules.py)
    kind: str            # MUST_FAIL | MUST_SUCCEED
    source: str
    flags: tuple = ()    # extra qcc arguments, e.g. ("-l", "socket")
    displays: str = ""   # what the probe demonstrates, for notes/README


def _p(key, kind, source, flags=(), displays=""):
    return Probe(key=key, kind=kind, source=source, flags=tuple(flags),
                 displays=displays)


PROBES = {
    probe.key: probe
    for probe in (
        # --- event loops / fd notification: the API or header is absent ---
        _p("epoll", MUST_FAIL,
           "#include <sys/epoll.h>\n"
           "int main(void) { return epoll_create1(0); }\n"),
        _p("timerfd", MUST_FAIL,
           "#include <sys/timerfd.h>\n"
           "int main(void) { return timerfd_create(0, 0); }\n"),
        _p("signalfd", MUST_FAIL,
           "#include <sys/signalfd.h>\n"
           "int main(void) { return signalfd(-1, 0, 0); }\n"),
        _p("eventfd", MUST_FAIL,
           "#include <sys/eventfd.h>\n"
           "int main(void) { return eventfd(0, 0); }\n"),
        _p("io_uring", MUST_FAIL,
           "#include <liburing.h>\n"
           "int main(void) { return 0; }\n"),

        # --- filesystem / system info ---
        _p("udev", MUST_FAIL,
           "#include <libudev.h>\n"
           "int main(void) { return 0; }\n"),
        _p("systemd", MUST_FAIL,
           "#include <systemd/sd-daemon.h>\n"
           "int main(void) { return sd_notify(0, \"x\"); }\n"),
        _p("netlink", MUST_FAIL,
           "#include <linux/netlink.h>\n"
           "int main(void) { return 0; }\n"),
        _p("evdev", MUST_FAIL,
           "#include <linux/input.h>\n"
           "int main(void) { return 0; }\n"),
        _p("fbdev", MUST_FAIL,
           "#include <linux/fb.h>\n"
           "int main(void) { return 0; }\n"),
        _p("drm", MUST_FAIL,
           "#include <xf86drm.h>\n"
           "int main(void) { return 0; }\n"),
        _p("alsa", MUST_FAIL,
           "#include <alsa/asoundlib.h>\n"
           "int main(void) { return 0; }\n"),
        _p("linux-headers", MUST_FAIL,
           "#include <linux/version.h>\n"
           "int main(void) { return 0; }\n"),

        # --- process / thread / scheduling ---
        _p("clone", MUST_FAIL,
           "#include <sched.h>\n"
           "int main(void) { return clone(0, 0, 0, 0); }\n"),
        _p("prctl", MUST_FAIL,
           "#include <sys/prctl.h>\n"
           "int main(void) { return prctl(0, 0, 0, 0, 0); }\n"),
        _p("cpu-affinity", MUST_FAIL,
           "#include <sched.h>\n"
           "int main(void) { cpu_set_t s; CPU_ZERO(&s); return 0; }\n"),
        _p("sched-deadline", MUST_FAIL,
           "#include <sched.h>\n"
           "int main(void) { return SCHED_DEADLINE; }\n"),
        _p("futex", MUST_FAIL,
           "#include <linux/futex.h>\n"
           "int main(void) { return 0; }\n"),
        _p("getcpu", MUST_FAIL,
           "#include <sched.h>\n"
           "int main(void) { return getcpu(0, 0, 0); }\n"),
        _p("sigev-thread-id", MUST_FAIL,
           "#include <signal.h>\n"
           "int main(void) { return SIGEV_THREAD_ID; }\n"),
        _p("syscall", MUST_FAIL,
           "#include <sys/syscall.h>\n"
           "int main(void) { return 0; }\n"),
        _p("syscall-gettid", MUST_FAIL,
           "#include <sys/process.h>\n"
           "int main(void) { return syscall(SYS_gettid); }\n"),
        _p("backtrace", MUST_FAIL,
           "#include <execinfo.h>\n"
           "int main(void) { return 0; }\n"),

        # --- memory / IPC ---
        _p("memfd", MUST_FAIL,
           "#include <sys/mman.h>\n"
           "int main(void) { return memfd_create(\"probe\", 0); }\n"),
        # The headers declare SysV IPC names but disable them, so the probe
        # must CALL the function and fail at link, not just include the header.
        _p("sysv-ipc", MUST_FAIL,
           "#include <sys/msg.h>\n"
           "int main(void) { return (int)msgget(0, 0600); }\n"),
        _p("mmap-flags", MUST_FAIL,
           "#include <sys/mman.h>\n"
           "int main(void) { return (int)MAP_POPULATE; }\n"),

        # --- sockets ---
        # Declared in sys/socket.h, but io-sock's libsocket does not export it,
        # so this must fail at link even with -l socket.
        _p("sendfile", MUST_FAIL,
           "#include <sys/socket.h>\n"
           "int main(void) { return (int)sendfile(1, 0, 0, 0, 0, 0, 0); }\n",
           flags=("-l", "socket")),

        # --- build flags: the library itself must be absent ---
        _p("librt", MUST_FAIL, CONTROL_SOURCE, flags=("-lrt",)),
        _p("libdl", MUST_FAIL, CONTROL_SOURCE, flags=("-ldl",)),
        _p("libpthread", MUST_FAIL, CONTROL_SOURCE, flags=("-lpthread",)),

        # --- positive controls: the rule's remedy must work ---
        _p("inotify-link", MUST_SUCCEED,
           "#include <sys/inotify.h>\n"
           "int main(void) { return inotify_init1(0); }\n",
           flags=("-l", "fsnotify")),
        _p("socket-link", MUST_SUCCEED,
           "#include <sys/socket.h>\n"
           "int main(void) { return socket(2, 1, 0); }\n",
           flags=("-l", "socket")),
        _p("regex-link", MUST_SUCCEED,
           "#include <regex.h>\n"
           "int main(void) { regex_t r; return regcomp(&r, \"a\", 0); }\n",
           flags=("-l", "regex")),
    )
}


class ProbeReport:
    """Outcome of one probe run: an environment error, if any, else nothing."""

    def __init__(self, error=""):
        self.error = error

    def summary(self, findings, arch):
        proven = sum(1 for f in findings if f.probe_status == "proven")
        contradicted = sum(
            1 for f in findings if f.probe_status == "contradicted"
        )
        errors = sum(1 for f in findings if f.probe_status == "error")
        line = (
            "qcc probes (%s): %d proven, %d contradicted, %d errors"
            % (arch, proven, contradicted, errors)
        )
        if self.error:
            line += " \u2014 " + self.error
        return line


def qcc_path(sdp_root):
    return os.path.join(str(sdp_root), QCC_REL)


def probe_keys(findings):
    """Unique rule keys with a probe spec, in rule-table order."""
    keys = []
    seen = set()
    for finding in findings:
        rule = RULES_BY_ID[finding.rule_id]
        if rule.key in PROBES and rule.key not in seen:
            seen.add(rule.key)
            keys.append(rule.key)
    prefix = {rule.key: index for index, rule in enumerate(RULES_BY_ID.values())}
    return sorted(keys, key=lambda key: prefix[key])


def _run(qcc, variant, env, workdir, name, source, flags, timeout):
    """Run one probe; return (exit code or None, combined output)."""
    src = os.path.join(workdir, name + ".c")
    exe = os.path.join(workdir, name)
    try:
        with open(src, "w") as handle:
            handle.write(source)
    except OSError as exc:
        return None, "could not write probe source: %s" % exc
    command = [qcc, "-V" + variant, src] + list(flags) + ["-o", exe]
    try:
        proc = subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, "timed out after %ss" % timeout
    except OSError as exc:
        return None, "could not run qcc: %s" % exc
    output = proc.stdout.decode("utf-8", errors="replace")
    return proc.returncode, output


def _tail(output, limit=300):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    text = lines[-1] if lines else "no output"
    return text[:limit]


def run_probes(findings, sdp_root, arch, timeout=DEFAULT_TIMEOUT):
    """Attach probe verdicts to *findings*; return (findings, ProbeReport).

    One probe per rule per scan, shared by every finding of that rule.  The
    findings are returned as new objects, never dropped.
    """
    report = ProbeReport()
    keys = probe_keys(findings)
    if not keys:
        return list(findings), report

    # qcc spawns cc1 with paths derived from QNX_HOST/QNX_TARGET; a relative
    # SDP root breaks once the compiler changes directory, so absolutize.
    sdp_root = os.path.abspath(str(sdp_root))
    qcc = qcc_path(sdp_root)
    variant = VARIANTS.get(arch)
    verdicts = {}

    def fail_all(message):
        report.error = message
        for key in keys:
            verdicts[key] = ("error", message)

    if variant is None:
        fail_all("unsupported architecture: %s" % arch)
        return _annotate(findings, verdicts), report
    if not (os.path.isfile(qcc) and os.access(qcc, os.X_OK)):
        fail_all("qcc not found at %s" % qcc)
        return _annotate(findings, verdicts), report

    env = os.environ.copy()
    env["QNX_HOST"] = os.path.join(str(sdp_root), "host", "linux", "x86_64")
    env["QNX_TARGET"] = os.path.join(str(sdp_root), "target", "qnx")

    workdir = tempfile.mkdtemp(prefix="portwise-probe-")
    try:
        code, output = _run(
            qcc, variant, env, workdir, "control",
            CONTROL_SOURCE, (), timeout,
        )
        if code != 0:
            fail_all(
                "toolchain control compile failed (%s)"
                % _tail(output if output else "qcc did not run")
            )
            return _annotate(findings, verdicts), report

        for key in keys:
            probe = PROBES[key]
            code, output = _run(
                qcc, variant, env, workdir, key.replace("-", "_"),
                probe.source, probe.flags, timeout,
            )
            if code is None:
                verdicts[key] = ("error", output)
            elif probe.kind == MUST_FAIL:
                if code == 0:
                    verdicts[key] = ("contradicted", "probe linked successfully")
                else:
                    verdicts[key] = ("proven", _tail(output))
            else:  # MUST_SUCCEED
                if code == 0:
                    verdicts[key] = ("proven", "probe linked successfully")
                else:
                    verdicts[key] = (
                        "contradicted",
                        "probe with the suggested flags failed: %s"
                        % _tail(output),
                    )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    return _annotate(findings, verdicts), report


def _annotate(findings, verdicts):
    from dataclasses import replace

    annotated = []
    for finding in findings:
        probe = PROBES.get(RULES_BY_ID[finding.rule_id].key)
        if probe is None:
            annotated.append(finding)
            continue
        verdict, detail = verdicts.get(
            RULES_BY_ID[finding.rule_id].key, ("error", "probe did not run")
        )
        if verdict == "proven":
            annotated.append(replace(finding, probe_status="proven"))
        elif verdict == "contradicted":
            if probe.kind == MUST_SUCCEED:
                note = (
                    " (qcc probe: linking with `%s` failed against this SDP, "
                    "so the suggested fix was not confirmed)"
                    % " ".join(probe.flags)
                )
            else:
                note = (
                    " (qcc probe: compiled and linked successfully against "
                    "this SDP, so this does not block the build)"
                )
            annotated.append(
                replace(
                    finding,
                    severity="info",
                    probe_status="contradicted",
                    explanation=finding.explanation + note,
                )
            )
        else:
            annotated.append(
                replace(
                    finding,
                    probe_status="error",
                    explanation=finding.explanation
                    + " (qcc probe could not run: %s)" % detail,
                )
            )
    return annotated
