"""Tests for qnx-portwise against samples, a fake SDP and the output formats."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from portwise.rules import RULES, RULES_BY_ID  # noqa: E402
from portwise.scanner import scan  # noqa: E402

LINUXY = ROOT / "samples" / "linuxy-app"
CLEAN = ROOT / "samples" / "clean-posix-app"

RULES_BY_KEY = {rule.key: rule for rule in RULES}

# KB rows the linuxy sample must trip: epoll(1), timerfd(2), /proc(8),
# systemd(12), inotify link(6), socket link(35), -lrt(41), -ldl(42),
# -lpthread(43).
LINUXY_BLOCKER_KEYS = [
    "epoll",
    "timerfd",
    "linux-procfs",
    "systemd",
    "inotify-link",
    "socket-link",
    "librt",
    "libdl",
    "libpthread",
]


def build_fake_sdp(root):
    """Minimal SDP tree for tests: never touches the real installation."""
    include = root / "target" / "qnx" / "usr" / "include"
    (include / "sys").mkdir(parents=True)
    # inotify exists (rule 6 is about the library, not the header)
    (include / "sys" / "inotify.h").write_text("/* fake inotify */\n")
    # planted so the SDP contradicts rule 2's "timerfd absent" claim
    (include / "sys" / "timerfd.h").write_text("/* planted by test */\n")
    lib = root / "target" / "qnx" / "aarch64le" / "lib"
    lib.mkdir(parents=True)
    for name in ("libfsnotify.so", "libsocket.so", "libregex.so"):
        (lib / name).write_text("")
    # no librt.so / libdl.so / libpthread.so, matching a real SDP


class LinuxySampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(LINUXY)
        cls.blockers = [
            f for f in cls.result.findings if f.severity == "blocker"
        ]

    def test_expected_blockers_present(self):
        blocker_rule_ids = {f.rule_id for f in self.blockers}
        for key in LINUXY_BLOCKER_KEYS:
            rule = RULES_BY_KEY[key]
            with self.subTest(key=key):
                self.assertIn(
                    rule.id,
                    blocker_rule_ids,
                    "%s (%s) not reported as blocker" % (rule.id, rule.title),
                )

    def test_guarded_epoll_is_info(self):
        epoll = RULES_BY_KEY["epoll"]
        guarded = [
            f
            for f in self.result.findings
            if f.rule_id == epoll.id and f.guarded
        ]
        self.assertEqual(len(guarded), 1)
        self.assertEqual(guarded[0].severity, "info")
        # The unguarded include/use is still a blocker.
        self.assertTrue(
            any(
                f.rule_id == epoll.id and f.severity == "blocker"
                for f in self.result.findings
            )
        )

    def test_missing_flag_findings_name_the_flag(self):
        for key, flag in (("inotify-link", "fsnotify"), ("socket-link", "socket")):
            rule = RULES_BY_KEY[key]
            finding = next(
                f
                for f in self.result.findings
                if f.rule_id == rule.id and f.severity == "blocker"
            )
            self.assertIn("-l %s" % flag, finding.explanation)

    def test_cxx14_and_uname_and_pkgconfig_reported(self):
        keys = {RULES_BY_ID[f.rule_id].key for f in self.result.findings}
        self.assertIn("cxx-standard", keys)
        self.assertIn("uname-platform", keys)
        self.assertIn("pkg-config", keys)


class CleanSampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(CLEAN)

    def test_zero_blockers_and_warnings(self):
        self.assertEqual(
            [f for f in self.result.findings if f.severity == "blocker"], []
        )
        self.assertEqual(
            [f for f in self.result.findings if f.severity == "warning"], []
        )

    def test_no_findings_at_all(self):
        self.assertEqual(
            self.result.findings,
            [],
            "clean sample should be clean: %s"
            % [(f.rule_id, f.path, f.line) for f in self.result.findings],
        )


class SdpVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdp_root = Path(tempfile.mkdtemp(prefix="portwise-fake-sdp-"))
        build_fake_sdp(cls.sdp_root)
        cls.result = scan(LINUXY, sdp=cls.sdp_root)
        cls.by_rule = {}
        for finding in cls.result.findings:
            cls.by_rule.setdefault(
                RULES_BY_ID[finding.rule_id].key, []
            ).append(finding)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.sdp_root, ignore_errors=True)

    def test_epoll_and_inotify_verified(self):
        epoll = [
            f for f in self.by_rule["epoll"] if f.severity == "blocker"
        ][0]
        self.assertEqual(epoll.sdp_status, "verified")
        inotify = self.by_rule["inotify-link"][0]
        self.assertEqual(inotify.sdp_status, "verified")

    def test_librt_absence_verified(self):
        self.assertEqual(self.by_rule["librt"][0].sdp_status, "verified")

    def test_contradicted_rule_is_downgraded(self):
        timerfd = self.by_rule["timerfd"][0]
        self.assertEqual(timerfd.sdp_status, "contradicted")
        self.assertEqual(timerfd.severity, "info")
        self.assertIn("claim contradicted by installed SDP", timerfd.explanation)
        # finding is kept, never silently dropped
        self.assertTrue(self.by_rule["timerfd"])

    def test_counts_and_sdp_identity(self):
        self.assertGreater(self.result.sdp_verified_count, 0)
        self.assertEqual(self.result.sdp_contradicted_count, 1)
        self.assertEqual(self.result.sdp.arch, "aarch64le")
        self.assertEqual(self.result.sdp.root, self.sdp_root)

    def test_unchecked_rule_has_no_spec(self):
        for finding in self.by_rule["linux-procfs"]:
            self.assertEqual(finding.sdp_status, "unchecked")


def build_symbol_sdp(root):
    """Fake SDP with the two real 8.0 header traps for symbol checks."""
    include = root / "target" / "qnx" / "usr" / "include"
    include.mkdir(parents=True)
    # SA_RESTART appears only inside a comment: not defined.
    (include / "signal.h").write_text(
        "/* #define SA_RESTART      0x0040 (not supported yet) */\n"
        "#define SA_NOCLDSTOP 0x0001\n"
    )
    # IOV_MAX is defined and then deliberately undefined.
    (include / "limits.h").write_text(
        "#define _XOPEN_IOV_MAX\t16\n"
        "#undef IOV_MAX\t            /*\t_XOPEN_IOV_MAX */\n"
    )
    (root / "target" / "qnx" / "aarch64le" / "lib").mkdir(parents=True)


class SymbolCheckRegressionTests(unittest.TestCase):
    """Comments and #undef lines must not count as a declared symbol."""

    @classmethod
    def setUpClass(cls):
        cls.tempdir = Path(tempfile.mkdtemp(prefix="portwise-symbol-"))
        cls.sdp_root = cls.tempdir / "sdp"
        build_symbol_sdp(cls.sdp_root)
        cls.project = cls.tempdir / "app"
        cls.project.mkdir()
        (cls.project / "use.c").write_text(
            "#include <signal.h>\n"
            "#include <limits.h>\n"
            "static void handler(int s) { (void)s; }\n"
            "int flags(void) { return SA_RESTART; }\n"
            "int max_iov(void) { return IOV_MAX; }\n"
        )
        cls.result = scan(cls.project, sdp=cls.sdp_root)
        cls.by_key = {}
        for finding in cls.result.findings:
            cls.by_key.setdefault(
                RULES_BY_ID[finding.rule_id].key, []
            ).append(finding)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tempdir, ignore_errors=True)

    def test_commented_symbol_is_not_defined(self):
        findings = self.by_key["sa-restart"]
        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual(finding.sdp_status, "verified")
            self.assertNotEqual(finding.severity, "blocker")
            self.assertNotIn(
                "claim contradicted by installed SDP", finding.explanation
            )

    def test_undef_symbol_is_not_defined(self):
        findings = self.by_key["iov-max"]
        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual(finding.sdp_status, "verified")
            self.assertNotIn(
                "claim contradicted by installed SDP", finding.explanation
            )

    def test_no_contradicted_findings(self):
        self.assertEqual(self.result.sdp_contradicted_count, 0)
        self.assertEqual(
            self.result.sdp_verified_count, len(self.result.findings)
        )


class SoftenedRuleTests(unittest.TestCase):
    """KB 30/32/36: claims now match the real SDP headers and link facts."""

    @classmethod
    def setUpClass(cls):
        cls.tempdir = Path(tempfile.mkdtemp(prefix="portwise-slice4-"))
        cls.sdp_root = cls.tempdir / "sdp"
        include = cls.sdp_root / "target" / "qnx" / "usr" / "include"
        (include / "sys").mkdir(parents=True)
        # mallopt is declared; malloc_trim is only named in a comment, and
        # mallinfo2 does not exist at all.
        (include / "malloc.h").write_text(
            "extern struct mallinfo mallinfo(void);\n"
            "extern int mallopt(int __cmd, intptr_t __value);\n"
            "/* memory may be released back to system via malloc_trim. */\n"
        )
        # semget exists only inside the "not currently supported" comment.
        (include / "sys" / "sem.h").write_text(
            "/* UNIX98 Prototypes not currently supported.\n"
            "extern int semget(key_t __key, int __nsems, int __semflg);\n"
            "*/\n"
        )
        # sendfile really is declared, in FreeBSD form.
        (include / "sys" / "socket.h").write_text(
            "#if __BSD_VISIBLE\n"
            "int sendfile(int, int, off_t, size_t, struct sf_hdtr *, "
            "off_t *, int);\n"
            "#endif\n"
        )
        (cls.sdp_root / "target" / "qnx" / "aarch64le" / "lib").mkdir(
            parents=True
        )

        cls.project = cls.tempdir / "app"
        cls.project.mkdir()
        (cls.project / "probe.c").write_text(
            "#include <malloc.h>\n"
            "#include <stddef.h>\n"
            "int f(void)\n"
            "{\n"
            "    mallopt(M_TRIM_THRESHOLD, 131072);\n"
            "    malloc_trim(0);\n"
            "    msgget(0, 0600);\n"
            "    semget(0, 1, 0600);\n"
            "    shmget(0, 4096, 0600);\n"
            "    return sendfile(1, 0, 0, 0, NULL, NULL, 0);\n"
            "}\n"
        )
        cls.plain = scan(cls.project)
        cls.verified = scan(cls.project, sdp=cls.sdp_root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tempdir, ignore_errors=True)

    @staticmethod
    def _by_key(result, key):
        rule_id = RULES_BY_KEY[key].id
        return [f for f in result.findings if f.rule_id == rule_id]

    def test_plain_scan_severities(self):
        self.assertEqual(self.plain.blocker_count, 2)
        self.assertEqual(self.plain.warning_count, 1)
        self.assertEqual(self.plain.info_count, 0)
        self.assertEqual(len(self.plain.findings), 3)
        self.assertEqual(
            self._by_key(self.plain, "malloc-tuning")[0].severity, "warning"
        )
        for key in ("sysv-ipc", "sendfile"):
            self.assertEqual(self._by_key(self.plain, key)[0].severity, "blocker")

    def test_sdp_scan_keeps_severities_and_verifies(self):
        self.assertEqual(self.verified.blocker_count, 2)
        self.assertEqual(self.verified.warning_count, 1)
        self.assertEqual(self.verified.sdp_contradicted_count, 0)
        for key, severity in (
            ("malloc-tuning", "warning"),
            ("sysv-ipc", "blocker"),
            ("sendfile", "blocker"),
        ):
            findings = self._by_key(self.verified, key)
            self.assertEqual(len(findings), 1, key)
            self.assertEqual(findings[0].severity, severity, key)
            self.assertEqual(findings[0].sdp_status, "verified", key)
            self.assertNotIn("contradicted", findings[0].explanation)

    def test_wording_names_the_real_mechanism(self):
        malloc = self._by_key(self.verified, "malloc-tuning")[0]
        self.assertIn("intptr_t", malloc.explanation)
        self.assertIn("mallinfo2()", malloc.explanation)
        self.assertIn("malloc_trim()", malloc.fix)
        sysv = self._by_key(self.verified, "sysv-ipc")[0]
        self.assertIn("__NYI", sysv.explanation)
        self.assertIn("sys/shm.h", sysv.explanation)
        self.assertIn("fail to link", sysv.explanation)
        sendfile = self._by_key(self.verified, "sendfile")[0]
        self.assertIn("declared", sendfile.title)
        self.assertIn("not export", sendfile.explanation)


class CliTests(unittest.TestCase):
    def run_cli(self, target, extra=(), env=None):
        environment = os.environ.copy()
        environment.pop("QNX_TARGET", None)
        if env:
            environment.update(env)
        return subprocess.run(
            [sys.executable, "-m", "portwise", "scan", str(target)] + list(extra),
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )

    def test_exit_code_one_for_linuxy(self):
        proc = self.run_cli(LINUXY)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("[BLOCKER]", proc.stdout)
        self.assertRegex(
            proc.stdout, r"\d+ blockers, \d+ warnings, \d+ info in \d+ files"
        )

    def test_exit_code_zero_for_clean(self):
        proc = self.run_cli(CLEAN)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("0 blockers, 0 warnings, 0 info in", proc.stdout)

    def test_usage_error_exits_two(self):
        proc = self.run_cli(CLEAN, extra=["--format", "xml"])
        self.assertEqual(proc.returncode, 2)

    def test_invalid_sdp_path_exits_two(self):
        missing = Path(tempfile.gettempdir()) / "portwise-no-such-sdp"
        proc = self.run_cli(LINUXY, extra=["--sdp", str(missing)])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a QNX SDP root", proc.stderr)


class OutputFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdp_root = Path(tempfile.mkdtemp(prefix="portwise-fake-sdp-"))
        build_fake_sdp(cls.sdp_root)
        env = os.environ.copy()
        env.pop("QNX_TARGET", None)
        cls.env = env
        cls.json_proc = subprocess.run(
            [
                sys.executable, "-m", "portwise", "scan", str(LINUXY),
                "--format", "json", "--sdp", str(cls.sdp_root),
            ],
            cwd=str(ROOT), capture_output=True, text=True, check=False, env=env,
        )
        cls.sarif_proc = subprocess.run(
            [
                sys.executable, "-m", "portwise", "scan", str(LINUXY),
                "--format", "sarif", "--sdp", str(cls.sdp_root),
            ],
            cwd=str(ROOT), capture_output=True, text=True, check=False, env=env,
        )
        cls.result = scan(LINUXY, sdp=cls.sdp_root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.sdp_root, ignore_errors=True)

    def test_json_document(self):
        self.assertEqual(self.json_proc.returncode, 1, self.json_proc.stderr)
        payload = json.loads(self.json_proc.stdout)
        self.assertEqual(payload["tool"], "qnx-portwise")
        self.assertTrue(payload["version"])
        self.assertEqual(payload["sdp"]["arch"], "aarch64le")
        summary = payload["summary"]
        for key in (
            "blockers", "warnings", "info", "files",
            "sdp_verified", "sdp_contradicted",
        ):
            self.assertIn(key, summary)
        self.assertEqual(len(payload["findings"]), len(self.result.findings))
        finding = payload["findings"][0]
        for key in (
            "file", "line", "rule", "severity", "title", "explanation",
            "fix", "confidence", "sdp_status", "guarded",
        ):
            self.assertIn(key, finding)
        self.assertFalse(os.path.isabs(finding["file"]))
        self.assertEqual(
            summary["blockers"] + summary["warnings"] + summary["info"],
            len(payload["findings"]),
        )

    def test_sarif_document(self):
        self.assertEqual(self.sarif_proc.returncode, 1, self.sarif_proc.stderr)
        payload = json.loads(self.sarif_proc.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(
            payload["$schema"], "https://json.schemastore.org/sarif-2.1.0.json"
        )
        run = payload["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "qnx-portwise")
        results = run["results"]
        self.assertEqual(len(results), len(self.result.findings))
        rule_ids = {rule["id"] for rule in driver["rules"]}
        for result, finding in zip(results, self.result.findings):
            self.assertIn(result["ruleId"], rule_ids)
            self.assertEqual(result["ruleId"], finding.rule_id)
            self.assertIn(result["level"], ("error", "warning", "note"))
            self.assertIn("fix:", result["message"]["text"])
            location = result["locations"][0]["physicalLocation"]
            self.assertEqual(location["region"]["startLine"], finding.line)
            self.assertFalse(os.path.isabs(location["artifactLocation"]["uri"]))

    def test_qnx_target_env_derives_sdp_root(self):
        proc = subprocess.run(
            [sys.executable, "-m", "portwise", "scan", str(LINUXY)],
            cwd=str(ROOT), capture_output=True, text=True, check=False,
            env=dict(self.env, QNX_TARGET=str(self.sdp_root / "target" / "qnx")),
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("SDP:", proc.stdout)
        self.assertIn("aarch64le", proc.stdout)


def run_cli(target, extra=(), env=None):
    environment = os.environ.copy()
    environment.pop("QNX_TARGET", None)
    if env:
        environment.update(env)
    return subprocess.run(
        [sys.executable, "-m", "portwise", "scan", str(target)] + list(extra),
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )


def tree_hashes(root):
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


FAKE_QCC = '''#!{python}
import json, os, sys, time
CONFIG = {config!r}
src = [a for a in sys.argv[1:] if a.endswith(".c")][-1]
name = os.path.splitext(os.path.basename(src))[0]
with open(CONFIG) as handle:
    outcomes = json.load(handle)
mode = outcomes.get(name, "pass")
if mode == "hang":
    time.sleep(10)
if mode == "fail":
    sys.stderr.write("fake qcc: undefined reference to `%s'\\n" % name)
    sys.exit(1)
sys.exit(0)
'''


def build_probe_fixture(base, outcomes):
    """Fake SDP + fake qcc + a tiny project for probe tests.

    *outcomes* maps probe source basename to pass|fail|hang; anything else
    (including the control compile) passes.
    """
    sdp_root = base / "sdp"
    include = sdp_root / "target" / "qnx" / "usr" / "include"
    (include / "sys").mkdir(parents=True)
    (include / "sys" / "inotify.h").write_text("/* fake inotify */\n")
    lib = sdp_root / "target" / "qnx" / "aarch64le" / "lib"
    lib.mkdir(parents=True)
    for name in ("libfsnotify.so", "libsocket.so", "libregex.so"):
        (lib / name).write_text("")

    config = sdp_root / "probe-outcomes.json"
    config.write_text(json.dumps(outcomes))
    qcc = sdp_root / "host" / "linux" / "x86_64" / "usr" / "bin" / "qcc"
    qcc.parent.mkdir(parents=True)
    qcc.write_text(FAKE_QCC.format(python=sys.executable, config=str(config)))
    qcc.chmod(0o755)

    project = base / "app"
    project.mkdir()
    (project / "main.c").write_text(
        "#include <sys/epoll.h>\n"
        "#include <sys/inotify.h>\n"
        "int main(void) {\n"
        "    epoll_create1(0);\n"
        "    inotify_init1(0);\n"
        "    return 0;\n"
        "}\n"
    )
    return sdp_root, project


def by_key(result, key):
    rule_id = RULES_BY_KEY[key].id
    return [f for f in result.findings if f.rule_id == rule_id]


class ProbeVerdictTests(unittest.TestCase):
    def fixture(self, outcomes):
        tempdir = Path(tempfile.mkdtemp(prefix="portwise-probe-test-"))
        self.addCleanup(shutil.rmtree, tempdir, ignore_errors=True)
        return build_probe_fixture(tempdir, outcomes)

    def test_must_fail_failure_is_proven(self):
        sdp_root, project = self.fixture({"epoll": "fail"})
        result = scan(project, sdp=sdp_root, probe=True)
        epoll = by_key(result, "epoll")[0]
        self.assertEqual(epoll.probe_status, "proven")
        self.assertEqual(epoll.severity, "blocker")
        # epoll's must-fail probe failed as predicted; the inotify positive
        # control (must-succeed) linked, so both findings are proven.
        self.assertEqual(result.probe_proven_count, 2)
        self.assertEqual(result.probe_error_count, 0)

    def test_must_fail_success_is_contradicted_and_downgraded(self):
        sdp_root, project = self.fixture({})  # every probe exits 0
        result = scan(project, sdp=sdp_root, probe=True)
        epoll = by_key(result, "epoll")[0]
        self.assertEqual(epoll.probe_status, "contradicted")
        self.assertEqual(epoll.severity, "info")
        self.assertIn("does not block the build", epoll.explanation)
        # never dropped
        self.assertEqual(len(by_key(result, "epoll")), 1)
        self.assertEqual(result.probe_contradicted_count, 1)

    def test_positive_control_success_is_proven(self):
        sdp_root, project = self.fixture({"epoll": "fail"})
        result = scan(project, sdp=sdp_root, probe=True)
        inotify = by_key(result, "inotify-link")[0]
        self.assertEqual(inotify.probe_status, "proven")
        self.assertEqual(inotify.severity, "blocker")

    def test_positive_control_failure_is_not_proven(self):
        sdp_root, project = self.fixture({"inotify_link": "fail"})
        result = scan(project, sdp=sdp_root, probe=True)
        inotify = by_key(result, "inotify-link")[0]
        self.assertEqual(inotify.probe_status, "contradicted")
        self.assertEqual(inotify.severity, "info")
        self.assertIn("not confirmed", inotify.explanation)

    def test_missing_qcc_is_error_not_proof(self):
        sdp_root, project = self.fixture({})
        (sdp_root / "host" / "linux" / "x86_64" / "usr" / "bin" / "qcc").unlink()
        result = scan(project, sdp=sdp_root, probe=True)
        statuses = {f.probe_status for f in result.findings}
        self.assertEqual(statuses, {"error"})
        self.assertEqual(result.probe_proven_count, 0)
        self.assertEqual(by_key(result, "epoll")[0].severity, "blocker")
        self.assertIn("qcc not found", result.probe.error)
        self.assertIn("2 errors", result.probe.summary(result.findings, "aarch64le"))

    def test_broken_toolchain_control_failure_is_error(self):
        sdp_root, project = self.fixture({"control": "fail"})
        result = scan(project, sdp=sdp_root, probe=True)
        statuses = {f.probe_status for f in result.findings}
        self.assertEqual(statuses, {"error"})
        self.assertEqual(result.probe_proven_count, 0)
        self.assertEqual(by_key(result, "inotify-link")[0].severity, "blocker")
        self.assertIn("control compile failed", result.probe.error)

    def test_timeout_is_error(self):
        from portwise.probes import run_probes

        sdp_root, project = self.fixture({"epoll": "hang"})
        plain = scan(project, sdp=sdp_root)
        findings, report = run_probes(
            plain.findings, sdp_root, "aarch64le", timeout=0.5
        )
        epoll = [f for f in findings if f.rule_id == RULES_BY_KEY["epoll"].id][0]
        self.assertEqual(epoll.probe_status, "error")
        self.assertIn("timed out", epoll.explanation)
        self.assertFalse(report.error)

    def test_text_json_and_sarif_carry_probe_verdicts(self):
        sdp_root, project = self.fixture({"epoll": "fail"})
        text = run_cli(project, ["--sdp", str(sdp_root), "--probe"])
        self.assertEqual(text.returncode, 1, text.stderr)
        self.assertIn("[qcc-proven]", text.stdout)
        self.assertIn("qcc probes (aarch64le): 2 proven, 0 contradicted, 0 errors",
                      text.stdout)

        payload = json.loads(
            run_cli(
                project, ["--sdp", str(sdp_root), "--probe", "--format", "json"]
            ).stdout
        )
        probes = payload["summary"]["qcc_probes"]
        self.assertEqual(probes["proven"], 2)
        statuses = {f["rule"]: f["probe_status"] for f in payload["findings"]}
        self.assertEqual(
            statuses[RULES_BY_KEY["epoll"].id], "proven"
        )

        sarif = json.loads(
            run_cli(
                project, ["--sdp", str(sdp_root), "--probe", "--format", "sarif"]
            ).stdout
        )
        messages = [
            result["message"]["text"]
            for result in sarif["runs"][0]["results"]
        ]
        self.assertTrue(any("qcc-proven" in message for message in messages))

    def test_probe_without_sdp_is_usage_error(self):
        proc = run_cli(LINUXY, ["--probe"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--probe requires a QNX SDP", proc.stderr)


def build_fix_fixture(base):
    """Copy samples/linuxy-app (never edit it in place) plus a fake SDP."""
    project = base / "linuxy-copy"
    shutil.copytree(LINUXY, project)
    sdp_root = base / "sdp"
    build_fake_sdp(sdp_root)
    return project, sdp_root


FIXED_RULE_KEYS = (
    "librt", "libdl", "libpthread", "inotify-link", "socket-link",
    "cxx-standard",
)


class FixTests(unittest.TestCase):
    def fixture(self):
        tempdir = Path(tempfile.mkdtemp(prefix="portwise-fix-test-"))
        self.addCleanup(shutil.rmtree, tempdir, ignore_errors=True)
        return build_fix_fixture(tempdir)

    def test_safe_fixes_applied_and_rescanned(self):
        from portwise.fixes import apply_fixes, plan_fixes

        project, sdp_root = self.fixture()
        before = scan(project, sdp=sdp_root)
        source_before = (project / "main.c").read_bytes()
        mode_before = (project / "Makefile").stat().st_mode

        plan = plan_fixes(before)
        apply_fixes(plan)

        makefile = (project / "Makefile").read_text()
        self.assertNotIn("-lrt", makefile)
        self.assertNotIn("-ldl", makefile)
        self.assertNotIn("-lpthread", makefile)
        self.assertIn("-l fsnotify", makefile)
        self.assertIn("-l socket", makefile)
        cmake = (project / "CMakeLists.txt").read_text()
        self.assertIn("CMAKE_CXX_STANDARD 17", cmake)

        self.assertEqual((project / "main.c").read_bytes(), source_before)
        self.assertEqual((project / "Makefile").stat().st_mode, mode_before)

        after = scan(project, sdp=sdp_root)
        remaining = {RULES_BY_ID[f.rule_id].key for f in after.findings}
        for key in FIXED_RULE_KEYS:
            self.assertNotIn(key, remaining)
        self.assertLess(len(after.findings), len(before.findings))
        # --fix leaves C sources and non-fixable rules alone
        self.assertIn("pkg-config", remaining)
        self.assertIn("uname-platform", remaining)

    def test_second_fix_is_noop(self):
        from portwise.fixes import apply_fixes, plan_fixes

        project, sdp_root = self.fixture()
        apply_fixes(plan_fixes(scan(project, sdp=sdp_root)))
        hashes = tree_hashes(project)
        plan = plan_fixes(scan(project, sdp=sdp_root))
        self.assertEqual(plan.changes, [])
        apply_fixes(plan)
        self.assertEqual(tree_hashes(project), hashes)

    def test_dry_run_writes_nothing(self):
        project, sdp_root = self.fixture()
        before = tree_hashes(project)
        proc = run_cli(
            project, ["--sdp", str(sdp_root), "--fix", "--dry-run"]
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("-lrt", proc.stdout)  # the diff shows the removal
        self.assertIn("dry run: no files written", proc.stdout)
        self.assertEqual(tree_hashes(project), before)

    def test_dry_run_without_fix_is_usage_error(self):
        proc = run_cli(LINUXY, ["--dry-run"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--dry-run requires --fix", proc.stderr)

    def test_cmake_only_project_gets_bare_library(self):
        from portwise.fixes import apply_fixes, plan_fixes

        tempdir = Path(tempfile.mkdtemp(prefix="portwise-cmake-fix-"))
        self.addCleanup(shutil.rmtree, tempdir, ignore_errors=True)
        sdp_root = tempdir / "sdp"
        build_fake_sdp(sdp_root)
        project = tempdir / "app"
        project.mkdir()
        (project / "main.c").write_text(
            "#include <regex.h>\n"
            "int main(void) { regex_t r; return regcomp(&r, \"a\", 0); }\n"
        )
        (project / "CMakeLists.txt").write_text(
            "add_executable(app main.c)\n"
            "target_link_libraries(app PRIVATE m)\n"
        )
        result = scan(project, sdp=sdp_root)
        self.assertTrue(by_key(result, "regex-link"))
        apply_fixes(plan_fixes(result))
        cmake = (project / "CMakeLists.txt").read_text()
        self.assertIn("target_link_libraries(app PRIVATE m regex)", cmake)
        after = scan(project, sdp=sdp_root)
        self.assertEqual(by_key(after, "regex-link"), [])


if __name__ == "__main__":
    unittest.main()
