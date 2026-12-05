# qnx-portwise

`qnx-portwise` scans a Linux C/C++ project, on the host, and reports what is
likely to break when you build and run it on **QNX SDP 8.0**: Linux-only
headers and APIs, Linux procfs and sysfs paths, build flags that do not exist
on QNX, missing QNX link flags, and C++ standard problems. It is a single
Python 3 command-line tool built only from the standard library — no compiler,
cross-toolchain or network access is needed. If you have a QNX SDP 8.0
installed, the tool can also verify its own findings against that installation
instead of asking you to trust a rule list.

## Quick start

Run from the repository root (the directory containing `portwise/`):

```sh
# Text report, no SDP installed
python3 -m portwise scan path/to/project

# Verify every finding against an installed QNX SDP 8.0
python3 -m portwise scan path/to/project --sdp /path/to/qnx800

# Same, for an x86_64 target (default is aarch64le)
python3 -m portwise scan path/to/project --sdp /path/to/qnx800 --arch x86_64

# Machine-readable output
python3 -m portwise scan path/to/project --format json
python3 -m portwise scan path/to/project --format sarif --sdp /path/to/qnx800
```

`--sdp` points at the SDP root — the directory that contains `target/` and
`host/`. If you omit it but `QNX_TARGET` is set, the root is derived from it
(`QNX_TARGET` is `<sdp>/target/qnx`). With neither, the scanner still runs, but
every finding is marked as unchecked.

The text report groups findings by file:

```
path:line: [BLOCKER|WARNING|INFO] QNXnnn title
    explanation
    fix: suggested QNX replacement
```

and ends with a summary line such as
`10 blockers, 2 warnings, 1 info in 3 files`.

Exit codes are the same for every format:

- `0` — no blockers found (warnings/info may still be present)
- `1` — at least one blocker
- `2` — usage error, including an `--sdp` path that is not an SDP root or an
  unknown `--format`

`--format json` emits one document with `tool`, `version`, `sdp` (or `null`),
`summary` and `findings`; paths are relative to the scanned project.
`--format sarif` emits SARIF 2.1.0 with one run, a rule descriptor for each
rule that fired, and one result per finding (the suggested fix is included in
the message).

## What makes it different: rules carry checkable claims

Most porting checklists are a list of assertions about the target. That list
can go stale, and a false "this is missing" sends you looking for a replacement
for an API you already have. Here, 38 of the 54 rules are attached to a
claim that can be tested mechanically — a header that should be absent, a
header that should be present, a library that should or should not exist, or a
symbol that should or should not be declared in a given header.

With `--sdp`, every finding is annotated:

- **SDP-verified** — the installed SDP confirms the rule's claim. In the text
  report the title gets ` [SDP-verified]`.
- **contradicted** — the installed SDP disagrees. The finding is *kept*, never
  silently dropped, but downgraded to info and annotated
  `(SDP check: claim contradicted by installed SDP, downgraded)`. You keep the
  reminder that something in that area may need attention, and you get a clear
  signal that the rule itself may be out of date.
- **unchecked** — the rule makes no single testable claim (behavioural or
  style guidance, compound rules).

This is not theoretical. Rules in this tool's own knowledge base claimed that
`mallopt` (KB 30), the SysV IPC calls `msgget`/`semget` (KB 32) and `sendfile`
(KB 36) were absent from QNX 8.0. Scanning against a real SDP 8.0
installation showed the names in the system headers, so those rules came out
contradicted. Compile and link probes against that installation then
established the precise truth, which the rules now encode: `mallopt` is real
but takes an `intptr_t` value and different `M_*` constants than glibc, so
tuning code compiles and means something else, while `malloc_trim` is
undeclared and `mallinfo2` does not exist; the SysV IPC prototypes are
disabled in the headers (the msg family behind an `__NYI` guard, the sem
family commented out, no `sys/shm.h`) and the symbols are absent from libc,
so calls fail to link; `sendfile` is declared in FreeBSD form in `sys/socket.h`
but io-sock's `libsocket` does not export it, so it fails to link too, and the
Linux form does not compile at all. These rules are now SDP-verified rather
than contradicted, and they say what actually happens instead of pointing you
at an API that is not there. The inverse mistake matters too: inotify is
often described as "Linux has it, QNX does not", but inotify exists on QNX 8.0
in `libfsnotify` — the real porting issue is the missing `-l fsnotify` link
flag, which is what the rule reports. `--sdp` confirms both the header and the
library.

Symbol claims are checked against the header text after C comments (`/* */`
and `//`) are stripped and `#undef SYMBOL` lines are removed, because both are
easy ways for a header to *mention* a name without defining it: QNX 8.0's
`signal.h` names `SA_RESTART` only inside a comment saying it is not
supported, and `limits.h` explicitly `#undef`s `IOV_MAX`. Both rules are
therefore verified as "not defined", which is what a preprocessor would see.

## What it checks

- **54 rules**: 36 blockers (won't compile, link or run), 11 warnings
  (compiles, behaves wrongly or is risky) and 7 info (verify or style).
- **Categories**: event loops and fd notification (epoll, timerfd, signalfd,
  eventfd, io_uring), filesystem and system info (/proc, inotify, sysfs,
  /dev/shm, udev), process/thread/scheduling (clone, affinity, priorities, thread
  stacks), memory and IPC (mallopt, SysV IPC, memfd, shared memory), sockets
  and networking (netlink, raw sockets, socket flags), stack and build flags
  (toolchain, `-lrt`/`-ldl`/`-lpthread`, pkg-config, C++ standard, stack
  arrays) and misc glibc-isms.
- **Guard awareness**: a finding inside `#ifdef __linux__`,
  `#if defined(__linux__)` or an equivalent branch (until the matching
  `#else`/`#endif`) is downgraded to info and annotated
  `(inside __linux__ guard)`. A guarded use never hides an unguarded one: the
  two are reported separately.
- **Cross-file link rules**: `-l foo`, `-lfoo` and CMake
  `target_link_libraries(...)` names are collected from every build file in
  the project before use sites of inotify, sockets and POSIX regex are
  reported, so `-l fsnotify`, `-l socket` and `-l regex` are only demanded
  when they are actually missing. A separate rule warns when `dlopen()` is
  used in a project linked with `-static`.
- **Files scanned**: `.c .h .cpp .hpp .cc .cxx`, plus `Makefile*`, `*.mk`,
  `CMakeLists.txt` and `*.cmake`. `.git` and binary files are skipped.

## Sample output

Scanning the deliberately non-portable `samples/linuxy-app` against a real SDP
8.0 installation:

```
$ python3 -m portwise scan samples/linuxy-app --sdp ~/qnx800
samples/linuxy-app/CMakeLists.txt:4: [BLOCKER] QNX044 C++11/14 support was discontinued in QNX SDP 8.0
    SDP 8.0 ships libc++ and supports C++17/C++20 only.
    fix: build with -std=c++17 or -std=c++20

samples/linuxy-app/Makefile:5: [BLOCKER] QNX038 -lrt is not needed and not available on QNX [SDP-verified]
    QNX has no librt.so; the POSIX realtime functions live in libc.
    fix: remove `-lrt` from the link line

samples/linuxy-app/main.c:19: [BLOCKER] QNX011 systemd is not available on QNX [SDP-verified]
    QNX has no systemd, no sd_notify and no journal.
    fix: use PPS publish/subscribe, slog2 logging, and boot-image/procnto startup

samples/linuxy-app/main.c:20: [BLOCKER] QNX001 epoll is not available on QNX [SDP-verified]
    QNX has no epoll API; ionotify() is the kernel counterpart of epoll.
    fix: use poll()/select() for fd sets, or ionotify() plus pulses in a MsgReceive loop

samples/linuxy-app/main.c:62: [BLOCKER] QNX006 inotify needs -l fsnotify on QNX 8.0 [SDP-verified]
    inotify exists on QNX 8.0 but moved out of libc into libfsnotify; without the flag the build fails to link. No `-l fsnotify` was found in this project's build files.
    fix: add `-l fsnotify` and make sure fsevmgr is running

10 blockers, 2 warnings, 1 info in 3 files
SDP: /home/you/qnx800 (aarch64le) — 9 of 13 findings SDP-verified, 0 contradicted
```

(Abridged: some findings are omitted above.)
`findings = verified + contradicted + unchecked`, so the "9 of 13" counts every
finding, not just the ones with a testable claim. `samples/clean-posix-app`
scans with zero findings and exit code 0.

## Limitations

- **Pattern matching, not a compiler.** Rules are regular expressions over
  text. They do not preprocess, resolve macros, expand includes or type-check.
  Code hidden behind macros, function-pointer indirection or generated sources
  will be missed, and a rule can fire on a use that a compiler would eliminate.
- **No dataflow.** The scanner cannot tell whether a flag actually reaches the
  call that needs it, whether a return value is checked, or whether a
  scheduler attribute is set on the object that gets used.
- **Four knowledge-base rows are intentionally not implemented.** KB 7
  (filesystem type from a mount/statfs path), KB 24 (`SCHED_OTHER` priority
  assumptions), KB 39 (hardcoded errno style) and KB 53 (mutex owner patterns)
  depend on runtime state or on intent that cannot be read from a name and a
  regex; a rule for them would mostly produce noise.
- **Symbol checks are header greps.** They read the app-facing header named in
  the rule, strip comments and `#undef` lines, and look for the symbol as a
  whole word. They do not evaluate `#if` conditions, follow `#include`s, or
  account for feature-macro gating and per-architecture differences.
- **Behavioural differences are only partially covered.** Changed errno values,
  smaller default thread stack sizes, scheduling and signal-delivery semantics,
  filesystem behaviour and performance characteristics are reported only where
  a rule explicitly names them; there is no systematic check for them.
- **Without `--sdp`, claims are unchecked.** Every finding is then just the
  rule's assertion. That is why the tool makes the verification state explicit
  in both the text and the machine-readable output.

## Rule sources and confidence tags

Rules are derived from QNX SDP 8.0 documentation (the C Library Reference and
the porting guide) and were checked against a real QNX SDP 8.0 installation:
header presence under `target/qnx/usr/include`, library presence under
`target/qnx/<arch>/lib`, and symbol declarations in specific headers. Where the
installed SDP disagreed with a documented or secondary claim, the tool reports
the contradiction rather than hiding it.

Each rule carries a confidence tag:

- **O** — verified in official QNX documentation.
- **S** — from a secondary source.
- **U** — unverified absence: a Linux-only API that was not found in the QNX 8.0
  reference index. Treat these as candidates to confirm against your sysroot —
  which `--sdp` does for you when it can.
- **O/S** — supported by official documentation and a secondary source.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The suite builds fake mini-SDP trees in temporary directories, including
regression cases for a `SA_RESTART` that appears only in a comment and an
`IOV_MAX` that is `#undef`ed; no real SDP installation is required.

## License

MIT
