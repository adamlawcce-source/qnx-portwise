"""Rule definitions for qnx-portwise.

Every rule is a plain data record: identity, severity, confidence, a short
explanation and a suggested QNX fix, plus the detection pattern(s) the scanner
applies.  Rules are derived from ``portability-kb.md`` section 4 (QNX SDP 8.0);
``kb`` records the source row so the encoding can be audited against the KB.

Rule kinds
----------
pattern     regex (or regexes) applied to a file; every match is a candidate.
array_size  regex whose first group is an array length; only fires at or above
            ``min_size`` (large stack arrays).
pair        fires only when two signals appear in the same file.
link        cross-file: the signal is used but a required link flag is missing
            from every build file in the project.
static      cross-file: the signal is used while the project links ``-static``.
"""

from dataclasses import dataclass, replace

BLOCKER = "blocker"
WARNING = "warning"
INFO = "info"

#: Terms the scanner must never report as absent on QNX SDP 8.0 (KB section 0).
#: Kept here as documentation for the corrections the rule set encodes.
CORRECTIONS = (
    "inotify exists on QNX 8.0 in libfsnotify (-l fsnotify)",
    "accept4/pipe2/poll/ppoll/dlopen/termios/POSIX mq/gettid exist",
    "/proc exists, but Linux procfs files (/proc/cpuinfo, /proc/self/status) do not",
    "-pthread is accepted (ignored with a warning); -lpthread is the blocker",
)


@dataclass(frozen=True)
class Rule:
    id: str
    kb: int
    key: str
    title: str
    severity: str
    confidence: str
    explanation: str
    fix: str
    patterns: tuple = ()
    scope: str = "code"  # code | build
    kind: str = "pattern"
    link_flag: str = ""  # kind="link": flag that must exist in the project
    pair_pattern: str = ""  # kind="pair": second signal in the same file
    min_size: int = 65536  # kind="array_size"
    # SDP self-verification spec (see SDP_CHECKS at the bottom of this file).
    check_kind: str = ""
    check_arg: str = ""


RULES = []


def _add(kb, key, title, severity, confidence, explanation, fix,
         patterns=(), scope="code", kind="pattern", link_flag="",
         pair_pattern="", min_size=65536):
    RULES.append(
        Rule(
            id="QNX%03d" % (len(RULES) + 1),
            kb=kb,
            key=key,
            title=title,
            severity=severity,
            confidence=confidence,
            explanation=explanation,
            fix=fix,
            patterns=tuple(patterns),
            scope=scope,
            kind=kind,
            link_flag=link_flag,
            pair_pattern=pair_pattern,
            min_size=min_size,
        )
    )


# --- event loops / fd notification -----------------------------------------

_add(1, "epoll", "epoll is not available on QNX",
     BLOCKER, "O",
     "QNX has no epoll API; ionotify() is the kernel counterpart of epoll.",
     "use poll()/select() for fd sets, or ionotify() plus pulses in a "
     "MsgReceive loop",
     [r"#\s*include\s*<sys/epoll\.h>",
      r"\bepoll_\w+\s*\(",
      r"\bEPOLL[A-Z_]+\b"])

_add(2, "timerfd", "timerfd is not available on QNX",
     BLOCKER, "U",
     "QNX has timer_create() but no timerfd descriptor API.",
     "use timer_create(CLOCK_MONOTONIC, SIGEV_PULSE) with MsgReceivePulse, "
     "or SIGEV_SIGNAL delivery",
     [r"#\s*include\s*<sys/timerfd\.h>",
      r"\btimerfd_\w+\s*\("])

_add(3, "signalfd", "signalfd is not available on QNX",
     BLOCKER, "U",
     "QNX has no signalfd(); signals are not file descriptors.",
     "use a dedicated sigwait()/sigwaitinfo() thread, or SIGEV_SIGNAL_THREAD "
     "delivery",
     [r"#\s*include\s*<sys/signalfd\.h>",
      r"\bsignalfd\s*\("])

_add(4, "eventfd", "eventfd is not available on QNX",
     BLOCKER, "U",
     "QNX has no eventfd counter descriptor.",
     "use a pipe, or MsgSendPulse()/MsgReceivePulse() on a channel",
     [r"#\s*include\s*<sys/eventfd\.h>",
      r"\beventfd\s*\(",
      r"\bEFD_[A-Z_]+\b"])

_add(5, "io_uring", "io_uring is not available on QNX",
     BLOCKER, "U",
     "QNX has no io_uring and no direct equivalent.",
     "use POSIX AIO, a thread pool, or an ionotify/pulse design",
     [r"#\s*include\s*<liburing\.h>",
      r"\bio_uring_\w+\s*\(",
      r"\bIORING_[A-Z_]+\b"])

_add(6, "inotify-link", "inotify needs -l fsnotify on QNX 8.0",
     BLOCKER, "O",
     "inotify exists on QNX 8.0 but moved out of libc into libfsnotify; "
     "without the flag the build fails to link.",
     "add `-l fsnotify` and make sure fsevmgr is running",
     [r"\binotify_(?:init1?|add_watch|rm_watch)\s*\("],
     kind="link", link_flag="fsnotify")

# --- filesystem / system info ----------------------------------------------

_add(8, "linux-procfs", "Linux procfs files do not exist on QNX",
     BLOCKER, "S",
     "/proc exists on QNX but is QNX procfs; Linux files such as "
     "/proc/cpuinfo, /proc/meminfo and /proc/self/status are absent.",
     "use sysconf()/uname(), SYSPAGE_ENTRY(cpuinfo/asinfo), or QNX procfs "
     "/proc/<pid>/ctl with devctl(DCMD_PROC_*)",
     [r'"/proc/(?:cpuinfo|meminfo|stat|loadavg|uptime|version|self/status|'
      r'self/maps|self/smaps|self/stat|self/fd|net/|sys/)'])

_add(9, "sysfs", "sysfs paths do not exist on QNX",
     BLOCKER, "U",
     "QNX has no /sys filesystem.",
     "use resource-manager paths under /dev, PPS objects, or syspage data",
     [r'"(?:/sys|/sysfs)/'])

_add(10, "dev-shm", "QNX shared memory is not under /dev/shm",
     WARNING, "S",
     "On QNX, POSIX shared memory objects live under /dev/shmem; the Linux "
     "/dev/shm path does not resolve.",
     "use shm_open() with a plain name and let the OS place it under /dev/shmem",
     [r'"/dev/shm(?:/|")'])

_add(11, "udev", "udev is not available on QNX",
     BLOCKER, "U",
     "QNX has no libudev; devices are resource-manager nodes.",
     "enumerate /dev, and use waitfor()/waitfor_attach() or PPS for device "
     "appearance",
     [r"#\s*include\s*<libudev\.h>",
      r"\budev_(?:new|unref|device_\w+|monitor_\w+|enumerate_\w+)\s*\("])

_add(12, "systemd", "systemd is not available on QNX",
     BLOCKER, "U",
     "QNX has no systemd, no sd_notify and no journal.",
     "use PPS publish/subscribe, slog2 logging, and boot-image/procnto startup",
     [r"#\s*include\s*<systemd/",
      r"\bsd_(?:notify|journal\w*|bus_\w+|listen_fds)\s*\("])

_add(13, "netlink", "netlink is not available on QNX",
     BLOCKER, "U",
     "io-sock is FreeBSD-derived and has no Linux netlink sockets.",
     "use BSD sysctl, routing sockets (AF_ROUTE) or SIOCGIF* ioctls",
     [r"#\s*include\s*<linux/netlink\.h>",
      r"\bNETLINK_[A-Z_]+\b",
      r"\bAF_NETLINK\b"])

_add(14, "evdev", "evdev input is not available on QNX",
     BLOCKER, "U",
     "QNX has no Linux input subsystem or /dev/input/event* nodes.",
     "use QNX Screen/Device Input events, or io-hid for raw HID",
     [r"#\s*include\s*<linux/input\.h>",
      r'"/dev/input/event',
      r"\bstruct\s+input_event\b"])

_add(15, "fbdev", "Linux framebuffer is not available on QNX",
     BLOCKER, "U",
     "QNX has no /dev/fb* or FBIO* interface.",
     "use the QNX Screen API with EGL/GLES (graphics.conf configures displays)",
     [r"#\s*include\s*<linux/fb\.h>",
      r'"/dev/fb\d?\b',
      r"\bFBIO[A-Z_]+\b"])

_add(16, "drm", "Linux DRM/KMS API is not the QNX graphics API",
     BLOCKER, "U",
     "libdrm and /dev/dri are Linux interfaces; QNX Screen ships its own "
     "drm-* servers that applications do not talk to directly.",
     "port to the QNX Screen API; configure via graphics.conf",
     [r"#\s*include\s*<xf86drm(?:Mode)?\.h>",
      r"\bdrmMode\w+\s*\(",
      r'"/dev/dri/'])

_add(17, "alsa", "ALSA is absent or different on QNX 8.0",
     WARNING, "O/S",
     "Initial SDP 8.0 shipped no audio framework; later io-snd provides a "
     "QSA-style libasound that is not Linux ALSA.",
     "version-check the SDP; target the QSA/io-snd API and treat ALSA calls "
     "as non-portable",
     [r"#\s*include\s*<alsa/",
      r"\bsnd_pcm_\w+\s*\("])

_add(18, "linux-headers", "Linux kernel/glibc headers are not available on QNX",
     BLOCKER, "S",
     "Headers under <linux/...>, <asm/...> and <gnu/...> come from the Linux "
     "kernel or glibc and are absent from the QNX sysroot.",
     "use POSIX/QNX headers and guard Linux-only includes with #ifdef __linux__",
     [r"#\s*include\s*<(?:linux|asm|gnu)/"])

# --- process / thread / scheduling -----------------------------------------

_add(19, "clone", "clone() is not available on QNX",
     BLOCKER, "U",
     "QNX has no clone() and no CLONE_* flags.",
     "use pthread_create() for threads and posix_spawn() for processes",
     [r"(?<![\w.])clone\s*\(",
      r"\bCLONE_[A-Z_]+\b"])

_add(20, "fork-with-threads", "fork() in a multithreaded process is hazardous",
     WARNING, "O",
     "QNX only copies the calling thread on fork(); mutex and library state "
     "in other threads can be left inconsistent, and QNX documents advise "
     "against mixing fork with threads.",
     "use posix_spawn() (preferred) or QNX spawn() instead of fork()",
     [r"(?<![\w.])fork\s*\("],
     kind="pair", pair_pattern=r"\bpthread_create\s*\(")

_add(21, "prctl", "prctl() is not available on QNX",
     BLOCKER, "S",
     "QNX has no prctl()/PR_SET_* interface.",
     "use pthread_setname_np() for thread names, procmgr_ability() for "
     "privileges, and ThreadCtl() for thread controls",
     [r"#\s*include\s*<sys/prctl\.h>",
      r"(?<![\w.])prctl\s*\(",
      r"\bPR_SET_[A-Z_]+\b"])

_add(22, "cpu-affinity", "Linux CPU-affinity APIs are not available on QNX",
     BLOCKER, "S",
     "sched_setaffinity(), pthread_setaffinity_np() and CPU_SET are Linux "
     "interfaces; QNX uses runmasks.",
     "use ThreadCtl(_NTO_TCTL_RUNMASK) or ThreadCtlExt(_NTO_TCTL_RUNMASK_*)",
     [r"\bsched_setaffinity\s*\(",
      r"\bpthread_setaffinity_np\s*\(",
      r"\bCPU_(?:SET|ZERO|ISSET|CLR)\s*\("])

_add(23, "sched-deadline", "SCHED_DEADLINE is not available on QNX",
     BLOCKER, "S",
     "QNX scheduling policies are SCHED_FIFO, SCHED_RR and SCHED_SPORADIC; "
     "there is no deadline policy.",
     "use SCHED_SPORADIC with an explicit budget/replenishment, or SCHED_FIFO",
     [r"\bSCHED_DEADLINE\b"])

_add(25, "futex", "Linux futexes are not available on QNX",
     BLOCKER, "S",
     "QNX has no futex API or FUTEX_* operations.",
     "use pthread mutexes/condvars with PTHREAD_PRIO_INHERIT, or kernel "
     "message passing with priority inheritance",
     [r"#\s*include\s*<linux/futex\.h>",
      r"\bFUTEX_[A-Z_]+\b",
      r"(?<![\w.])futex\s*\("])

_add(26, "getcpu", "getcpu() is not available on QNX",
     BLOCKER, "S",
     "QNX has no getcpu() call.",
     "query syspage cpuinfo or the ThreadCtl runmask instead",
     [r"(?<![\w.])getcpu\s*\("])

_add(27, "sigev-thread-id", "SIGEV_THREAD_ID is spelled SIGEV_SIGNAL_THREAD on QNX",
     BLOCKER, "S",
     "QNX delivers signals to a specific thread via SIGEV_SIGNAL_THREAD, not "
     "SIGEV_THREAD_ID.",
     "use SIGEV_SIGNAL_THREAD (and sigevent.sigev_thread_id semantics)",
     [r"\bSIGEV_THREAD_ID\b"])

_add(28, "syscall", "Linux syscall numbers are not available on QNX",
     BLOCKER, "U",
     "QNX has no Linux system call table, no syscall() numbers and no SYS_* "
     "constants.",
     "call the libc function or the QNX kernel call (MsgSend, ThreadCtl, ...)",
     [r"(?<![\w.])syscall\s*\((?!\s*SYS_gettid\b)",
      r"\bSYS_(?!gettid\b)[A-Z0-9_]+\b"])

_add(29, "backtrace", "backtrace()/execinfo.h is not in the QNX 8.0 C library",
     BLOCKER, "U",
     "No execinfo.h or backtrace()/backtrace_symbols() entry was found in the "
     "QNX 8.0 C Library Reference.",
     "use slog2 plus core dumps/dumper, or a manual unwind (verify in the "
     "sysroot before shipping)",
     [r"#\s*include\s*<execinfo\.h>",
      r"\bbacktrace(?:_symbols)?\s*\("])

# --- memory / IPC ----------------------------------------------------------

_add(30, "malloc-tuning", "glibc allocator tuning means something else on QNX",
     WARNING, "S",
     "mallopt() exists on QNX 8.0 but takes an intptr_t value and uses "
     "different M_* constant values than glibc, so tuning code compiles but "
     "does not mean the same thing; malloc_trim() is in libc but undeclared "
     "in the headers, so calling it needs your own declaration; mallinfo2() "
     "does not exist (only the legacy mallinfo() does).",
     "drop mallinfo2(); declare malloc_trim() yourself or drop it; keep "
     "mallopt() only with QNX constants, or remove the tuning",
     [r"\bmallopt\s*\(",
      r"\bmalloc_trim\s*\(",
      r"\bmallinfo2\s*\("])

_add(31, "memfd", "memfd_create() is not available on QNX",
     BLOCKER, "U",
     "QNX has no memfd_create() or MFD_* flags.",
     "use shm_open() plus ftruncate(), or POSIX typed memory",
     [r"\bmemfd_create\s*\(",
      r"\bMFD_[A-Z_]+\b"])

_add(32, "sysv-ipc", "System V IPC is disabled in the QNX 8.0 headers",
     BLOCKER, "S",
     "SysV IPC prototypes are disabled in the SDP 8.0 headers: the msg "
     "family in sys/msg.h is behind an __NYI guard, the sem family in "
     "sys/sem.h is commented out as not currently supported, and there is "
     "no sys/shm.h. No msgget/semget/shmget symbol is exported by libc, so "
     "calls fail to link even though a header grep finds the names.",
     "use POSIX message queues, shm_open(), or QNX pulses/message passing",
     [r"\b(?:msgget|semget|shmget)\s*\("])

_add(33, "mmap-flags", "Linux mmap flags are absent on QNX",
     WARNING, "U",
     "MAP_POPULATE, MAP_HUGETLB and MADV_* advice flags are Linux interfaces.",
     "use MAP_LAZY/PROT_NOCACHE and POSIX typed memory "
     "(posix_typed_mem_open) for DMA/contiguous memory",
     [r"\bMAP_POPULATE\b",
      r"\bMAP_HUGETLB\b",
      r"\bMADV_[A-Z_]+\b"])

_add(34, "mmap-anon-fd", "Anonymous mmap must pass fd -1 on QNX",
     WARNING, "S",
     "QNX expects fd = -1 (NOFD) for MAP_ANON mappings; passing 0 can make the "
     "call fail or map the wrong object.",
     "pass -1 as the file descriptor for anonymous mappings",
     [r"\bmmap\s*\([^;{}]{0,300}?MAP_(?:ANON|ANONYMOUS)\b[^;{}]{0,120}?"
      r",\s*0\s*,\s*0\s*\)"])

# --- sockets / networking --------------------------------------------------

_add(35, "socket-link", "Sockets need -l socket on QNX",
     BLOCKER, "O",
     "QNX networking lives in libsocket.so (io-sock), not libc; without "
     "`-l socket` the link fails.",
     "add `-l socket` to the link line (QNX ships only the shared libsocket)",
     [r"\b(?:socket|bind|connect|accept)\s*\("],
     kind="link", link_flag="socket")

_add(36, "sendfile", "sendfile() is declared in io-sock but not exported",
     BLOCKER, "S",
     "sys/socket.h declares the FreeBSD form of sendfile() under "
     "__BSD_VISIBLE, but io-sock's libsocket does not export the symbol, so "
     "even that form fails to link with -l socket. There is no "
     "sys/sendfile.h, so the Linux form "
     "(ssize_t sendfile(out, in, off_t *, count)) does not compile either.",
     "replace with a read/write loop (or an application-level copy)",
     [r"\bsendfile\s*\("])

_add(37, "linux-sockopts", "Linux socket options are not portable to io-sock",
     WARNING, "U",
     "SO_REUSEPORT, TCP_CORK, MSG_ZEROCOPY and IP_TRANSPARENT are Linux "
     "extensions with different or missing semantics in io-sock.",
     "verify each option in the io-sock headers; fall back to standard BSD "
     "options",
     [r"\bSO_REUSEPORT\b",
      r"\bTCP_CORK\b",
      r"\bMSG_ZEROCOPY\b",
      r"\bIP_TRANSPARENT\b"])

_add(38, "accept4-pipe2", "accept4()/pipe2() reportedly exist on QNX",
     INFO, "S",
     "io-sock is FreeBSD-derived and accept4()/pipe2() are reported present; "
     "do not treat them as blockers, but verify in the sysroot.",
     "verify the declarations in $QNX_TARGET/usr/include",
     [r"\baccept4\s*\(",
      r"\bpipe2\s*\("])

# --- stack / build flags ---------------------------------------------------

_add(40, "large-stack-array", "Large stack arrays are risky on QNX",
     WARNING, "S",
     "QNX thread stacks are far smaller than Linux's 8 MB default, so a large "
     "local array can overflow the stack.",
     "heap-allocate, raise the pthread stacksize, or set qcc -N stacksize "
     "for the main thread",
     [r"\b(?:char|unsigned\s+char|short|unsigned\s+short|int|unsigned|long|"
      r"unsigned\s+long|long\s+long|float|double|uint8_t|uint16_t|uint32_t|"
      r"uint64_t|int8_t|int16_t|int32_t|int64_t)\s+\w+\s*\[\s*(\d+)\s*\]"],
     kind="array_size", min_size=65536)

_add(41, "librt", "-lrt is not needed and not available on QNX",
     BLOCKER, "S",
     "QNX has no librt.so; the POSIX realtime functions live in libc.",
     "remove `-lrt` from the link line",
     [r"(?<![\w-])-lrt\b"], scope="build")

_add(42, "libdl", "-ldl is not needed and not available on QNX",
     BLOCKER, "S",
     "QNX has no libdl.so; dlopen()/dlsym() are in libc (dynamic linking "
     "only).",
     "remove `-ldl` from the link line",
     [r"(?<![\w-])-ldl\b"], scope="build")

_add(43, "libpthread", "-lpthread is not needed and not available on QNX",
     BLOCKER, "S",
     "QNX has no libpthread.so; pthreads are in libc and qcc accepts -pthread "
     "only with an \"unnecessary for QNX\" warning.",
     "remove `-lpthread` from the link line (leave -pthread out too)",
     [r"(?<![\w-])-lpthread\b"], scope="build")

_add(44, "regex-link", "Regular expressions need -l regex on QNX",
     BLOCKER, "S",
     "regcomp()/regexec() are not in libc; they live in libregex.",
     "add `-l regex` to the link line",
     [r"\bregcomp\s*\(",
      r"\bregexec\s*\(",
      r"\bregfree\s*\("],
     kind="link", link_flag="regex")

_add(45, "pkg-config", "pkg-config finds host libraries unless pointed at the sysroot",
     WARNING, "S",
     "Host pkg-config resolves host .pc files, silently linking Linux libraries "
     "into a QNX build.",
     "set PKG_CONFIG_SYSROOT_DIR=$QNX_TARGET and PKG_CONFIG_LIBDIR to the "
     "target .pc directories",
     [r"\bpkg[_-]check(?:_modules)?\b",
      r"\bpkg-config\b"],
     scope="build")

_add(46, "uname-platform", "uname-based platform detection detects the build host",
     WARNING, "S",
     "Makefile/CMake platform checks using uname see the host kernel, not the "
     "QNX target, and take the wrong branch.",
     "select the target explicitly: CMAKE_SYSTEM_NAME QNX with a toolchain "
     "file, or QNX recursive-make variant directories",
     [r"(?<![\w-])uname(?![\w-])"],
     scope="build")

_add(47, "cxx-standard", "C++11/14 support was discontinued in QNX SDP 8.0",
     BLOCKER, "O",
     "SDP 8.0 ships libc++ and supports C++17/C++20 only.",
     "build with -std=c++17 or -std=c++20",
     [r"-std=(?:gnu\+\+|c\+\+)(?:11|14)\b",
      r"\bCMAKE_CXX_STANDARD\s+\"?1[14]\"?\b"],
     scope="build")

_add(48, "legacy-variant", "32-bit QNX 7 compiler variants do not exist in SDP 8.0",
     BLOCKER, "S",
     "SDP 8.0 is 64-bit only: gcc_ntoaarch64le and gcc_ntox86_64.",
     "use -Vgcc_ntoaarch64le or -Vgcc_ntox86_64",
     [r"-Vgcc_nto(?:armv7\w*|armle-v7|x86\b|ppcbe\w*|sh4\w*)"],
     scope="build")

# --- misc glibc-isms -------------------------------------------------------

_add(49, "sa-restart", "SA_RESTART may not exist on QNX 8.0",
     INFO, "U",
     "SA_RESTART is reported missing on QNX 8.0; this is unverified.",
     "verify in the sysroot; guard uses with #ifdef SA_RESTART",
     [r"\bSA_RESTART\b"])

_add(50, "iov-max", "IOV_MAX may be undefined on QNX",
     INFO, "U",
     "IOV_MAX is reported deliberately undefined in QNX <limits.h>.",
     "use sysconf(_SC_IOV_MAX) instead of the macro",
     [r"\bIOV_MAX\b"])

_add(51, "xopen-source", "An empty _XOPEN_SOURCE define can trigger #error on QNX",
     INFO, "U",
     "Defining _XOPEN_SOURCE with no value is reported to fail feature-macro "
     "checks on QNX.",
     "define it with a value, e.g. #define _XOPEN_SOURCE 700",
     [r"#[ \t]*define[ \t]+_XOPEN_SOURCE[ \t]*(?://.*)?$"])

_add(52, "syslog", "slog2 is the native QNX logging facility",
     INFO, "S",
     "syslog() may exist but slog2 is the structured, native logging path "
     "(slogger2 daemon, per-process buffers).",
     "use slog2_register()/slog2f() with slogger2",
     [r"#\s*include\s*<syslog\.h>",
      r"\bsyslog\s*\("])

_add(54, "mqueue-path", "Do not assume the Linux /dev/mqueue namespace",
     INFO, "U",
     "POSIX message queues are present on QNX 8.0, but the Linux /dev/mqueue "
     "path and its semantics do not apply.",
     "use plain mq names and check 8.0 queue limits instead of browsing "
     "/dev/mqueue",
     [r'"/dev/mqueue'])

_add(55, "linux-tracing", "Linux tracing/namespace APIs are not available on QNX",
     BLOCKER, "U",
     "ptrace, seccomp, unshare and setns are Linux-specific; QNX uses "
     "pdebug and secpol/abilities.",
     "use pdebug/gdb for debugging and secpol plus procmgr abilities for "
     "isolation",
     [r"(?<![\w.])ptrace\s*\(",
      r"\bseccomp\s*\(",
      r"\bunshare\s*\(",
      r"\bsetns\s*\(",
      r"#\s*include\s*<linux/seccomp\.h>"])

_add(56, "syscall-gettid", "Call gettid() directly; there is no SYS_gettid on QNX",
     BLOCKER, "S",
     "gettid() itself exists on QNX (it returns the kernel TID), but "
     "syscall(SYS_gettid) does not.",
     "call gettid() directly",
     [r"\bsyscall\s*\(\s*SYS_gettid\b"])

_add(57, "dlopen-static", "dlopen() needs dynamic linking",
     WARNING, "O",
     "dlopen() only works in dynamically linked processes; -static makes the "
     "call fail at runtime or link time.",
     "link dynamically, or remove the dlopen() use",
     [r"\bdlopen\s*\("],
     kind="static")

_add(58, "aio-warmup", "First async I/O call spawns QNX's AIO thread pool",
     INFO, "O",
     "QNX implements POSIX AIO with a thread pool created on first use, which "
     "adds latency to the first aio_*/lio_listio call.",
     "warm the AIO path at startup, or use pulses/timers for latency-critical "
     "work",
     [r"\baio_(?:read|write|return|suspend|cancel|error)\s*\(",
      r"\blio_listio\s*\("])


# --- SDP self-verification ---------------------------------------------------
#
# Each entry is (check kind, argument), verified against the installed QNX SDP
# tree by the scanner:
#
#   header_absent               <relative header>          absent header confirms
#   header_present              <relative header>          present header confirms
#   lib_present                 <lib file name>            present lib confirms
#   lib_absent                  <lib file name>            absent lib confirms
#   symbol_absent_in_header     <header>:<symbol>          absent symbol confirms
#   symbol_present_in_header    <header>:<symbol>          present symbol confirms
#
# Header paths are relative to <sdp>/target/qnx/usr/include and libs are looked
# up in <sdp>/target/qnx/<arch>/lib.  A missing header makes symbol_absent
# verified and symbol_present contradicted.  Rules whose claim is behavioural
# or compound (e.g. fork hazards, grouped socket options) have no spec and stay
# "unchecked".
SDP_CHECKS = {
    "epoll": ("header_absent", "sys/epoll.h"),
    "timerfd": ("header_absent", "sys/timerfd.h"),
    "signalfd": ("header_absent", "sys/signalfd.h"),
    "eventfd": ("header_absent", "sys/eventfd.h"),
    "io_uring": ("header_absent", "liburing.h"),
    "inotify-link": ("lib_present", "libfsnotify.so"),
    "udev": ("header_absent", "libudev.h"),
    "systemd": ("header_absent", "systemd/sd-daemon.h"),
    "netlink": ("header_absent", "linux/netlink.h"),
    "evdev": ("header_absent", "linux/input.h"),
    "fbdev": ("header_absent", "linux/fb.h"),
    "drm": ("header_absent", "xf86drm.h"),
    "alsa": ("header_absent", "alsa/asoundlib.h"),
    "linux-headers": ("header_absent", "linux/version.h"),
    "clone": ("symbol_absent_in_header", "sched.h:clone"),
    "prctl": ("header_absent", "sys/prctl.h"),
    "cpu-affinity": ("symbol_absent_in_header", "sched.h:sched_setaffinity"),
    "sched-deadline": ("symbol_absent_in_header", "sched.h:SCHED_DEADLINE"),
    "futex": ("header_absent", "linux/futex.h"),
    "getcpu": ("symbol_absent_in_header", "sched.h:getcpu"),
    "sigev-thread-id": ("symbol_absent_in_header", "signal.h:SIGEV_THREAD_ID"),
    "syscall": ("header_absent", "sys/syscall.h"),
    "backtrace": ("header_absent", "execinfo.h"),
    "malloc-tuning": ("symbol_absent_in_header", "malloc.h:malloc_trim"),
    "memfd": ("symbol_absent_in_header", "sys/mman.h:memfd_create"),
    "sysv-ipc": ("symbol_absent_in_header", "sys/sem.h:semget"),
    "mmap-flags": ("symbol_absent_in_header", "sys/mman.h:MAP_POPULATE"),
    "socket-link": ("lib_present", "libsocket.so"),
    "sendfile": ("symbol_present_in_header", "sys/socket.h:sendfile"),
    "accept4-pipe2": ("symbol_present_in_header", "sys/socket.h:accept4"),
    "librt": ("lib_absent", "librt.so"),
    "libdl": ("lib_absent", "libdl.so"),
    "libpthread": ("lib_absent", "libpthread.so"),
    "regex-link": ("lib_present", "libregex.so"),
    "sa-restart": ("symbol_absent_in_header", "signal.h:SA_RESTART"),
    "iov-max": ("symbol_absent_in_header", "limits.h:IOV_MAX"),
    "linux-tracing": ("header_absent", "sys/ptrace.h"),
    "syscall-gettid": ("symbol_present_in_header", "sys/process.h:gettid"),
}

RULES = [
    replace(RULES[i], check_kind=SDP_CHECKS[rule.key][0],
            check_arg=SDP_CHECKS[rule.key][1])
    if rule.key in SDP_CHECKS else rule
    for i, rule in enumerate(RULES)
]

RULES_BY_KEY = {rule.key: rule for rule in RULES}
RULES_BY_ID = {rule.id: rule for rule in RULES}
