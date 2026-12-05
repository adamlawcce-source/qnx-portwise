# Port your first Linux app to QNX 8.0 with qnx-portwise

This is a hands-on codelab. You will take a small Linux service that uses
epoll, timerfd, Linux procfs, systemd notification, inotify and sockets, find
out exactly what will not survive the move to QNX, rewrite those pieces, and
cross-compile the result with a real QNX SDP 8.0 toolchain.

Every command and output below was run on a Linux host with Python 3 and a QNX
SDP 8.0 installed. The SDP is referred to as `~/qnx800` throughout; substitute
wherever you installed yours. Repository paths are relative to the root of
this repo (the directory containing `portwise/`).

## 1. What you will do, and what you need

You will:

1. Install (or locate) QNX SDP 8.0.
2. Scan `samples/linuxy-app` and read the report.
3. Replace each blocker with its QNX equivalent.
4. Re-scan until the project is clean.
5. Build the fixed app with `qcc`, and confirm with `file`/`readelf` that you
   produced an AArch64 QNX binary.

You need:

- A Linux host (the scanner itself is Python 3, standard library only).
- Python 3 with this repository checked out.
- For the scan steps: nothing else. `qnx-portwise` works without an SDP and
  reports every finding as unchecked.
- For the build steps: QNX SDP 8.0, a free non-commercial license, and about
  4 GB of disk space.

## 2. Get QNX SDP 8.0 (free for non-commercial use)

QNX offers a free non-commercial license through QNX Everywhere:

1. Go to <https://qnx.com/products/everywhere>, create/sign in to a myQNX
   account, accept the non-commercial terms and deploy the free SDP 8.0
   license to your account.
2. Download **QNX Software Center** for Linux and unpack it.
3. Install SDP 8.0 either through the QNX Software Center GUI, or headless
   with the CLI that ships inside QNX Software Center. That CLI is not on
   `PATH` by default: it lives in the QNX Software Center install directory,
   so run it from there (or with its full path):

```sh
cd <qnx-software-center-install-dir>
./qnxsoftwarecenter_clt -myqnx.user <email> -myqnx.password <password> \
    -installBaseline com.qnx.qnx800 -destination ~/qnx800
```

Notes, from actually doing this:

- The baseline unit is **`com.qnx.qnx800`**, not `com.qnx.sdp`. Using the wrong
  unit id is the usual reason the command appears to do nothing useful.
- The installed tree is about **3.6 GB**.
- If `qcc` later reports `license check failed`, activate the license from the
  same CLI and make sure the license file lands in `~/.qnx/license/`:

```sh
./qnxsoftwarecenter_clt -addLicenseKey <key>
./qnxsoftwarecenter_clt -activateAll
```

- Exact CLI flags and package ids are version-dependent. If yours differ, use
  the GUI once — it performs the same operations — or check
  `./qnxsoftwarecenter_clt -help`.

The result should contain `target/` and `host/`:

```sh
ls ~/qnx800
```

If you skip this section, you can still do steps 3–5. Steps 6–7 need the SDP.

## 3. Scan the sample

From the repository root:

```sh
python3 -m portwise scan samples/linuxy-app
```

Real output (trimmed to a few findings; the full run prints 13):

```
samples/linuxy-app/CMakeLists.txt:4: [BLOCKER] QNX044 C++11/14 support was discontinued in QNX SDP 8.0
    SDP 8.0 ships libc++ and supports C++17/C++20 only.
    fix: build with -std=c++17 or -std=c++20
samples/linuxy-app/CMakeLists.txt:8: [WARNING] QNX042 pkg-config finds host libraries unless pointed at the sysroot
    Host pkg-config resolves host .pc files, silently linking Linux libraries into a QNX build.
    fix: set PKG_CONFIG_SYSROOT_DIR=$QNX_TARGET and PKG_CONFIG_LIBDIR to the target .pc directories

samples/linuxy-app/main.c:20: [BLOCKER] QNX001 epoll is not available on QNX
    QNX has no epoll API; ionotify() is the kernel counterpart of epoll.
    fix: use poll()/select() for fd sets, or ionotify() plus pulses in a MsgReceive loop
samples/linuxy-app/main.c:62: [BLOCKER] QNX006 inotify needs -l fsnotify on QNX 8.0
    inotify exists on QNX 8.0 but moved out of libc into libfsnotify; without the flag the build fails to link. No `-l fsnotify` was found in this project's build files.
    fix: add `-l fsnotify` and make sure fsevmgr is running
samples/linuxy-app/main.c:131: [INFO] QNX001 epoll is not available on QNX
    QNX has no epoll API; ionotify() is the kernel counterpart of epoll. (inside __linux__ guard)
    fix: use poll()/select() for fd sets, or ionotify() plus pulses in a MsgReceive loop

10 blockers, 2 warnings, 1 info in 3 files
```

The process exits with status **1**, because there is at least one blocker.

Now scan again, this time pointing at the SDP. `--sdp` takes the SDP root —
the directory that contains `target/` and `host/`:

```sh
python3 -m portwise scan samples/linuxy-app --sdp ~/qnx800
```

The findings are the same, but each one whose claim can be tested is checked
against the installed headers, libraries and symbols. Trimmed output:

```
samples/linuxy-app/main.c:20: [BLOCKER] QNX001 epoll is not available on QNX [SDP-verified]
    QNX has no epoll API; ionotify() is the kernel counterpart of epoll.
    fix: use poll()/select() for fd sets, or ionotify() plus pulses in a MsgReceive loop
samples/linuxy-app/main.c:62: [BLOCKER] QNX006 inotify needs -l fsnotify on QNX 8.0 [SDP-verified]
    inotify exists on QNX 8.0 but moved out of libc into libfsnotify; without the flag the build fails to link. No `-l fsnotify` was found in this project's build files.
    fix: add `-l fsnotify` and make sure fsevmgr is running

10 blockers, 2 warnings, 1 info in 3 files
SDP: ~/qnx800 (aarch64le) — 9 of 13 findings SDP-verified, 0 contradicted
```

(The SDP path in that last line is shortened here; yours prints the path you
passed to `--sdp`.)

### How to read a finding

- **Severity** — `BLOCKER` means the code will not compile, link or run as-is.
  `WARNING` means it compiles but behaves differently or is risky. `INFO` is
  guidance, or a blocker that only applies inside an `#ifdef __linux__` branch.
- **Explanation** — why the Linux idiom does not carry over.
- **fix** — the QNX replacement.
- **`[SDP-verified]`** — the installed SDP confirms the rule's claim (for
  example, `sys/epoll.h` is absent, or `libfsnotify.so` exists).
- **contradicted** — the installed SDP disagrees with the rule. The finding is
  kept but downgraded to `INFO` and annotated. A contradiction is a signal that
  the rule, not your code, is out of date.
- **unchecked** — the rule makes no single mechanical claim (behavioural or
  style guidance), so there is nothing to test in the headers.

In this scan, 4 of the 13 findings are unchecked (the C++ standard, pkg-config
and uname build rules, and the procfs rule, whose claim is that QNX's `/proc`
does not contain Linux files — a runtime fact, not a header fact). The other 9
are verified.

## 4. Fix the blockers

Make a working copy so the sample stays pristine:

```sh
cp -r samples/linuxy-app /tmp/linuxy-app-fixed
cd /tmp/linuxy-app-fixed
```

Fix them in the order the report presents them.

### 4.1 CMake: C++14 and pkg-config/systemd

`CMakeLists.txt` is reported for the C++ standard (QNX044) and pkg-config
(QNX042). SDP 8.0 ships libc++ and supports C++17/C++20; C++11/14 were
discontinued. Host pkg-config would also happily find Linux `.pc` files and
link host libraries into a QNX build. Since nothing in the fixed app needs
pkg-config, drop it and the systemd dependency, and link the QNX libraries
directly.

```cmake
cmake_minimum_required(VERSION 3.16)
project(linuxy_app C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(linuxy-app main.c)
target_link_libraries(linuxy-app PRIVATE socket fsnotify slog2)
```

### 4.2 Makefile: link flags, CC, target

The Makefile trips four build rules:

- QNX038/QNX039/QNX040 — `-lrt`, `-ldl` and `-lpthread` do not exist. POSIX
  realtime functions and pthreads are in libc; `dlopen()` is in libc for
  dynamically linked programs.
- QNX043 — `$(shell uname -s)` sees the build host, not the QNX target, and
  takes the wrong branch.

Two more things to know before writing the Makefile:

- Set `CC = qcc` (plain assignment). `CC ?= qcc` does **not** work: GNU make
  defines `CC = cc` as a built-in default, so the `?=` never assigns. The
  sample's `CC ?= gcc` is silently ignored for the same reason.
- Select the target with `-Vgcc_ntoaarch64le` (or `-Vgcc_ntox86_64`).

```make
# linuxy-app: QNX SDP 8.0 build.
CC       = qcc
CFLAGS  ?= -Vgcc_ntoaarch64le -O2 -g -Wall -Wextra
LDFLAGS ?=
LIBS     = -l socket -l fsnotify -l slog2

OBJS = main.o

all: linuxy-app

linuxy-app: $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@ $(LDFLAGS) $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f linuxy-app $(OBJS)

.PHONY: all clean
```

The uname branch is gone: the target is chosen explicitly by the compiler
variant flag.

### 4.3 main.c: epoll → poll()

Finding QNX001: QNX has no epoll API. For two descriptors, `poll()` is the
direct replacement. Delete `epoll_create1`, `epoll_ctl`, `epoll_wait` and
`struct epoll_event`; build a `struct pollfd` array and call `poll()`. The
Linux-only guarded branch at the bottom of the file goes away with it, which
also clears the `[INFO]` finding at line 131.

### 4.4 main.c: timerfd → timer_create(CLOCK_MONOTONIC) with a pulse

Finding QNX002: there is no timerfd descriptor. QNX delivers timer expiries as
pulses to a channel:

- `ChannelCreate(0)` creates the channel.
- `ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0)` gives a connection id.
- `SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT, code, value)`
  fills the sigevent.
- `timer_create(CLOCK_MONOTONIC, &event, &timer)` plus `timer_settime()`
  start it.
- `MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL)` receives it. Use
  `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, ...)` if the loop must
  wake even when no pulse arrives.

`SIGEV_PULSE_PRIO_INHERIT` makes the pulse inherit the timer's priority
instead of using a fixed value — usually what you want for a periodic wakeup.

### 4.5 main.c: /proc/self/status → sysconf()/uname()

Finding QNX007: `/proc` exists, but it is QNX procfs; Linux files such as
`/proc/self/status` and `/proc/cpuinfo` are not there. There is no portable
way to read Linux's `VmRSS` line. Ask the system instead: `uname()` for
system/release/machine, `sysconf(_SC_PAGESIZE)` for the page size, and the
syspage or QNX procfs `/proc/<pid>/ctl` with `devctl(DCMD_PROC_*)` if you
really need process statistics.

### 4.6 main.c: systemd → slog2

Finding QNX011: QNX has no systemd, no `sd_notify` and no journal. Replace
`sd_notify()` with slog2 logging, which is the native structured logging path:

- register a buffer set with `slog2_register()` (slogger2 must be running),
- log with `slog2f()`/`slog2c()`.

`slog2c` is **not** printf-style. Its signature is:

```c
int slog2c(slog2_buffer_t buffer, _Uint16t code, _Uint8t severity,
           const char *data);
```

It returns `0` on success and `-1` on error.

`data` is the message; there is no format string and no varargs. Use
`slog2f()` when you need formatting. Link with `-l slog2`.

### 4.7 inotify and sockets: keep the code, add the flags

- QNX006: inotify exists on QNX 8.0, but in `libfsnotify`, not libc. Keep the
  `inotify_*` calls and add `-l fsnotify`; make sure `fsevmgr` is running on
  the target.
- QNX033: sockets live in io-sock's `libsocket`, not libc. Keep the socket
  calls and add `-l socket`.

Both flags are already in the Makefile and CMakeLists above.

### 4.8 The complete fixed main.c

This is the verified reference solution. Replace `main.c` with it.

```c
/*
 * linuxy-app, ported to QNX SDP 8.0.
 *
 * Changes from the Linux version:
 *  - epoll            -> poll()
 *  - timerfd          -> timer_create() with SIGEV_PULSE delivery
 *  - /proc/self/status-> sysconf() / uname()
 *  - systemd notify   -> slog2 logging
 *  - inotify          -> kept; needs -l fsnotify on QNX 8.0
 *  - sockets          -> kept; needs -l socket on QNX
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define WATCH_DIR "/tmp"
#define LISTEN_PORT 8080
#define PULSE_CODE_TIMER 1

static slog2_buffer_t log_buffer;
static int inotify_fd = -1;
static int pulse_chid = -1;

static void log_info(const char *msg)
{
    if (log_buffer != NULL)
        slog2c(log_buffer, 0, SLOG2_INFO, msg);
    fprintf(stderr, "%s\n", msg);
}

static void print_system_info(void)
{
    struct utsname uts;

    /* QNX has no /proc/self/status; ask the system directly. */
    if (uname(&uts) == 0)
        printf("system: %s %s (%s)\n", uts.sysname, uts.release, uts.machine);
    printf("page size: %ld bytes\n", sysconf(_SC_PAGESIZE));
}

static int setup_timer(void)
{
    struct sigevent event;
    struct itimerspec interval;
    timer_t timer;
    int coid;

    pulse_chid = ChannelCreate(0);
    if (pulse_chid < 0) {
        perror("ChannelCreate");
        return -1;
    }
    coid = ConnectAttach(0, 0, pulse_chid, _NTO_SIDE_CHANNEL, 0);
    if (coid < 0) {
        perror("ConnectAttach");
        return -1;
    }

    SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT,
                     PULSE_CODE_TIMER, 0);
    if (timer_create(CLOCK_MONOTONIC, &event, &timer) < 0) {
        perror("timer_create");
        return -1;
    }

    memset(&interval, 0, sizeof(interval));
    interval.it_value.tv_sec = 5;
    interval.it_interval.tv_sec = 5;
    if (timer_settime(timer, 0, &interval, NULL) < 0) {
        perror("timer_settime");
        return -1;
    }
    return 0;
}

static int setup_inotify(void)
{
    inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd < 0) {
        perror("inotify_init1");
        return -1;
    }
    if (inotify_add_watch(inotify_fd, WATCH_DIR, IN_CREATE | IN_DELETE) < 0) {
        perror("inotify_add_watch");
        return -1;
    }
    return 0;
}

static int setup_listener(void)
{
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 8) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void *accept_worker(void *arg)
{
    int listen_fd = *(int *)arg;
    int client = accept(listen_fd, NULL, NULL);

    if (client < 0) {
        fprintf(stderr, "accept: %s\n", strerror(errno));
        return NULL;
    }
    close(client);
    return NULL;
}

static void watch_events(int listen_fd)
{
    struct pollfd fds[2];

    fds[0].fd = listen_fd;
    fds[0].events = POLLIN;
    fds[1].fd = inotify_fd;
    fds[1].events = POLLIN;

    for (;;) {
        struct _pulse pulse;
        uint64_t timeout_ns = 1000000000ULL; /* 1 second */
        int ready = poll(fds, 2, 0);
        int i;

        for (i = 0; i < 2; i++) {
            if (ready > 0 && (fds[i].revents & POLLIN))
                fprintf(stderr, "event on fd %d\n", fds[i].fd);
        }

        /* Wait at most 1s for the timer pulse, then loop back to poll(). */
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE,
                     NULL, &timeout_ns, NULL);
        if (MsgReceivePulse(pulse_chid, &pulse, sizeof(pulse), NULL) == 0 &&
            pulse.code == PULSE_CODE_TIMER)
            log_info("timer pulse");
    }
}

int main(void)
{
    slog2_buffer_set_config_t config;
    int listen_fd;
    pthread_t worker;

    memset(&config, 0, sizeof(config));
    config.buffer_set_name = "linuxy-app";
    config.num_buffers = 1;
    config.verbosity_level = SLOG2_INFO;
    config.buffer_config[0].buffer_name = "main";
    config.buffer_config[0].num_pages = 1;
    if (slog2_register(&config, &log_buffer, 0) < 0)
        log_buffer = NULL;

    log_info("linuxy-app starting");

    if (setup_timer() < 0 || setup_inotify() < 0)
        return 1;

    listen_fd = setup_listener();
    if (listen_fd < 0)
        return 1;
    pthread_create(&worker, NULL, accept_worker, &listen_fd);

    print_system_info();
    watch_events(listen_fd);
    return 0;
}
```

Every change in that file maps back to a finding: `poll.h`/`poll()` to QNX001,
the channel + `SIGEV_PULSE` timer to QNX002, `uname()`/`sysconf()` to QNX007,
`slog2_*` to QNX011, and the retained `inotify_*` and socket code to QNX006
and QNX033 (fixed by link flags, not by code changes).

## 5. Re-scan the fixed project

Section 4 left you in `/tmp/linuxy-app-fixed`, but `python3 -m portwise`
needs the repository root on `sys.path`. Go back first (adjust the path to
where you checked out this repo), then run the same command on the fixed
copy:

```sh
cd /path/to/qnx-portwise
python3 -m portwise scan /tmp/linuxy-app-fixed
```

Real output:

```
No findings.

0 blockers, 0 warnings, 0 info in 3 files
```

Exit status is **0**. If you kept the SDP installed, add `--sdp ~/qnx800`;
it prints the same result followed by the SDP summary line.

## 6. Cross-compile with the QNX toolchain

Enter the SDP environment (this puts `qcc` on `PATH` and sets `QNX_TARGET`):

```sh
source ~/qnx800/qnxsdp-env.sh
cd /tmp/linuxy-app-fixed
make clean
make
```

Real build output:

```
qcc -Vgcc_ntoaarch64le -O2 -g -Wall -Wextra -c main.c -o main.o
qcc -Vgcc_ntoaarch64le -O2 -g -Wall -Wextra main.o -o linuxy-app  -l socket -l fsnotify -l slog2
```

Now a minimal hello world, to see what a QNX binary looks like:

```sh
cat > hello.c <<'EOF'
#include <stdio.h>
int main(void) { printf("hello from QNX\n"); return 0; }
EOF
qcc -Vgcc_ntoaarch64le -o hello hello.c
file hello
readelf -h hello
```

Real output:

```
hello: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /usr/lib/ldqnx-64.so.2, BuildID[md5/uuid]=965a49998192829e654ea23ea1731da7, with debug_info, not stripped
```

```
ELF Header:
  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 
  Class:                             ELF64
  Data:                              2's complement, little endian
  Version:                           1 (current)
  OS/ABI:                            UNIX - System V
  ABI Version:                       0
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           AArch64
  Version:                           0x1
  Entry point address:               0x6f0
  Start of program headers:          64 (bytes into file)
```

The tell that this is a QNX binary and not a Linux one is the interpreter:
`/usr/lib/ldqnx-64.so.2`, the QNX dynamic loader. A Linux AArch64 binary would
name `ld-linux-aarch64.so.1`. `Class: ELF64` and `Machine: AArch64` confirm the
target architecture. (Your `BuildID` and `Entry point address` will differ.)

You can repeat the build for x86_64 with `-Vgcc_ntox86_64`; note that the
`--arch` option of the scanner is a separate choice, used only to pick which
`lib` directory is checked.

## 7. Prove findings and auto-fix build files

Two options shorten the loop. `--probe` asks the real `qcc` from your SDP to
compile and link a minimal probe for each testable rule, so a blocker is
backed by the compiler rather than by a header grep:

```sh
python3 -m portwise scan samples/linuxy-app --sdp ~/qnx800 --probe
```

Real output (abridged; the probes add about a second):

```
samples/linuxy-app/Makefile:5: [BLOCKER] QNX038 -lrt is not needed and not available on QNX [SDP-verified] [qcc-proven]
    QNX has no librt.so; the POSIX realtime functions live in libc.
    fix: remove `-lrt` from the link line

samples/linuxy-app/main.c:20: [BLOCKER] QNX001 epoll is not available on QNX [SDP-verified] [qcc-proven]
    QNX has no epoll API; ionotify() is the kernel counterpart of epoll.

10 blockers, 2 warnings, 1 info in 3 files
SDP: /home/you/qnx800 (aarch64le) — 9 of 13 findings SDP-verified, 0 contradicted
qcc probes (aarch64le): 9 proven, 0 contradicted, 0 errors
```

The inotify and socket findings are proven too, but by a *positive control*:
the probe is the suggested `-l fsnotify` / `-l socket`, and it links. A probe
that unexpectedly succeeds (for an absence rule) or fails (for a link rule)
is reported as contradicted, downgraded to info, and kept — never silently
dropped. A broken toolchain reports probe errors and never counts them as
proof.

`--fix` applies the safe build-file edits for you. Always preview first, and
work on a copy so the sample stays intact:

```sh
cp -a samples/linuxy-app /tmp/linuxy-app-autofix
python3 -m portwise scan /tmp/linuxy-app-autofix --sdp ~/qnx800 --fix --dry-run
```

Real output:

```
--- a/CMakeLists.txt
+++ b/CMakeLists.txt
@@ -1,7 +1,7 @@
-set(CMAKE_CXX_STANDARD 14)
+set(CMAKE_CXX_STANDARD 17)
--- a/Makefile
+++ b/Makefile
@@ -2,7 +2,7 @@
-LIBS     = -lrt -ldl -lpthread
+LIBS     = -l fsnotify -l socket

dry run: no files written
```

Nothing was written. Drop `--dry-run` to apply:

```sh
python3 -m portwise scan /tmp/linuxy-app-autofix --sdp ~/qnx800 --fix
```

```
fixed CMakeLists.txt: raised the C++ standard to C++17
fixed Makefile: removed `-lrt` from the link line; removed `-ldl` from the link line; removed `-lpthread` from the link line; appended `-l fsnotify` to LIBS; appended `-l socket` to LIBS
...
4 blockers, 2 warnings, 1 info in 3 files
```

The source-level blockers (epoll, timerfd, systemd, `/proc`) remain, because
`--fix` never rewrites C code; section 4 is still the way to fix those. Running
`--fix` again prints `no safe fixes to apply`. Exit code 2 is returned for
`--dry-run` without `--fix`, or for `--probe` without an SDP.

## 8. Honest limits and next steps

- **Pattern matching, not a compiler.** `qnx-portwise` uses regular
  expressions over source and build files. It does not preprocess, expand
  macros, follow includes or type-check. Code hidden behind macros or
  generated at build time can be missed, and a rule can fire on a use a
  compiler would remove anyway. The cross-build in step 6 is the real proof
  that the fixed app compiles and links.
- **Build success is not runtime success.** inotify needs `fsevmgr` running
  on the target; pulse priorities, channel-side attachment, and the interaction
  between `poll()` and `MsgReceivePulse()` are runtime behaviour. Test on a QNX
  target or in QEMU.
- **The SDP check is a header/library/symbol check.** It reads the app-facing
  header named by the rule, strips comments and `#undef` lines, and looks for
  the symbol as a whole word. It does not evaluate `#if` conditions or follow
  includes, so feature-macro gating and per-architecture differences can still
  surprise you.
- **Version-dependent details.** Audio (early SDP 8.0 shipped no audio
  framework), io-sock contents, `qnxsoftwarecenter_clt` flags and package ids
  vary by SDP release and patch level. When in doubt, check your installed
  headers and `qcc --version` output.
- **`--probe` proves compile/link behaviour, not runtime behaviour.** It runs
  the real qcc on one minimal program per rule for the selected SDP and arch;
  it does not build your app, run it, or prove anything about another SDP or
  architecture.
- **`--fix` edits build files only.** It never rewrites source, and bare `rt`,
  `dl`, `pthread` names inside `target_link_libraries()` are not detected or
  fixed today (the rules match the `-l` form).
- **Next steps.** Run the scanner on your own project, fix blockers first,
  re-scan, then cross-compile. Use `--format sarif` to feed findings into your
  CI, and `--sdp` to keep the rule set honest against the SDP you actually
  build with.
