#!/usr/bin/env python3
"""Build the qnx-portwise Devpost demo video.

Real commands, real output: scans are executed here and their stdout is
rendered into terminal frames with PIL. Narration clips live in audio/
(generated from narration.json with /opt/hatch/bin/tts). Captions are
burned in from an ASS file timed to the narration.

Output: qnx-portwise-demo.mp4 (1920x1080, H.264 + AAC, < 3:00)
"""
import json
import os
import re
import subprocess
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

DEMO_DIR = os.path.dirname(os.path.abspath(__file__))
PORTWISE_DIR = os.path.dirname(DEMO_DIR)
FRAMES = os.path.join(DEMO_DIR, "frames")
os.makedirs(FRAMES, exist_ok=True)

W, H = 1920, 1080
BG_TOP, BG_BOT = (10, 13, 20), (17, 23, 34)
TERM_X, TERM_Y, TERM_W, TERM_H = 110, 70, 1700, 850
TITLEBAR_H = 52
PAD = 34
FONT_MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
FONT_SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_SANS_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO_SIZE = 29
LINE_H = 41
MAX_COLS = 90

C_TEXT = (201, 209, 217)
C_DIM = (139, 148, 158)
C_WHITE = (240, 246, 252)
C_GREEN = (63, 185, 80)
C_GREEN_L = (126, 231, 135)
C_RED = (255, 123, 114)
C_AMBER = (227, 179, 65)
C_BLUE = (121, 192, 255)
C_PURPLE = (210, 168, 255)
C_TERM_BG = (13, 17, 23)
C_TERM_BORDER = (42, 51, 66)
C_TITLEBAR = (22, 27, 34)
C_HL_BG = (20, 60, 32)        # SDP-verified highlight
C_HL_BG_HOT = (28, 95, 48)    # pulsing highlight
C_BOX = (63, 185, 80)

mono = ImageFont.truetype(FONT_MONO, MONO_SIZE)
mono_b = ImageFont.truetype(FONT_MONO_B, MONO_SIZE)
CHAR_W = mono.getlength("M")


def run(cmd, cwd=PORTWISE_DIR):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    out = r.stdout
    assert "/home/" not in out, f"personal path leaked: {cmd}"
    return out, r.returncode


def probe_duration(path):
    r = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "csv=p=0", path], capture_output=True, text=True)
    return float(r.stdout.strip())


# ---------------------------------------------------------------- spans
# A rendered line is a list of spans: (text, color, bold, highlight)
# highlight: None | "hl" | "hot"

FINDING_RE = re.compile(
    r"^(\S+:\d+:) \[(BLOCKER|WARNING|INFO)\] (QNX\d+) (.*?)"
    r"(\s\[SDP-verified\])?(\s\[qcc-proven\])?$")
SUMMARY_RE = re.compile(r"^\d+ blockers, \d+ warnings, \d+ info in \d+ files$")


def colorize(line):
    m = FINDING_RE.match(line)
    if m:
        path, sev, rule, title, verified, proven = m.groups()
        sev_color = {"BLOCKER": C_RED, "WARNING": C_AMBER, "INFO": C_BLUE}[sev]
        spans = [(path + " ", C_BLUE, False, None),
                 (f"[{sev}]", sev_color, True, None),
                 (f" {rule} ", C_PURPLE, False, None),
                 (title, C_WHITE, True, None)]
        if verified:
            spans.append((" [SDP-verified]", C_GREEN_L, True, "hl"))
        if proven:
            spans.append((" [qcc-proven]", C_GREEN_L, True, "hl"))
        return spans
    if line.startswith("qcc probes"):
        return [(line, C_GREEN_L, True, "hl")]
    if line.startswith(("--- a/", "+++ b/")):
        return [(line, C_DIM, True, None)]
    if line.startswith("@@"):
        return [(line, C_PURPLE, False, None)]
    if line.startswith("+"):
        return [(line, C_GREEN_L, False, None)]
    if line.startswith("-"):
        return [(line, C_RED, False, None)]
    if line.startswith("fixed "):
        return [(line, C_GREEN_L, True, None)]
    if line.startswith("dry run:"):
        return [(line, C_AMBER, True, None)]
    if line.startswith("    fix:"):
        return [("    fix:", C_GREEN, True, None),
                (line[len("    fix:"):], C_GREEN_L, False, None)]
    if line.startswith("    "):
        return [(line, C_DIM, False, None)]
    if SUMMARY_RE.match(line):
        return [(line, C_WHITE, True, None)]
    if line.startswith("SDP:"):
        return [(line, C_GREEN_L, True, "hl")]
    if line.startswith("No findings"):
        return [(line, C_GREEN_L, True, None)]
    if line.startswith("#"):
        return [(line, C_DIM, False, None)]
    return [(line, C_TEXT, False, None)]


def wrap_spans(spans, cols=MAX_COLS):
    """Wrap a span list to <= cols chars; continuation indent 6 spaces."""
    plain = "".join(s[0] for s in spans)
    if len(plain) <= cols:
        return [spans]
    # build char -> span-attrs map
    chars = []
    for text, color, bold, hl in spans:
        for ch in text:
            chars.append((ch, color, bold, hl))
    lines, cur, last_space = [], [], -1
    indent = 6
    limit = cols
    for i, item in enumerate(chars):
        if item[0] == " ":
            last_space = len(cur)
        cur.append(item)
        if len(cur) > limit and last_space > 0:
            lines.append(cur[:last_space])
            rest = cur[last_space + 1:]
            cur = [(" ", C_TEXT, False, None)] * indent + rest
            last_space = -1
            limit = cols
    if cur:
        lines.append(cur)
    # regroup chars into spans
    out = []
    for line_chars in lines:
        grouped = []
        for ch, color, bold, hl in line_chars:
            if grouped and grouped[-1][1:] == (color, bold, hl):
                grouped[-1] = (grouped[-1][0] + ch, color, bold, hl)
            else:
                grouped.append((ch, color, bold, hl))
        out.append(grouped)
    return out


def output_lines(text):
    lines = []
    for raw in text.rstrip("\n").split("\n"):
        lines.extend(wrap_spans(colorize(raw)))
    return lines


def command_line(cmd, typed=None):
    shown = cmd if typed is None else cmd[:typed]
    return [("$ ", C_GREEN, True, None), (shown, C_WHITE, True, None)]


# ---------------------------------------------------------------- frames
def bg_image():
    img = Image.new("RGB", (W, H), BG_TOP)
    grad = Image.new("RGB", (1, H))
    for y in range(H):
        t = y / H
        grad.putpixel((0, y), tuple(
            int(BG_TOP[i] + (BG_BOT[i] - BG_TOP[i]) * t) for i in range(3)))
    img.paste(grad.resize((W, H)), (0, 0))
    return img


BASE_BG = bg_image()


def draw_terminal(img, lines, cursor=False, hot_line=None, box_line=None):
    d = ImageDraw.Draw(img, "RGBA")
    x0, y0 = TERM_X, TERM_Y
    x1, y1 = TERM_X + TERM_W, TERM_Y + TERM_H
    d.rounded_rectangle([x0, y0, x1, y1], 16, fill=C_TERM_BG,
                        outline=C_TERM_BORDER, width=2)
    # title bar
    d.rounded_rectangle([x0, y0, x1, y0 + TITLEBAR_H], 16, fill=C_TITLEBAR)
    d.rectangle([x0, y0 + TITLEBAR_H - 16, x1, y0 + TITLEBAR_H], fill=C_TITLEBAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = x0 + 34 + i * 34
        d.ellipse([cx - 9, y0 + TITLEBAR_H // 2 - 9,
                   cx + 9, y0 + TITLEBAR_H // 2 + 9], fill=c)
    title_font = ImageFont.truetype(FONT_SANS, 24)
    title = "qnx-portwise — demo"
    tw = d.textlength(title, font=title_font)
    d.text(((W - tw) / 2, y0 + 13), title, font=title_font, fill=C_DIM)

    body_x = x0 + PAD
    body_y = y0 + TITLEBAR_H + 22
    max_lines = (TERM_H - TITLEBAR_H - 40) // LINE_H
    visible = lines[-max_lines:]
    first_idx = len(lines) - len(visible)
    for i, spans in enumerate(visible):
        ly = body_y + i * LINE_H
        lx = body_x
        abs_idx = first_idx + i
        if box_line is not None and abs_idx == box_line:
            d.rounded_rectangle(
                [body_x - 12, ly - 4, x1 - PAD + 12, ly + LINE_H - 2],
                8, outline=C_BOX, width=2)
        for text, color, bold, hl in spans:
            font = mono_b if bold else mono
            tw = CHAR_W * len(text)
            if hl:
                bgc = C_HL_BG_HOT if (hl == "hot" or abs_idx == hot_line) else C_HL_BG
                d.rounded_rectangle([lx - 4, ly - 2, lx + tw + 4, ly + LINE_H - 6],
                                    6, fill=bgc)
            d.text((lx, ly), text, font=font, fill=color)
            lx += tw
        if cursor and i == len(visible) - 1:
            d.rectangle([lx + 4, ly + 4, lx + 4 + CHAR_W * 0.62, ly + LINE_H - 8],
                        fill=C_GREEN)
    return img


def card_frame(title, lines, accent=C_GREEN):
    img = BASE_BG.copy()
    d = ImageDraw.Draw(img)
    # accent bar
    d.rectangle([W // 2 - 60, 300, W // 2 + 60, 308], fill=accent)
    tf = ImageFont.truetype(FONT_SANS_B, 110)
    tw = d.textlength(title, font=tf)
    d.text(((W - tw) / 2, 345), title, font=tf, fill=C_WHITE)
    y = 520
    for text, size, color, bold in lines:
        f = ImageFont.truetype(FONT_SANS_B if bold else FONT_SANS, size)
        tw = d.textlength(text, font=f)
        d.text(((W - tw) / 2, y), text, font=f, fill=color)
        y += int(size * 1.55)
    return img


_frame_n = 0


def save_frame(img):
    global _frame_n
    path = os.path.join(FRAMES, f"f{_frame_n:04d}.png")
    img.save(path)
    _frame_n += 1
    return path


# ---------------------------------------------------------------- timeline
# segments: list of (png_path, duration_seconds)
segments = []
scene_starts = {}   # scene id -> start time
scene_durs = {}


def add(img, dur):
    segments.append((save_frame(img), dur))


def term_frame(lines, **kw):
    return draw_terminal(BASE_BG.copy(), lines, **kw)


def typing_states(prev_lines, cmd, total_dur):
    """Yield (lines, dur) typing the command after prev_lines."""
    steps = []
    n = len(cmd)
    pos = 0
    while pos < n:
        pos = min(n, pos + 3)
        steps.append(pos)
    per = total_dur / len(steps)
    for pos in steps:
        yield prev_lines + [command_line(cmd, pos)], per, pos == n


def main():
    nar = json.load(open(os.path.join(DEMO_DIR, "narration.json")))
    audio_dur = {k: probe_duration(os.path.join(DEMO_DIR, "audio", f"{k}.mp3"))
                 for k in nar}
    print("narration durations:", {k: round(v, 1) for k, v in audio_dur.items()})

    # ---- real tool output -------------------------------------------
    out_linuxy, rc1 = run([sys.executable, "-m", "portwise", "scan",
                           "samples/linuxy-app"])
    out_sdp, rc2 = run([sys.executable, "-m", "portwise", "scan",
                        "samples/linuxy-app", "--sdp", "../qnx800"])
    out_clean, rc3 = run([sys.executable, "-m", "portwise", "scan",
                          "samples/clean-posix-app"])
    out_sarif, _ = run([sys.executable, "-m", "portwise", "scan",
                        "samples/linuxy-app", "--format", "sarif",
                        "--sdp", "../qnx800"])
    assert (rc1, rc2, rc3) == (1, 1, 0), (rc1, rc2, rc3)
    sarif_head = "\n".join(out_sarif.split("\n")[:8]) + "\n"
    assert "informationUri" not in sarif_head
    print("scan outputs captured; exit codes", rc1, rc2, rc3)

    # ---- probe + fix runs (also real) --------------------------------
    out_probe, rc7 = run([sys.executable, "-m", "portwise", "scan",
                          "samples/linuxy-app", "--sdp", "../qnx800",
                          "--probe"])
    assert rc7 == 1 and "9 proven, 0 contradicted, 0 errors" in out_probe, \
        out_probe[-400:]
    # fix operates on a copy; the repo sample is never mutated
    import shutil
    shutil.rmtree("/tmp/linuxy-app", ignore_errors=True)
    run(["cp", "-r", "samples/linuxy-app", "/tmp/linuxy-app"])
    dry_cmd = ("python3 -m portwise scan /tmp/linuxy-app "
               "--fix --dry-run | head -23")
    r = subprocess.run(dry_cmd, shell=True, cwd=PORTWISE_DIR,
                       capture_output=True, text=True)
    out_dry = r.stdout
    assert "/home/" not in out_dry and "dry run: no files written" in out_dry
    out_fix, rc8 = run([sys.executable, "-m", "portwise", "scan",
                        "/tmp/linuxy-app", "--fix"])
    assert rc8 == 1 and "4 blockers, 2 warnings, 1 info" in out_fix, \
        out_fix[-400:]
    print("probe + fix outputs captured")

    blank = [[]]
    t = 0.0

    def scene(sid, min_dur):
        nonlocal t
        dur = max(min_dur, audio_dur[sid] + 1.2)
        scene_starts[sid] = t
        scene_durs[sid] = dur
        t += dur
        return dur

    # ---- S1 title card ----------------------------------------------
    dur = scene("s1", 7.0)
    add(card_frame("qnx-portwise", [
        ("Will your Linux C/C++ app port to QNX 8.0?", 46, C_WHITE, True),
        ("Host-side portability scanner for QNX SDP 8.0", 34, C_DIM, False),
        ("Python 3 · standard library only · no toolchain needed to scan",
         30, C_DIM, False),
    ]), dur)

    # ---- S2 linuxy scan ---------------------------------------------
    dur = scene("s2", 20.0)
    cmd2 = "python3 -m portwise scan samples/linuxy-app"
    type_dur = 1.7
    for lines, d, done in typing_states([], cmd2, type_dur):
        add(term_frame(lines, cursor=True), d)
    body = output_lines(out_linuxy)
    # reveal in finding-sized chunks: split at blank lines / summary
    chunks, cur = [], []
    for ln in body:
        cur.append(ln)
        if ln == []:
            chunks.append(cur)
            cur = []
    if cur:
        chunks.append(cur)
    reveal_total = dur - type_dur - 2.5   # hold 2.5s at end
    per_chunk = reveal_total / len(chunks)
    shown = [command_line(cmd2)]
    for chunk in chunks:
        shown = shown + chunk
        add(term_frame(shown), per_chunk)
    add(term_frame(shown), 2.5)

    # ---- S3 SDP-verified scan ---------------------------------------
    dur = scene("s3", 24.0)
    cmd3 = "python3 -m portwise scan samples/linuxy-app --sdp ../qnx800"
    for lines, d, done in typing_states([], cmd3, type_dur):
        add(term_frame(lines, cursor=True), d)
    body3 = output_lines(out_sdp)
    chunks3, cur = [], []
    for ln in body3:
        cur.append(ln)
        if ln == []:
            chunks3.append(cur)
            cur = []
    if cur:
        chunks3.append(cur)
    # fast reveal (viewer has seen the findings), then highlight cycle
    reveal3 = min(6.0, dur * 0.25)
    per3 = reveal3 / len(chunks3)
    shown3 = [command_line(cmd3)]
    for chunk in chunks3:
        shown3 = shown3 + chunk
        add(term_frame(shown3), per3)
    # indices of lines carrying an [SDP-verified] tag, among visible tail
    max_lines = (TERM_H - TITLEBAR_H - 40) // LINE_H
    first_visible = len(shown3) - max_lines
    verified_idx = [i for i, spans in enumerate(shown3)
                    if any(hl for *_x, hl in spans) and i >= first_visible]
    sdp_summary_idx = len(shown3) - 1
    remaining = dur - type_dur - reveal3
    cycle = verified_idx + [sdp_summary_idx]
    per_hot = remaining / (len(cycle) + 1)
    for idx in cycle:
        add(term_frame(shown3, hot_line=idx,
                       box_line=sdp_summary_idx if idx == sdp_summary_idx else None),
            per_hot)
    add(term_frame(shown3, box_line=sdp_summary_idx), per_hot)

    # ---- S7 qcc probes ----------------------------------------------
    dur = scene("s7", 18.0)
    cmd7 = ("python3 -m portwise scan samples/linuxy-app "
            "--sdp ../qnx800 --probe")
    for lines, d, done in typing_states([], cmd7, type_dur):
        add(term_frame(lines, cursor=True), d)
    body7 = output_lines(out_probe)
    chunks7, cur = [], []
    for ln in body7:
        cur.append(ln)
        if ln == []:
            chunks7.append(cur)
            cur = []
    if cur:
        chunks7.append(cur)
    reveal7 = min(5.0, dur * 0.3)
    per7 = reveal7 / len(chunks7)
    shown7 = [command_line(cmd7)]
    for chunk in chunks7:
        shown7 = shown7 + chunk
        add(term_frame(shown7), per7)
    max_lines = (TERM_H - TITLEBAR_H - 40) // LINE_H
    first_visible = len(shown7) - max_lines
    proven_idx = [i for i, spans in enumerate(shown7)
                  if any("qcc-proven" in s[0] for s in spans)
                  and i >= first_visible]
    probe_summary_idx = len(shown7) - 1
    remaining = dur - type_dur - reveal7
    cycle = proven_idx + [probe_summary_idx]
    per_hot = remaining / (len(cycle) + 1)
    for idx in cycle:
        add(term_frame(shown7, hot_line=idx,
                       box_line=probe_summary_idx
                       if idx == probe_summary_idx else None), per_hot)
    add(term_frame(shown7, box_line=probe_summary_idx), per_hot)

    # ---- S8 auto-fix --------------------------------------------------
    dur = scene("s8", 21.0)
    cmd8a = "cp -r samples/linuxy-app /tmp/linuxy-app"
    for lines, d, done in typing_states([], cmd8a, 1.2):
        add(term_frame(lines, cursor=True), d)
    shown8 = [command_line(cmd8a)]
    add(term_frame(shown8), 0.6)
    for lines, d, done in typing_states(shown8, dry_cmd, 2.0):
        add(term_frame(lines, cursor=True), d)
    shown8 = shown8 + [command_line(dry_cmd)] + output_lines(out_dry)
    dry_hold = dur * 0.42
    add(term_frame(shown8), dry_hold)
    cmd8b = "python3 -m portwise scan /tmp/linuxy-app --fix"
    shown8b = [command_line(cmd8b)]
    for lines, d, done in typing_states([], cmd8b, 1.5):
        add(term_frame(lines, cursor=True), d)
    body8 = output_lines(out_fix)
    chunks8, cur = [], []
    for ln in body8:
        cur.append(ln)
        if ln == []:
            chunks8.append(cur)
            cur = []
    if cur:
        chunks8.append(cur)
    fix_summary_idx = len(shown8b) + len(body8) - 1
    rest8 = dur - 1.2 - 0.6 - 2.0 - dry_hold - 1.5
    reveal8 = rest8 * 0.55
    per8 = reveal8 / len(chunks8)
    for chunk in chunks8:
        shown8b = shown8b + chunk
        add(term_frame(shown8b), per8)
    add(term_frame(shown8b, box_line=fix_summary_idx), rest8 - reveal8)

    # ---- S4 clean scan ----------------------------------------------
    dur = scene("s4", 8.0)
    cmd4 = "python3 -m portwise scan samples/clean-posix-app"
    for lines, d, done in typing_states([], cmd4, 1.5):
        add(term_frame(lines, cursor=True), d)
    shown4 = [command_line(cmd4)] + output_lines(out_clean)
    add(term_frame(shown4), dur - 1.5)

    # ---- S5 tutorial + formats --------------------------------------
    dur = scene("s5", 14.0)
    cmd5 = ("python3 -m portwise scan samples/linuxy-app "
            "--format sarif --sdp ../qnx800 | head -8")
    for lines, d, done in typing_states([], cmd5, 2.2):
        add(term_frame(lines, cursor=True), d)
    shown5 = [command_line(cmd5)] + output_lines(sarif_head)
    add(term_frame(shown5), 3.0)
    notes = [
        "# tutorial.md: fix every finding, re-scan clean, cross-compile with qcc",
        "# --format json also available · exit 0 = clean, 1 = blockers found",
    ]
    note_lines = [colorize(n) for n in notes]
    rest = dur - 2.2 - 3.0
    add(term_frame(shown5 + blank + note_lines[:1]), rest / 2)
    add(term_frame(shown5 + blank + note_lines), rest / 2)

    # ---- S6 end card -------------------------------------------------
    dur = scene("s6", 7.0)
    add(card_frame("qnx-portwise", [
        ("Know what breaks — with proof from your own SDP — before you port.",
         40, C_WHITE, True),
        ("54 rules · SDP-verified · qcc-proven · auto-fix · JSON / SARIF",
         32, C_DIM, False),
        ("github.com/adamlawcce-source/qnx-portwise", 30, C_GREEN_L, True),
    ]), dur)

    total = t
    print(f"scenes: {scene_durs}")
    print(f"total duration: {total:.1f}s, frames: {len(segments)}")
    assert total < 175, "over 2:55!"

    # ---- captions (ASS) ----------------------------------------------
    captions = {
        "s1": "Will your Linux C/C++ application port to QNX 8.0? "
              "qnx-portwise is a host-side scanner that answers that question "
              "before you cross-compile anything.",
        "s2": "Here is a small Linux project: epoll, timerfd, systemd, procfs. "
              "One command scans the sources and the build files. "
              "Ten blockers, two warnings. "
              "Every finding names the file and line, explains why it breaks "
              "on QNX, and suggests the QNX replacement: "
              "poll or ionotify instead of epoll, "
              "timer_create with pulses instead of timerfd, "
              "sysconf instead of procfs. "
              "It also catches build problems: link flags that do not exist "
              "on QNX, and missing QNX libraries, like libsocket and libfsnotify.",
        "s3": "But a rule list can go stale. "
              "So portwise can check its own findings against a real, "
              "installed QNX SDP 8.0. "
              "38 of its 54 rules carry a claim that can be tested "
              "mechanically: a header that should be absent, a library that "
              "should exist, a symbol that should be declared. "
              "Point it at your SDP, and each finding is marked SDP-verified, "
              "or downgraded if the installed SDP contradicts the rule. "
              "Here, 9 of 13 findings are verified against the actual SDP "
              "headers and libraries, and none are contradicted. "
              "You are not trusting a checklist. "
              "You are reading evidence from your own toolchain.",
        "s7": "Header checks are evidence. Compiler probes are proof. "
              "With the probe flag, portwise test-compiles each claim "
              "with the real qcc cross compiler. "
              "Nine findings: qcc-proven. Zero contradicted.",
        "s8": "The mechanical fixes need no human. "
              "Dry run shows the exact diff first. "
              "Apply it, and blockers drop from ten to four. "
              "What remains genuinely needs source changes.",
        "s4": "And when a project is already portable, it says so. "
              "No findings, exit code zero, ready for CI.",
        "s5": "The repository includes a step-by-step tutorial that ports "
              "this sample to a clean scan and a qcc cross-compile, "
              "plus JSON and SARIF output for your build pipeline.",
        "s6": "qnx-portwise. Know what breaks, with proof from your own SDP, "
              "before you port.",
    }

    def ass_time(sec):
        h = int(sec // 3600)
        m = int(sec % 3600 // 60)
        s = sec % 60
        return f"{h}:{m:02d}:{s:05.2f}"

    def caption_chunks(text, max_len=95):
        sentences = re.split(r"(?<=[.?:]) ", text)
        chunks = []
        for sent in sentences:
            words, cur = sent.split(), ""
            for w in words:
                if len(cur) + len(w) + 1 > max_len and cur:
                    chunks.append(cur)
                    cur = w
                else:
                    cur = f"{cur} {w}".strip()
            if cur:
                chunks.append(cur)
        return chunks

    events = []
    for sid, text in captions.items():
        start = scene_starts[sid] + 0.3
        span = audio_dur[sid]
        chunks = caption_chunks(text)
        total_chars = sum(len(c) for c in chunks)
        cur = start
        for c in chunks:
            cdur = span * len(c) / total_chars
            wrapped = "\\N".join(textwrap.wrap(c, 58))
            events.append(
                f"Dialogue: 0,{ass_time(cur)},{ass_time(cur + cdur)},"
                f"Default,,0,0,0,,{wrapped}")
            cur += cdur

    ass = f"""[Script Info]
Title: qnx-portwise demo captions
ScriptType: v4.00+
PlayResX: {W}
PlayResY: {H}
WrapStyle: 0

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Default,DejaVu Sans,44,&H00FFFFFF,&H000000FF,&H00000000,&HA0000000,-1,0,0,0,100,100,0,0,1,3,1,2,120,120,36,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
""" + "\n".join(events) + "\n"
    with open(os.path.join(DEMO_DIR, "captions.ass"), "w") as f:
        f.write(ass)

    # ---- concat list --------------------------------------------------
    concat_path = os.path.join(DEMO_DIR, "frames.txt")
    with open(concat_path, "w") as f:
        for path, d in segments:
            f.write(f"file '{path}'\nduration {d:.3f}\n")
        f.write(f"file '{segments[-1][0]}'\n")

    # ---- audio track: scene clips padded to scene durations ----------
    audio_parts = []
    for sid in ["s1", "s2", "s3", "s7", "s8", "s4", "s5", "s6"]:
        part = os.path.join(DEMO_DIR, "audio", f"{sid}_padded.wav")
        # 0.3s lead-in silence, clip, pad to scene duration
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error",
             "-i", os.path.join(DEMO_DIR, "audio", f"{sid}.mp3"),
             "-af", f"adelay=300|300,apad,atrim=0:{scene_durs[sid]:.3f}",
             "-ar", "48000", "-ac", "2", part], check=True)
        audio_parts.append(part)
    audio_list = os.path.join(DEMO_DIR, "audio.txt")
    with open(audio_list, "w") as f:
        for p in audio_parts:
            f.write(f"file '{p}'\n")

    # ---- encode --------------------------------------------------------
    silent = os.path.join(DEMO_DIR, "video_silent.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
         "-i", concat_path, "-r", "30", "-c:v", "libx264", "-preset",
         "medium", "-crf", "18", "-pix_fmt", "yuv420p", silent], check=True)

    out_mp4 = os.path.join(DEMO_DIR, "qnx-portwise-demo.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-i", silent,
         "-f", "concat", "-safe", "0", "-i", audio_list,
         "-vf", f"ass={os.path.join(DEMO_DIR, 'captions.ass')}",
         "-c:v", "libx264", "-preset", "medium", "-crf", "18",
         "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
         "-shortest", "-movflags", "+faststart", out_mp4], check=True)

    print("wrote", out_mp4, "duration", probe_duration(out_mp4))


if __name__ == "__main__":
    main()
