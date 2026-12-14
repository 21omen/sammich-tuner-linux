#!/usr/bin/env python3
"""Sammich Tuner -> Linux (Steam/Proton) port builder.

Downloads the latest signed release of SammichVendor/sammich-tuner, checks its SHA-256 and the
publisher's Ed25519 signature, then applies the Linux patches and writes sammich_tuner_linux.py.

    python3 port.py                    # fetch latest release, verify, build
    python3 port.py --from FILE.py     # build from a local copy instead (still checked against the manifest if given)

Every patch must match exactly once. If upstream changed a spot, the build stops and names the patch,
so nothing half-patched is ever written.
"""
import argparse, hashlib, json, os, re, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
UPSTREAM = "SammichVendor/sammich-tuner"
# Publisher key as shipped in upstream's sammich_tuner.py (UPDATE_KEY) - pinned here so a changed key is noticed.
UPSTREAM_KEY = "543c787d95e2612af23b56f0403fe2e771e6ff8124f90bf02ba8f7ac1233464a"
OUT_NAME = "sammich_tuner_linux.py"

# ---------------------------------------------------------------- Ed25519 verify (RFC 8032, pure Python)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)

def _inv(x):
    return pow(x, _P - 2, _P)

def _xrec(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x

_GY = 4 * _inv(5) % _P
_GX = _xrec(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)

def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)

def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q

def _enc(p):
    x, y, z, _ = p
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def _dec(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _xrec(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)

def ed25519_verify(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 32:
        return False
    A, R = _dec(pub), _dec(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    return _enc(_mul(s, _G)) == _enc(_add(R, _mul(h, A)))

def manifest_bytes(m):
    return json.dumps({k: v for k, v in m.items() if k != "sig"}, sort_keys=True, separators=(",", ":")).encode()

# ---------------------------------------------------------------- download
def get(url, limit=8_000_000):
    print(f"  lade {url}", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "sammich-tuner-linux-port"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise SystemExit(f"Zu gross: {url}")
    return data

def fetch_verified():
    base = f"https://github.com/{UPSTREAM}/releases/latest/download/"
    m = json.loads(get(base + "manifest.json", 200_000).decode("utf-8"))
    if not ed25519_verify(bytes.fromhex(UPSTREAM_KEY), manifest_bytes(m), bytes.fromhex(m.get("sig", ""))):
        raise SystemExit("ABBRUCH: manifest.json ist nicht vom Upstream-Herausgeber signiert.")
    print(f"  Signatur ok (v{m.get('version')})", flush=True)
    data = get(base + "sammich_tuner.py")
    if hashlib.sha256(data).hexdigest() != m.get("sha256") or len(data) != m.get("size"):
        raise SystemExit("ABBRUCH: sammich_tuner.py passt nicht zur signierten Pruefsumme.")
    print("  Pruefsumme ok", flush=True)
    return data.decode("utf-8"), m

# ---------------------------------------------------------------- the Linux layer (inserted into the tuner)
LINUX_LAYER = r'''
# ================================================================ Linux port (Steam "non-Steam game" + Proton)
# Added by sammich-tuner-linux/port.py. VODKA runs as a Windows app inside a Proton prefix, so the tuner
# reads the very same files as on Windows, only from <prefix>/drive_c/users/steamuser/AppData.
# Override the prefix with SAMMICH_PREFIX=/path/to/compatdata/<id>/pfx, the browser with SAMMICH_BROWSER.
def _lx_steam_roots():
    roots = []
    for r in (os.path.join(HOME, ".local", "share", "Steam"), os.path.join(HOME, ".steam", "steam"),
              os.path.join(HOME, ".var", "app", "com.valvesoftware.Steam", ".local", "share", "Steam")):
        if os.path.isdir(r):
            rr = os.path.realpath(r)
            if rr not in roots:
                roots.append(rr)
    return roots

def _lx_find_prefix():
    forced = os.environ.get("SAMMICH_PREFIX")
    if forced:
        return os.path.realpath(os.path.expanduser(forced))
    best, best_t = None, -1.0
    for root in _lx_steam_roots():
        pat = os.path.join(root, "steamapps", "compatdata", "*", "pfx", "drive_c", "users", "steamuser",
                           "AppData", "Roaming", "app.skuza.vodka")
        for d in glob.glob(pat):
            log = os.path.join(d, "logs", "launcher.log")
            t = os.path.getmtime(log) if os.path.isfile(log) else os.path.getmtime(d)
            if t > best_t:
                best, best_t = d.split(os.sep + "drive_c" + os.sep)[0], t
    return best

PFX = None if os.name == "nt" else _lx_find_prefix()

def _lx_appid():
    """The Steam id of the prefix: compatdata/<appid>/pfx."""
    if not PFX:
        return None
    a = os.path.basename(os.path.dirname(PFX))
    return int(a) if a.isdigit() else None

def winpath(p):
    """Windows path from the launcher's config -> Linux path (Z:\\ is /, other drives via dosdevices)."""
    if os.name == "nt" or not p:
        return p
    m = re.match(r"^([A-Za-z]):[\\/]*(.*)$", str(p))
    if not m:
        return p
    drive, rest = m.group(1).lower(), m.group(2).replace("\\", "/")
    if drive == "z":
        return "/" + rest
    if not PFX:
        return p
    base = os.path.realpath(os.path.join(PFX, "dosdevices", drive + ":"))
    if drive == "c" and not os.path.isdir(base):
        base = os.path.join(PFX, "drive_c")
    return os.path.join(base, rest) if rest else base

def _lx_procs():
    """Running Windows programs by exe name. Wine puts the Windows path into argv[0]."""
    found = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                a0 = fh.read().split(b"\0", 1)[0].decode("utf-8", "replace")
        except OSError:
            continue
        name = a0.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name.endswith(".exe"):
            found.setdefault(name, int(pid))
    return found

def _lx_cpu_name():
    t = read_text("/proc/cpuinfo", 20000) or ""
    m = re.search(r"^model name\s*:\s*(.+)$", t, re.M)
    return m.group(1).strip() if m else None

def _lx_ram_gb():
    t = read_text("/proc/meminfo", 4000) or ""
    m = re.search(r"^MemTotal:\s*(\d+)\s*kB", t, re.M)
    return round(int(m.group(1)) / 2**20, 1) if m else None

def _lx_refresh_hz():
    """Highest refresh rate among the monitors (Hyprland, then xrandr)."""
    out = run_quiet(["hyprctl", "-j", "monitors"], timeout=4)
    try:
        rates = [float(x.get("refreshRate") or 0) for x in json.loads(out)]
        if rates and max(rates) > 1:
            return int(round(max(rates)))
    except (ValueError, TypeError, AttributeError):
        pass
    out = run_quiet(["xrandr", "--current"], timeout=4)
    rates = [float(r) for r in re.findall(r"(\d+\.\d+)\*", out)]
    return int(round(max(rates))) if rates else None

def _lx_wine_env():
    """LARP_* as the game sees them: Steam launch options of the shortcut, then the prefix's Windows environment."""
    env = {}
    exe_hint = "vodka"
    for root in _lx_steam_roots():
        for vdf in glob.glob(os.path.join(root, "userdata", "*", "config", "shortcuts.vdf")):
            try:
                with open(vdf, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            rec = {}
            recs = []
            for k, v in re.findall(rb"\x01(appname|AppName|exe|Exe|LaunchOptions|launchoptions)\x00([^\x00]*)\x00", data):
                k = k.decode().lower()
                if k == "appname" and rec:
                    recs.append(rec)
                    rec = {}
                rec[k] = v.decode("utf-8", "replace")
            if rec:
                recs.append(rec)
            for r in recs:
                if exe_hint in (r.get("exe") or "").lower():
                    for k, v in re.findall(r"\b(LARP_\w+)=(\"[^\"]*\"|\S+)", r.get("launchoptions") or ""):
                        env.setdefault(k.upper(), v.strip('"'))
    if PFX:
        for reg in ("user.reg", "system.reg"):
            text = read_text(os.path.join(PFX, reg)) or ""
            for sect in re.finditer(r"^\[(?:Environment|System\\\\CurrentControlSet\\\\Control\\\\Session Manager\\\\Environment)\][^\n]*\n(.*?)(?=^\[|\Z)",
                                    text, re.M | re.S):
                for k, v in re.findall(r'^"(LARP_[^"]+)"=(?:str\(2\):)?"((?:[^"\\]|\\.)*)"', sect.group(1), re.M):
                    env.setdefault(k.upper(), v.replace("\\\\", "\\"))
    return env

def _lx_launch():
    a = _lx_appid()
    if not a:
        return dict(ok=False, error="Couldn't tell which Steam entry starts VODKA (no Proton prefix found).")
    gid = (a << 32) | 0x02000000 if a & 0x80000000 else a     # non-Steam shortcuts use a 64-bit game id
    url = f"steam://rungameid/{gid}"
    err = "neither steam nor xdg-open was found"
    for cmd in (["steam", url], ["xdg-open", url]):
        if shutil.which(cmd[0]):
            try:
                subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
                return dict(ok=True)
            except OSError as e:
                err = str(e)
    return dict(ok=False, error=f"Steam wouldn't start the launcher: {err}")

def _lx_close_launcher():
    import signal
    pid = _lx_procs().get("vodka-launcher.exe")
    if not pid:
        return dict(ok=True, closed=False)
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as e:
        return dict(ok=False, error=f"Couldn't close the launcher: {e}")
    for _ in range(10):                      # wait for it to be gone, as the Windows version does
        time.sleep(0.5)
        if not _lx_procs().get("vodka-launcher.exe"):
            return dict(ok=True, closed=True, forced=True)
    return dict(ok=False, error="The launcher didn't close. Close it from its window or from Steam.")

def _lx_app_browser():
    """A Chromium-based browser for the app window (own window, no tabs)."""
    names = [os.environ.get("SAMMICH_BROWSER")] if os.environ.get("SAMMICH_BROWSER") else []
    names += ["brave", "brave-browser", "vivaldi-stable", "vivaldi", "chromium", "google-chrome-stable",
              "google-chrome", "microsoft-edge-stable"]
    for n in names:
        p = shutil.which(n) if n else None
        if p:
            return p
    return None

def _lx_desktop_file():
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local", "share")
    return os.path.join(base, "applications", "sammich-tuner.desktop")

def _lx_make_shortcut():
    import base64
    png = os.path.join(TUNER_DIR, "sandwich.png")
    with open(png, "wb") as fh:
        fh.write(base64.b64decode(ICON_PNG))
    path = _lx_desktop_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    script = os.path.abspath(sys.argv[0])
    q = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("[Desktop Entry]\nType=Application\nName=Sammich Tuner\n"
                 "Comment=Graphics tuning for the VODKA runner\n"
                 f"Exec={q(sys.executable)} {q(script)}\nIcon={png}\nTerminal=false\nCategories=Game;Utility;\n")
    return dict(ok=True, made=[path], desktop=False, start=True)
# ================================================================ end of Linux port layer
'''

FIX_LAYER = r'''
# ================================================================ fix: crash diagnoses end a session too
# The VODKA launcher closes a crashed session with its own diagnosis as the last [launcher] line
# (e.g. "30-Second Hang Watchdog (0xC0000005): ..."), not with "Play ended with exit code".
def launcher_end(line, seen_output):
    """(exit, diagnosis) if this line closes a session, else None."""
    if not line.startswith("[launcher] ") or " • " in line:
        return None
    if re.match(r"^\[launcher\] (?:\S.*? finished|Game stopped)$", line):
        return (None, None)
    m = re.match(r"^\[launcher\] .+? ended with exit code (.*)$", line)
    if m:
        return (m.group(1), None)
    if not seen_output:          # notes before the game started (warnings, profile, bindings)
        return None
    text = line[len("[launcher] "):].strip()
    c = re.search(r"\b(0x[0-9A-Fa-f]{8})\b", text) or re.search(r"\bexit (\d+)\b", text)
    return (c.group(1) if c else "crash", text)

def read_launcher_tail(path, want=2, first=4_000_000, cap=256_000_000):
    """The last part of launcher.log, grown until it holds `want` session starts. A long session alone
    can write more than the 4 MB read before, which hid every session (the start line fell outside)."""
    try:
        size = os.path.getsize(path)
        n = first
        while True:
            with open(path, "rb") as f:
                f.seek(max(0, size - n))
                data = f.read()
            if n >= size or n >= cap or len(re.findall(rb"^\[launcher\] [^\n]* \xe2\x80\xa2 ", data, re.M)) >= want:
                return data.decode("utf-8", errors="replace")
            n *= 2
    except OSError:
        return None
# ================================================================ end of fix
'''

PATHS_OLD = '''LOCAL = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
ROAMING = os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming")
TUNER_DIR = os.path.join(LOCAL, "SammichTuner")
'''
PATHS_NEW = '''if IS_WIN:
    LOCAL = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
    ROAMING = os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming")
    TUNER_DIR = os.path.join(LOCAL, "SammichTuner")
else:
    _LX_APPDATA = (os.path.join(PFX, "drive_c", "users", "steamuser", "AppData") if PFX
                   else os.path.join(HOME, ".cache", "sammich-tuner", "no-prefix"))
    LOCAL = os.path.join(_LX_APPDATA, "Local")
    ROAMING = os.path.join(_LX_APPDATA, "Roaming")
    TUNER_DIR = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local", "share"), "sammich-tuner")
'''

# (name, old, new) - each old must occur exactly once
PATCHES = [
    ("Linux-Schicht + Pfade", 'IS_WIN = os.name == "nt"\nHOME = os.path.expanduser("~")\n' + PATHS_OLD,
     'IS_WIN = os.name == "nt"\nHOME = os.path.expanduser("~")\n' + LINUX_LAYER + FIX_LAYER + PATHS_NEW),
    ("dataDir aus Launcher-Config", 'dd = (cfg.get("paths") or {}).get("dataDir")',
     'dd = winpath((cfg.get("paths") or {}).get("dataDir"))'),
    ("larpExe aus Launcher-Config", 'exe = (cfg.get("paths") or {}).get("larpExe")',
     'exe = winpath((cfg.get("paths") or {}).get("larpExe"))'),
    ("LARP_*-Variablen", '    env = {k: v for k, v in os.environ.items() if k.startswith("LARP_")}\n    if IS_WIN:\n',
     '    env = {k: v for k, v in os.environ.items() if k.startswith("LARP_")} if IS_WIN else _lx_wine_env()\n    if IS_WIN:\n'),
    ("Prozesse", '''        for n in names:
            names[n] = f'"{n}"' in low
    return names
''', '''        for n in names:
            names[n] = f'"{n}"' in low
    else:
        running = _lx_procs()
        for n in names:
            names[n] = n in running
    return names
'''),
    ("Hardware", '            hw["sources"].append("Windows")\n',
     '''            hw["sources"].append("Windows")
        else:
            hw["cpu"] = hw["cpu"] or _lx_cpu_name()
            hw["ram_gb"] = hw["ram_gb"] or _lx_ram_gb()
            hw["refresh_hz"] = _lx_refresh_hz()
            hw["sources"].append("Linux")
'''),
    ("Ordner oeffnen", '''            if IS_WIN and target in allowed and os.path.isdir(target):
                os.startfile(target)  # noqa
''', '''            if IS_WIN and target in allowed and os.path.isdir(target):
                os.startfile(target)  # noqa
            elif target in allowed and os.path.isdir(target) and shutil.which("xdg-open"):
                subprocess.Popen(["xdg-open", target], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
'''),
    ("Verknuepfung Status", '''    if not IS_WIN:
        return dict(desktop=False, start=False)
''', '''    if not IS_WIN:
        return dict(desktop=False, start=os.path.isfile(_lx_desktop_file()))
'''),
    ("Verknuepfung anlegen", '''    if not IS_WIN:
        return dict(ok=False, error="Shortcuts can only be made on Windows.")
''', '''    if not IS_WIN:
        return _lx_make_shortcut()
'''),
    ("Launcher starten", '''        return dict(ok=False, error="Couldn't find vodka-launcher.exe next to vodka.exe.")
    try:
''', '''        return dict(ok=False, error="Couldn't find vodka-launcher.exe next to vodka.exe.")
    if not IS_WIN:
        return _lx_launch()
    try:
'''),
    ("Launcher schliessen", '''    run_quiet(["taskkill", "/IM", "vodka-launcher.exe"], timeout=8)''',
     '''    if not IS_WIN:
        return _lx_close_launcher()
    run_quiet(["taskkill", "/IM", "vodka-launcher.exe"], timeout=8)'''),
    ("App-Fenster Browser", '''    cands = []
    for base in (os.environ.get("ProgramFiles(x86)")''', '''    if not IS_WIN:
        return _lx_app_browser()
    cands = []
    for base in (os.environ.get("ProgramFiles(x86)")'''),
    ("App-Fenster Wayland", '''"--disable-extensions"], stdin=subprocess.DEVNULL''',
     '''"--disable-extensions"] + ([] if IS_WIN else ["--ozone-platform-hint=auto"]), stdin=subprocess.DEVNULL'''),
("Sitzungsende (Log)", """        cur["lines"] += 1
        m = re.match(r"^\\[launcher\\] (.+?) (finished|ended with exit code (.*))$", line)
        if m:
            cur["finished"] = True
            cur["exit"] = m.group(3)
            continue
""", """        cur["lines"] += 1
        if cur["finished"] and line.startswith("[launcher] "):
            continue                      # a hint the launcher adds after its diagnosis
        e = launcher_end(line, cur.get("out"))
        if e:
            cur["finished"] = True
            cur["exit"], cur["diag"] = e
            continue
        if not line.startswith("[launcher]"):
            cur["out"] = True
"""),
    ("Sitzungsende (live)", """        s["lines"] += 1
        m = re.match(r"^\\[launcher\\] Play (finished|ended with exit code (.*))$", line)
        if m:
            s["ended"], s["exit"] = True, m.group(2)
            self.ended_events.append(dict(start=s["start"], exit=s["exit"]))
            return
""", """        s["lines"] += 1
        if s["ended"] and line.startswith("[launcher] "):
            return
        e = launcher_end(line, s.get("out"))
        if e:
            s["ended"], s["exit"] = True, e[0]
            s["diag"] = e[1]
            self.ended_events.append(dict(start=s["start"], exit=s["exit"], diag=e[1]))
            return
        if not line.startswith("[launcher]"):
            s["out"] = True
"""),
    ("Absturzgrund vom Launcher", """        why = crash[0]["why"] if crash and crash[0].get("why") else ("exit " + run["exit"] if bad_exit else
                                                                      "the session ended without a clean close")
""", """        why = run.get("diag") or (crash[0]["why"] if crash and crash[0].get("why") else ("exit " + run["exit"] if bad_exit else
                                                                      "the session ended without a clean close"))
"""),
    ("Launcher-Diagnose in Crash-Liste", """        for run in runs:  # launcher-level failures go in the same list
            for e in run["errors"]:
""", """        for run in runs:  # launcher-level failures go in the same list
            if run.get("diag"):
                ex = str(run.get("exit") or "")
                crashes.append(dict(time=int(run.get("end") or run.get("start") or 0), pid=None,
                                    code=ex.lower() if ex.startswith("0x") else None, inner=None, said=[],
                                    why=run["diag"], kind="crash", file="launcher.log"))
            for e in run["errors"]:
"""),
    ("Einstellungen: Sperre", '        if p == "/api/prefs":\n            pr = prefs()\n            for k in ("tutorial_seen", "online_notes", "launch_prompt", "close_prompt", "auto_update_check"):\n                if k in body:\n                    pr[k] = bool(body[k])\n            if re.match(r"^\\d+(\\.\\d+){1,3}$", str(body.get("last_seen_version", ""))):\n                pr["last_seen_version"] = body["last_seen_version"]\n            if body.get("tab_seen") in ("tune", "live", "problems", "logs", "launcher", "nvidia", "stable", "backups"):\n                pr["tabs_seen"] = sorted(set(pr.get("tabs_seen") or []) | {body["tab_seen"]})\n            if body.get("tabs_reset"):\n                pr["tabs_seen"] = []\n            if body.get("clear_whatsnew_test"):\n                pr.pop("whatsnew_test", None)\n            save_prefs(pr)\n            return self.send(200, \'{"ok":true}\')\n',
     '        if p == "/api/prefs":\n            with _PREFS_LOCK:   # concurrent posts from the page used to overwrite each other\n                pr = prefs()\n                for k in ("tutorial_seen", "online_notes", "launch_prompt", "close_prompt", "auto_update_check"):\n                    if k in body:\n                        pr[k] = bool(body[k])\n                if re.match(r"^\\d+(\\.\\d+){1,3}$", str(body.get("last_seen_version", ""))):\n                    pr["last_seen_version"] = body["last_seen_version"]\n                if body.get("tab_seen") in ("tune", "live", "problems", "logs", "launcher", "nvidia", "stable", "backups"):\n                    pr["tabs_seen"] = sorted(set(pr.get("tabs_seen") or []) | {body["tab_seen"]})\n                if body.get("tabs_reset"):\n                    pr["tabs_seen"] = []\n                if body.get("clear_whatsnew_test"):\n                    pr.pop("whatsnew_test", None)\n                save_prefs(pr)\n                return self.send(200, \'{"ok":true}\')\n'),
    ("Einstellungen: Sperre anlegen", 'def save_prefs(p):\n', '_PREFS_LOCK = threading.RLock()\n\ndef save_prefs(p):\n'),
    ("JSON: eigene Zwischendatei", '    tmp = path + ".tmp"\n', '    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"\n'),
    ("Launcher-Log: ganze lange Sitzungen", 'log_text = read_tail(os.path.join(launcher_dir(), "logs", "launcher.log"))',
     'log_text = read_launcher_tail(os.path.join(launcher_dir(), "logs", "launcher.log"))'),
]
# Regex patches: the self-updater would replace the port with the Windows original, so it is switched off.
RX_PATCHES = [
    ("Updater aus (Repo)", r'^UPDATE_REPO = "[^"\n]*"$', 'UPDATE_REPO = ""  # Linux port: update with port.py'),
    ("Updater aus (Key)", r'^UPDATE_KEY = "[^"\n]*"$', 'UPDATE_KEY = ""'),
]

def build(src):
    src = src.replace("\r\n", "\n")          # upstream ships CRLF; the port is a Linux file
    if 'Linux port (Steam "non-Steam game" + Proton)' in src:
        raise SystemExit("ABBRUCH: Die Quelle ist schon gepatcht. Bitte das Upstream-Original verwenden.")
    for name, old, new in PATCHES:
        n = src.count(old)
        if n != 1:
            raise SystemExit(f"ABBRUCH: Patch '{name}' passt {n}x statt 1x - Upstream hat sich an dieser Stelle geaendert.")
        src = src.replace(old, new)
        print(f"  ok  {name}", flush=True)
    for name, rx, new in RX_PATCHES:
        src, n = re.subn(rx, new, src, count=0, flags=re.M)
        if n != 1:
            raise SystemExit(f"ABBRUCH: Patch '{name}' passt {n}x statt 1x.")
        print(f"  ok  {name}", flush=True)
    compile(src, OUT_NAME, "exec")
    print("  ok  Syntaxpruefung", flush=True)
    return src

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="src", help="lokale sammich_tuner.py statt Download")
    a = ap.parse_args()
    print("Sammich Tuner Linux-Port", flush=True)
    if a.src:
        with open(a.src, encoding="utf-8") as fh:
            src = fh.read()
        version = (re.search(r'^APP_VERSION = "([^"]+)"', src, re.M) or [None, "?"])[1]
    else:
        src, m = fetch_verified()
        version = m.get("version")
    print(f"Patche v{version} ...", flush=True)
    out = build(src)
    up_dir = os.path.join(HERE, "upstream")
    os.makedirs(up_dir, exist_ok=True)
    with open(os.path.join(up_dir, "sammich_tuner.py"), "w", encoding="utf-8", newline="") as fh:
        fh.write(src)
    target = os.path.join(HERE, OUT_NAME)
    with open(target + ".tmp", "w", encoding="utf-8", newline="") as fh:
        fh.write(out)
    os.replace(target + ".tmp", target)
    print(f"Fertig: {target} (v{version})", flush=True)

if __name__ == "__main__":
    main()
