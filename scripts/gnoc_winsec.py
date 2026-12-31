"""Windows Security, read from WSL (or Windows): Defender antivirus status and settings, the firewall profiles, and
the host's own exposure (listening ports, Remote Desktop, SMBv1, UAC, the Guest account, update age, start-up entries).

The user's desktop, 2026-11-23: "are the windows defender settings correct on this machine?" - under WSL the lead ran
`powershell -Command "Get-MpPreference"` six times (exit 127: inside WSL it is powershell.exe), then swept the Linux
side four times. The defender reads Windows itself now: read-only, no administrator needed for the status.

    check() -> (rows, findings)   rows: what was read; findings: [(severity, text, fix)]
    render(rows, findings) -> text
"""
import json
import os
import re
import shutil
import subprocess
import threading

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

PS = ("$ErrorActionPreference='SilentlyContinue'; "
      "$s = Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
      "BehaviorMonitorEnabled,IoavProtectionEnabled,OnAccessProtectionEnabled,IsTamperProtected,"
      "AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge,FullScanAge,AMRunningMode; "
      "$p = Get-MpPreference | Select-Object DisableRealtimeMonitoring,PUAProtection,MAPSReporting,"
      "SubmitSamplesConsent,EnableControlledFolderAccess,EnableNetworkProtection,ExclusionPath,ExclusionProcess; "
      "$f = Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction; "
      # The host itself, read-only and without administrator rights. A value Windows will not give a standard user
      # (SMBv1 on some editions) comes back null and is reported as not read, never as safe.
      "$l = @(Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{a=[string]$_.LocalAddress; "
      "p=[int]$_.LocalPort; n=[string](Get-Process -Id $_.OwningProcess).ProcessName} }); "
      "$ts = (Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections; "
      "$ua = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA; "
      "$sm = (Get-SmbServerConfiguration).EnableSMB1Protocol; "
      "$g = (Get-LocalUser | Where-Object { $_.SID -like '*-501' }).Enabled; "
      "$h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; "
      "$hd = if ($h) { [int]((Get-Date) - $h.InstalledOn).TotalDays } else { $null }; "
      "$ru = @(foreach ($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
      "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run') { (Get-Item $k).Property }); "
      "[pscustomobject]@{status=$s; prefs=$p; firewall=@($f); host=[pscustomobject]@{listen=$l; rdp_denied=$ts; "
      "uac=$ua; smb1=$sm; guest=$g; update_days=$hd; startup=$ru}} | ConvertTo-Json -Depth 4 -Compress")

# Listening on every interface is normal for a lot of Windows; these are the ports where it is a door in from the LAN
# (or further, behind a forwarded router port): remote shells, remote desktops, file shares, unencrypted logins.
REMOTE_PORTS = {21: "FTP", 23: "Telnet", 22: "SSH", 3389: "Remote Desktop", 5900: "VNC", 5985: "WinRM",
                5986: "WinRM (TLS)"}
_ALL_IFACES = ("0.0.0.0", "::")


def _exe():
    return shutil.which("powershell.exe") or shutil.which("powershell")


def available():
    return bool(_exe())


def read(timeout=60):
    exe = _exe()
    if not exe:
        raise RuntimeError("this is not Windows or WSL: there is no Windows Security to read here")
    r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", PS], capture_output=True, text=True,
                       timeout=timeout, cwd="/mnt/c" if os.path.isdir("/mnt/c") else None, creationflags=_NO_WINDOW)
    out = (r.stdout or "").strip()
    if not out.startswith("{"):
        raise RuntimeError(f"PowerShell gave no status ({(r.stderr or out or 'empty').strip()[:200]})")
    return json.loads(out)


def _on(v):
    return v is True or str(v).lower() in ("true", "1", "enabled")


def findings(d):
    s, p = d.get("status") or {}, d.get("prefs") or {}
    out = []
    if not s:
        out.append(("high", "Microsoft Defender Antivirus did not report a status",
                    "another antivirus may be installed and own protection (Windows Security > Virus & threat "
                    "protection shows which); if none is, turn Defender on there"))
        return out
    if str(s.get("AMRunningMode", "")).lower() in ("passive mode", "edr in block mode") or not _on(s.get("AntivirusEnabled")):
        out.append(("warn", f"Defender is not the active antivirus (mode: {s.get('AMRunningMode') or 'off'})",
                    "fine if another antivirus is installed and up to date; otherwise turn Defender on"))
    if not _on(s.get("RealTimeProtectionEnabled")) or _on(p.get("DisableRealtimeMonitoring")):
        out.append(("high", "real-time protection is OFF",
                    "Windows Security > Virus & threat protection > Manage settings > Real-time protection: On"))
    if s.get("IsTamperProtected") is not None and not _on(s.get("IsTamperProtected")):
        out.append(("warn", "tamper protection is off (malware can switch Defender off)",
                    "Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On"))
    for k, what in (("BehaviorMonitorEnabled", "behaviour monitoring"), ("IoavProtectionEnabled",
                                                                        "scanning of downloads and attachments")):
        if s.get(k) is not None and not _on(s.get(k)):
            out.append(("warn", f"{what} is off", "turn real-time protection fully on (it carries this)"))
    age = s.get("AntivirusSignatureAge")
    if isinstance(age, int) and age > 3:
        out.append(("warn" if age <= 14 else "high", f"virus definitions are {age} days old",
                    "Windows Security > Virus & threat protection > Protection updates > Check for updates"))
    qa = s.get("QuickScanAge")
    if isinstance(qa, int) and qa > 14:
        out.append(("info", f"no quick scan for {qa} days", "a scheduled quick scan normally runs weekly"))
    if str(p.get("PUAProtection")) in ("0", "False", "false"):
        out.append(("info", "potentially unwanted app blocking is off",
                    "Windows Security > App & browser control > Reputation-based protection > PUA blocking: On"))
    if str(p.get("MAPSReporting")) in ("0", "False", "false"):
        out.append(("info", "cloud-delivered protection is off", "Virus & threat protection settings: "
                    "Cloud-delivered protection: On (faster detection of new threats)"))
    ex = [x for x in (p.get("ExclusionPath") or []) if x and "N/A" not in str(x)] if isinstance(
        p.get("ExclusionPath"), list) else []
    if ex:
        out.append(("warn", f"{len(ex)} folder(s) excluded from scanning: {', '.join(map(str, ex[:4]))}",
                    "malware hides in exclusions: remove any you did not add yourself (Virus & threat protection "
                    "settings > Exclusions)"))
    for f in d.get("firewall") or []:
        if not _on(f.get("Enabled")):
            out.append(("high", f"the Windows firewall is OFF for the {f.get('Name')} profile",
                        "Windows Security > Firewall & network protection > that profile: On"))
    return out + host_findings(d.get("host") or {})


def listening(h):
    """[(address, port, process)] from the host read, deduplicated, sorted by port."""
    rows = h.get("listen") or []
    if isinstance(rows, dict):    # ConvertTo-Json writes a one-element array as the bare object
        rows = [rows]
    seen = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        try:
            port = int(r.get("p"))
        except (TypeError, ValueError):
            continue
        seen.setdefault((str(r.get("a") or ""), port), str(r.get("n") or "?"))
    return sorted(((a, p, n) for (a, p), n in seen.items()), key=lambda x: (x[1], x[0]))


def host_findings(h):
    """Findings for the host's own exposure. A value that was not read (null) is never a finding."""
    out = []
    if not h:
        return out
    for a, p, n in listening(h):
        if p in REMOTE_PORTS and a in _ALL_IFACES:
            out.append(("warn", f"{REMOTE_PORTS[p]} (port {p}, {n}) is listening on every network interface",
                        "if you do not use it from another computer, turn it off; if you do, allow it only from your "
                        "own network in Windows Defender Firewall"))
    if h.get("rdp_denied") is not None and str(h.get("rdp_denied")) in ("0", "False", "false"):
        out.append(("warn", "Remote Desktop is turned on",
                    "Settings > System > Remote Desktop: Off unless you use it; if you do, keep Network Level "
                    "Authentication on"))
    if h.get("uac") is not None and str(h.get("uac")) in ("0", "False", "false"):
        out.append(("high", "User Account Control is OFF (every program runs with full rights)",
                    "Control Panel > User Accounts > Change User Account Control settings: the default level"))
    if _on(h.get("smb1")):
        out.append(("high", "SMBv1 file sharing is on (the protocol WannaCry spread through)",
                    "Windows Features > SMB 1.0/CIFS File Sharing Support: off"))
    if _on(h.get("guest")):
        out.append(("warn", "the built-in Guest account is enabled", "Computer Management > Local Users: disable Guest"))
    days = h.get("update_days")
    if isinstance(days, int) and days > 45:
        out.append(("high" if days > 90 else "warn", f"the newest installed Windows update is {days} days old",
                    "Settings > Windows Update > Check for updates"))
    return out


def render(d, fs):
    s = d.get("status") or {}
    lines = ["WINDOWS SECURITY (read from Windows; nothing was changed):"]
    if s:
        lines.append(f"  antivirus: {'on' if _on(s.get('AntivirusEnabled')) else 'OFF'} ({s.get('AMRunningMode') or '?'}) "
                     f"· real-time {'on' if _on(s.get('RealTimeProtectionEnabled')) else 'OFF'} · tamper protection "
                     f"{'on' if _on(s.get('IsTamperProtected')) else 'off'} · definitions "
                     f"{s.get('AntivirusSignatureAge', '?')} day(s) old · last quick scan "
                     f"{s.get('QuickScanAge', '?')} day(s) ago")
    fw = d.get("firewall") or []
    if fw:
        lines.append("  firewall: " + ", ".join(f"{f.get('Name')} {'on' if _on(f.get('Enabled')) else 'OFF'}"
                                                 for f in fw))
    h = d.get("host") or {}
    if h:
        lis = listening(h)
        wide = [f"{p} {n}" for a, p, n in lis if a in _ALL_IFACES]
        local = [p for a, p, n in lis if a not in _ALL_IFACES]
        lines.append(f"  listening: {len(wide)} port(s) on every interface"
                     + (f" ({', '.join(wide[:12])}{', ...' if len(wide) > 12 else ''})" if wide else "")
                     + f", {len(local)} on one address only")

        def _v(v, on, off):
            return "not read" if v is None else (on if _on(v) else off)
        lines.append("  remote desktop: " + ("not read" if h.get("rdp_denied") is None else
                                             ("off" if _on(h.get("rdp_denied")) else "ON"))
                     + " · UAC " + _v(h.get("uac"), "on", "OFF") + " · SMBv1 " + _v(h.get("smb1"), "ON", "off")
                     + " · Guest " + _v(h.get("guest"), "ENABLED", "disabled") + " · newest update "
                     + (f"{h['update_days']} day(s) old" if isinstance(h.get("update_days"), int) else "not read"))
        su = h.get("startup") or []
        su = [su] if isinstance(su, str) else [str(x) for x in su if x]
        if su:
            lines.append(f"  start-up entries (Run keys): {', '.join(su[:10])}{', ...' if len(su) > 10 else ''}"
                         " (check you recognise each)")
    if fs:
        lines.append(f"  {len(fs)} finding(s):")
        for sev, what, fix in sorted(fs, key=lambda x: {"high": 0, "warn": 1, "info": 2}[x[0]]):
            lines.append(f"  [{sev.upper()}] {what}\n      fix: {fix}")
    else:
        lines.append("  no findings: every setting read here is set the safe way")
    lines.append("  (these are Windows settings: the user changes them in Windows Security themselves; gnoc reads only)")
    return "\n".join(lines)


def check():
    d = read()
    return d, findings(d)


# ------------------------------------------------------------------ active defense on native Windows
# The user, 2026-12-30: "actively defend this computer" on Windows read this same report five times and wandered off
# into Get-NetFirewallRule. defend could only read here, whatever was asked, while the prompt described the Linux
# defender (sweep, respond, auto-defense). This is what gnoc can do on Windows: watch, and start Defender's own work.
ACTIONS = ("windows", "watch", "stop_watch", "quick_scan", "update")
ACTS = ("quick_scan", "update")          # these start something on the computer: asked first

BLOCK = """MODE: DEFENDER, on a Windows computer the user owns. Say only what a tool showed about THIS computer.
What defend can do here, and nothing else exists on Windows (no sweep, respond, auto, block or undo):
- defend(action=windows): the security report. Read-only. Once a turn is enough: it does not change by asking again.
- defend(action=watch): ACTIVE DEFENSE. gnoc reads the same settings every two minutes while this chat is open and
  prints an alert when protection is switched off, a program starts listening on the network, or a new start-up entry
  appears. It alerts; it does not block. defend(action=stop_watch) ends it.
- defend(action=quick_scan): starts Microsoft Defender's quick scan. defend(action=update): updates its definitions.
"defend / protect / secure this computer" = the report. "actively", "keep watching", "monitor" = watch, called once.
Then ANSWER: what is on now, what was found worst first, and the one or two things worth doing, each with where it is
in Windows. Settings are changed by the user in Windows, or by you with bash (PowerShell) when they ask for that change.
Do not list services or firewall rules one after the other unless a finding needs it."""

_PC = r"(?:computer|pc|machine|laptop|desktop|system|box|device|windows)\b"
_GUARD = r"(?:defend|protect|guard|monitor|watch(?: over)?|secur)(?:e|ing|s)?"
_STOP = re.compile(rf"\b(?:stop|end|quit|turn off|disable)\b.{{0,20}}\b{_GUARD}\b", re.I)
_ACTIVE = re.compile(rf"\b(?:active(?:ly)?|continuous(?:ly)?|constant(?:ly)?|always|keep|24/7|real[- ]?time)\b.{{0,25}}"
                     rf"\b{_GUARD}\b.{{0,25}}\b{_PC}|\b(?:monitor|guard|watch over)\s+(?:this|my|the)\s+{_PC}|"
                     rf"\b{_GUARD}\s+(?:this|my|the)\s+{_PC}.{{0,20}}\b(?:actively|continuously|constantly|24/7|all the time)",
                     re.I)
_SCAN = re.compile(r"\b(?:scan|check)\b.{0,30}\b(?:virus(?:es)?|malware|threats?|trojans?)\b|\bquick scan\b", re.I)
_PLAIN = re.compile(rf"\b(?:defend|protect|secure|harden|guard)\s+(?:this|my|the)\s+{_PC}", re.I)
_ASKS = re.compile(r"^\s*(?:how|what|why|when|which|should|would|could|is|are|am|do|does|did|was|were)\b", re.I)


def turn_action(text):
    """The defend action this message orders on Windows ("actively defend this computer" -> watch), or None. A
    question ("are you watching this pc?") orders nothing: the report says whether the watch is on."""
    t = (text or "").rsplit("\n\n", 1)[-1].strip()
    if _ASKS.match(t):
        return None
    if _STOP.search(t) and (WATCH.running() or re.search(_PC, t, re.I)):
        return "stop_watch"
    if _ACTIVE.search(t):
        return "watch"
    if _SCAN.search(t) and not re.search(r"(?i)\b(?:file|folder|repo|code|site|website|email|https?:)\b", t):
        return "quick_scan"
    return "windows" if _PLAIN.search(t) else None


def action_for(args):
    """A defend call as it means something on Windows. The Linux names a model may still use are mapped: watching is
    watch, everything else that is not known here is the report."""
    a = args if isinstance(args, dict) else {}
    act = str(a.get("action") or "").strip().lower().replace("-", "_").replace(" ", "_")
    op = str(a.get("op") or "").strip().lower()
    if act in ACTIONS and op not in ("off", "stop"):
        return act
    if act in ("watch", "auto", "monitor", "vulnwatch", "active", "protect", "start"):
        if op in ("off", "stop", "disable"):
            return "stop_watch"
        return "windows" if op in ("status", "show", "list") or act == "vulnwatch" else "watch"
    if act in ("unwatch", "stop", "watch_off", "auto_off"):
        return "stop_watch"
    if act in ("quickscan", "malware", "virus", "antivirus_scan", "malware_scan"):
        return "quick_scan"
    if act in ("update_definitions", "definitions", "signatures"):
        return "update"
    return "windows"


def _state(d):
    """What the watch compares: the findings (without the numbers in them, which count up by themselves), the programs
    listening on every interface, the start-up entries."""
    h = d.get("host") or {}
    su = h.get("startup") or []
    return {"findings": {re.sub(r"\d+", "#", t): (sev, t, fix) for sev, t, fix in findings(d) if sev != "info"},
            "ports": {(n, p) for a, p, n in listening(h) if a in _ALL_IFACES},
            "startup": {su} if isinstance(su, str) else {str(x) for x in su if x}}


def changes(old, new):
    """[(severity, text)] of what is new since the last look."""
    out = [(sev, f"{t}. Fix: {fix}") for k, (sev, t, fix) in new["findings"].items() if k not in old["findings"]]
    known = {n for n, _p in old["ports"]}
    for n, p in sorted(new["ports"] - old["ports"], key=lambda x: (x[1], x[0])):
        if p >= 49152 and n in known:
            continue                     # Windows hands its services other high ports by itself
        if p in REMOTE_PORTS:
            continue                     # already a finding, in better words
        out.append(("warn", f"{n} started listening on port {p}, on every network interface"))
    out += [("warn", f"a new start-up entry appeared: {x}") for x in sorted(new["startup"] - old["startup"])]
    return out


class Watch:
    """Reads Windows Security every `interval` seconds while the chat is open and says what changed. It never changes
    anything and ends with the chat (a daemon thread)."""

    def __init__(self, say=print, interval=120):
        self.say, self.interval = say, interval
        self.th, self.ev, self.last = None, threading.Event(), None
        self.looks, self.alerts, self.failed = 0, 0, 0
        self.lock = threading.Lock()

    def running(self):
        return bool(self.th and self.th.is_alive())

    def start(self, first):
        """`first`: what was just read. -> False when it was already on."""
        with self.lock:
            if self.running():
                return False
            self.last, self.looks, self.alerts, self.failed = _state(first), 1, 0, 0
            self.ev = threading.Event()        # each worker owns its event: a slow one never picks up the next one's
            self.th = threading.Thread(target=self._loop, args=(self.ev,), daemon=True, name="gnoc-winwatch")
            self.th.start()
            return True

    def stop(self):
        with self.lock:
            on, self.th = self.running(), None
            self.ev.set()
            return on

    def _loop(self, ev):
        while not ev.wait(self.interval):
            self.look(ev)

    def look(self, ev=None):
        """One look. -> the changes it announced."""
        try:
            now = _state(read())
        except Exception as e:  # noqa: BLE001 - a computer waking up: say it once it lasts
            self.failed += 1
            if self.failed == 3 and not (ev and ev.is_set()):
                self.say(f"ALERT the watch cannot read Windows Security: {str(e)[:160]}")
            return []
        if ev is not None and ev.is_set():
            return []
        new, self.last, self.failed = changes(self.last, now), now, 0
        self.looks += 1
        for sev, text in new:
            self.alerts += 1
            self.say(f"ALERT [{sev.upper()}] {text}")
        return new

    def status(self):
        if not self.running():
            return "active defense: off (defend action=watch turns it on)"
        return (f"active defense: ON, a look every {self.interval // 60} minutes while this chat is open; "
                f"{self.looks} look(s), {self.alerts} alert(s)")


WATCH = Watch()

_JOBS = {
    "quick_scan": ("Microsoft Defender's quick scan",
                   "Start-MpScan -ScanType QuickScan; $n = @(Get-MpThreat | Where-Object { $_.IsActive }).Count; "
                   "\"finished, $n active threat(s)\""),
    "update": ("the update of Defender's definitions",
               "Update-MpSignature; $s = Get-MpComputerStatus; "
               "\"finished, definitions $($s.AntivirusSignatureVersion), $($s.AntivirusSignatureAge) day(s) old\""),
}
_RUNNING: dict = {}


def job(action, wait=15):
    """Start one of Defender's own jobs and say in the chat how it ended. A quick answer (most errors) is returned."""
    what, ps = _JOBS[action]
    exe = _exe()
    if not exe:
        return "this is not Windows or WSL: there is no Microsoft Defender here"
    if _RUNNING.get(action) and _RUNNING[action].is_alive():
        return f"{what} is already running; its result is printed in this chat when it ends."
    got, late = [], threading.Event()

    def run():
        try:
            r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + ps],
                               capture_output=True, text=True, timeout=3600, creationflags=_NO_WINDOW)
            out = (r.stdout or "").strip().splitlines()
            text = out[-1] if r.returncode == 0 and out else "FAILED: " + (r.stderr or "no reason given").strip()[:240]
        except (OSError, subprocess.SubprocessError) as e:
            text = f"FAILED: {str(e)[:240]}"
        got.append(text)
        if late.is_set():
            WATCH.say(f"{what}: {text}")
    th = _RUNNING[action] = threading.Thread(target=run, daemon=True, name=f"gnoc-{action}")
    th.start()
    th.join(wait)
    late.set()
    if got:
        return f"{what}: {got[0]}"
    return (f"{what} was started and is still running (a quick scan takes a few minutes). Its result is printed in "
            "this chat when it ends. Do not wait for it or call it again: answer now.")


def tool(ctx, action="windows"):
    """The defend tool on native Windows."""
    s = ctx.s if isinstance(getattr(ctx, "s", None), dict) else {}
    act = action_for({"action": action})
    if act == "stop_watch":
        return "active defense is off now." if WATCH.stop() else "active defense was not on: nothing to stop."
    if act in ACTS:
        s.pop("_win_read", None)          # the report may read differently after it
        return job(act)
    if s.get("_win_read") and (act == "windows" or WATCH.running()):
        return (f"You have this report already, above, from this turn. {WATCH.status()}. Reading it again shows the "
                "same: answer the user now from what you have.")
    try:
        d, fs = check()
    except Exception as e:  # noqa: BLE001 - PowerShell missing, timed out or unreadable: say so, change nothing
        return f"could not read Windows Security: {e}"
    s["_win_read"] = True
    if act == "watch":
        new = WATCH.start(d)
        return (f"ACTIVE DEFENSE {'IS ON' if new else 'WAS ALREADY ON'}. {WATCH.status()}. It alerts here when "
                "protection is switched off, a program starts listening on the network or a start-up entry appears; it "
                "blocks nothing, and it ends when this chat closes.\n" + render(d, fs)
                + "\nThat is all there is to start. Now tell the user what is on, what was found, and what they can do.")
    return render(d, fs) + "\n  " + WATCH.status()


def command(rest):
    """/defender on native Windows, typed by the user."""
    act = {"": "windows", "status": "windows", "sweep": "windows", "on": "watch", "off": "stop_watch",
           "scan": "quick_scan"}.get(" ".join(str(rest or "").lower().split()))
    if act is None:
        w = str(rest).split()
        act = action_for({"action": w[0], "op": w[1] if len(w) > 1 else ""})
    return tool(None, act) + "\n/defender [status | watch | watch off | scan | update]"
