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
import shutil
import subprocess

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
                       timeout=timeout, cwd="/mnt/c" if os.path.isdir("/mnt/c") else None)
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
