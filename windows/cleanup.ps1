# cleanup.ps1 - stop everything gnoc runs in the background on this Windows user account, and everything it set up
# to start again at logon. Both uninstallers run it (the installer's and install-windows.ps1 -Uninstall); it is
# also safe to run by hand at any time:
#
#   powershell -ExecutionPolicy Bypass -File cleanup.ps1 [-RemoveData]
#
# It stops the gnoc engine (gnoc_engine.py serve) and the llama-server / sd it started from %USERPROFILE%\.gnoc, the
# gnoc window and terminal chats, and removes the "gnoc-engine" scheduled task. Only what gnoc chat itself starts:
# the desktop-link setups (greynoc-*-loop.ps1, GreyNOC-* in the Startup folder, ggml-rpc-server) are separate
# installs with their own Undo steps and are left alone. Your settings, models and history in %USERPROFILE%\.gnoc
# stay unless -RemoveData is given.
#
# Why (2026-12-01): after an uninstall a terminal window still kept popping up, because the engine was left running
# and set to start at logon, and nothing removed it.

param([switch]$RemoveData, [switch]$Quiet)

$ErrorActionPreference = 'Continue'
function Say($m) { if (-not $Quiet) { Write-Host $m } }
$me = $PID
$gnocHome = Join-Path $env:USERPROFILE '.gnoc'

# --- 1. processes -----------------------------------------------------------------------------------------------
# by what they run, never by folder alone: the uninstaller's own powershell runs from the gnoc-chat folder too
$ours = '(?i)gnoc_engine\.py|gnoc_gui\.py|gnoc-launcher\.py|\\scripts\\gnoc(["\s]|$)'
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $me -and (
        ($_.Name -match '^(python|pythonw)\.exe$' -and $_.CommandLine -match $ours) -or
        ($_.Name -match '^(gnoc|gnoc-chat|gnoc-chat-portable)\.exe$') -or
        ($_.Name -match '^(llama-server|sd)\.exe$' -and $_.ExecutablePath -and
            $_.ExecutablePath.StartsWith($gnocHome, [StringComparison]::OrdinalIgnoreCase)))
})
foreach ($p in $procs) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    Say "stopped  $($p.Name) ($($p.ProcessId))"
}

# --- 2. the logon task (gnoc engine share on / enable) ----------------------------------------------------------
schtasks.exe /query /tn gnoc-engine 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    schtasks.exe /delete /f /tn gnoc-engine 2>$null | Out-Null
    Say "removed  scheduled task gnoc-engine"
}

# --- 3. data, only when asked -------------------------------------------------------------------------------------
if ($RemoveData) {
    foreach ($d in @($gnocHome, (Join-Path $env:LOCALAPPDATA 'gnoc-chat'))) {
        if (Test-Path $d) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Say "removed  $d" }
    }
}
Say "gnoc: nothing of it runs in the background now, and nothing starts it at logon."
exit 0
