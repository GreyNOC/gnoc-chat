# gnoc chat installer for Windows 10 and 11: native, no WSL.
#
# One package, two ways in. After this runs you have:
#   - the  gnoc  command in any terminal (PowerShell, cmd, Windows Terminal): gnoc chat, gnoc code, gnoc help ...
#   - Start menu > gnoc chat > "gnoc chat (window)"   the desktop window (gnoc gui)
#                              "gnoc chat (terminal)" the terminal chat
#                              "gnoc code"            the window in Code mode: open a project folder, gnoc edits it
# Use either or both: they are the same gnoc, the same settings and the same workspace (%USERPROFILE%\.gnoc).
#
# What it does:
#   1. finds Python 3.10 or newer (and, if there is none, offers to install it from winget, for this user only),
#   2. copies this release into %LOCALAPPDATA%\gnoc-chat\app\<version> and builds gnoc's private Python
#      environment in %LOCALAPPDATA%\gnoc-chat\venv (hash-pinned packages, nothing touches your Python),
#   3. adds the gnoc command (%LOCALAPPDATA%\gnoc-chat\bin) to your PATH and the Start menu entries above.
# Nothing needs administrator rights. Run it again at any time: it updates in place and never touches your settings.
#
#   install-windows.cmd                 (double-click) the same as below
#   powershell -ExecutionPolicy Bypass -File install-windows.ps1 [-Quiet] [-Uninstall] [-Wsl]
#     -Quiet      no questions (the updater uses it)
#     -Uninstall  remove the program, the command and the shortcuts; keeps %USERPROFILE%\.gnoc (your settings)
#     -Wsl        the previous way: install inside WSL/Ubuntu instead (install-windows-wsl.ps1)

param([switch]$Quiet, [switch]$Uninstall, [switch]$Wsl)

$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Say($msg)  { if (-not $Quiet) { Write-Host $msg } }
function Step($msg) { if (-not $Quiet) { Write-Host ""; Write-Host ">> $msg" -ForegroundColor Cyan } }
function Ask($q) {
    if ($Quiet) { return $true }
    $a = Read-Host "$q [Y/n]"
    return ($a -eq '' -or $a -match '^(y|yes)$')
}

if ($Wsl) { & (Join-Path $Here 'install-windows-wsl.ps1'); exit $LASTEXITCODE }

$Version = (Get-Content (Join-Path $Here 'VERSION') -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $Version) { $Version = 'dev' }
$Version = $Version.Trim()
$Root = Join-Path $env:LOCALAPPDATA 'gnoc-chat'
$BinDir = Join-Path $Root 'bin'
$StartDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\gnoc chat'

function Remove-FromUserPath($dir) {
    $p = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $p) { return }
    $kept = ($p -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $dir.TrimEnd('\')) }) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $kept, 'User')
}

# The shortcut the WSL installer used to make, at the top of the Start menu: replaced by the folder below.
function Remove-OldWslShortcut {
    $old = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\gnoc chat.lnk'
    if (Test-Path $old) {
        try {
            $sh = New-Object -ComObject WScript.Shell
            if ($sh.CreateShortcut($old).TargetPath -match 'wsl\.exe$') { Remove-Item $old -Force }
        } catch { }
    }
}

if ($Uninstall) {
    Step "Removing gnoc chat"
    # first: stop the engine and whatever starts it at logon (left running, it kept flashing terminal windows)
    $cleanup = Join-Path $Here 'windows\cleanup.ps1'
    if (Test-Path $cleanup) { $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $cleanup); if ($Quiet) { $a += '-Quiet' }; & powershell.exe @a }
    if (Test-Path $StartDir) { Remove-Item $StartDir -Recurse -Force }
    Remove-OldWslShortcut
    Remove-FromUserPath $BinDir
    foreach ($d in @('app', 'bin', 'venv', 'gui-profile', 'releases', 'updates')) {
        $p = Join-Path $Root $d
        if (Test-Path $p) { Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Say "Removed. Your settings, notes and history are still in $env:USERPROFILE\.gnoc (delete that folder to remove them too)."
    exit 0
}

Say "gnoc chat installer for Windows, native (version $Version)"

# --- 1. Python 3.10+ --------------------------------------------------------------------------------------------
function Test-Python($exe, $pre) {
    try {
        $out = & $exe @pre -c "import sys, venv; print(sys.executable); print(sys.version_info >= (3, 10))" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out.Count -ge 2 -and $out[1].Trim() -eq 'True') { return $out[0].Trim() }
    } catch { }
    return $null
}

function Find-Python {
    # the py launcher knows every python.org install; python.exe on PATH may be the Microsoft Store stub, which
    # opens the Store instead of running, so a WindowsApps path only counts when it really answers
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) { foreach ($v in @('-3.13', '-3.12', '-3.11', '-3.10', '-3')) { $r = Test-Python $py.Source @($v); if ($r) { return $r } } }
    foreach ($c in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)) {
        $r = Test-Python $c.Source @(); if ($r) { return $r }
    }
    foreach ($d in Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Programs\Python') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending) {
        $exe = Join-Path $d.FullName 'python.exe'
        if (Test-Path $exe) { $r = Test-Python $exe @(); if ($r) { return $r } }
    }
    return $null
}

Step "Looking for Python 3.10 or newer"
$Python = Find-Python
if (-not $Python) {
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($winget -and (Ask "Python 3.10+ is not installed. Install Python 3.12 from winget now (for you only, no admin)?")) {
        & $winget.Source install --id Python.Python.3.12 -e --scope user --silent --accept-package-agreements --accept-source-agreements
        $Python = Find-Python
    }
    if (-not $Python) {
        Write-Host "gnoc needs Python 3.10 or newer. Install it from https://www.python.org/downloads/windows/" -ForegroundColor Yellow
        Write-Host "(tick 'Add python.exe to PATH'), then run install-windows.cmd again." -ForegroundColor Yellow
        exit 1
    }
}
Say "  using $Python"
$Pythonw = Join-Path (Split-Path -Parent $Python) 'pythonw.exe'
if (-not (Test-Path $Pythonw)) { $Pythonw = $Python }

# --- 2. Program files and the private environment ---------------------------------------------------------------
$App = Join-Path $Root "app\$Version"
Step "Copying gnoc chat into $App"
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'app') | Out-Null
if ((Resolve-Path $Here).Path.TrimEnd('\') -ne $App.TrimEnd('\')) {
    $stage = "$App.new"
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Get-ChildItem -Path $Here -Force | Where-Object { $_.Name -notin @('.git', '.github', '__pycache__') } |
        Copy-Item -Destination $stage -Recurse -Force
    if (Test-Path $App) { Remove-Item $App -Recurse -Force }
    Move-Item $stage $App
}

Step "Setting up gnoc's Python environment (one time, about a minute)"
$env:GNOC_LAUNCHER_PREPARE = '1'
& $Python (Join-Path $App 'gnoc-launcher.py')
$rc = $LASTEXITCODE
Remove-Item Env:GNOC_LAUNCHER_PREPARE
if ($rc -ne 0) { throw "Setting up gnoc's Python environment failed (see above). Check the internet connection and run this again." }

# --- 3. The gnoc command and the Start menu ---------------------------------------------------------------------
Step "Adding the gnoc command"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$launcher = Join-Path $App 'gnoc-launcher.py'
Set-Content -Path (Join-Path $BinDir 'gnoc.cmd') -Encoding ASCII -Value "@echo off`r`n""$Python"" ""$launcher"" %*`r`n"
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
if (($userPath -split ';') -notcontains $BinDir) {
    [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ';' + $BinDir).TrimStart(';'), 'User')
    Say "  added $BinDir to your PATH (open a NEW terminal window to use it)"
}

Step "Adding gnoc chat to the Start menu"
Remove-OldWslShortcut
New-Item -ItemType Directory -Force -Path $StartDir | Out-Null
$shell = New-Object -ComObject WScript.Shell
$icon = Join-Path $App 'scripts\assets\gnoc.ico'
function New-Link($name, $target, $arguments, $desc) {
    $lnk = $shell.CreateShortcut((Join-Path $StartDir "$name.lnk"))
    $lnk.TargetPath = $target
    $lnk.Arguments = $arguments
    $lnk.WorkingDirectory = $env:USERPROFILE
    $lnk.Description = $desc
    if (Test-Path $icon) { $lnk.IconLocation = $icon }
    $lnk.Save()
}
New-Link 'gnoc chat (window)'   $Pythonw """$launcher"" gui"  'gnoc chat in a desktop window'
New-Link 'gnoc chat (terminal)' $Python  """$launcher"" chat" 'gnoc chat in a terminal'
New-Link 'gnoc code'            $Pythonw """$launcher"" gui --code" 'gnoc code: open a project folder and code with gnoc, in a window'
Say "  Start menu > gnoc chat: window, terminal, code"

# --- Optional pieces, said once ----------------------------------------------------------------------------------
$gitBash = @("$env:ProgramFiles\Git\bin\bash.exe", "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $gitBash) {
    Say ""
    Say "Optional: the bug-bounty harness's scripted workers run under Git for Windows' bash."
    Say "  To use them:  winget install --id Git.Git -e   (chat, code and the window do not need it)"
}
if (-not (Get-Command opencode -ErrorAction SilentlyContinue)) {
    Say ""
    Say "Optional: the OpenCode button and  gnoc code  in a terminal run OpenCode:  npm install -g opencode-ai"
}

if (-not $Quiet) {
    Write-Host ""
    Write-Host "Installed gnoc chat $Version." -ForegroundColor Green
    Say "Open it from the Start menu (gnoc chat > window or terminal), or type  gnoc chat  in a new terminal."
    Say "Before the first chat, give it a model: see 'Pick a model' in README.md, or run  gnoc help"
}
exit 0
