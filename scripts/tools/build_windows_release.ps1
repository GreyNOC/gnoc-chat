# Build the gnoc chat release for Windows (run on Windows, with Python 3.12 x64, the Windows SDK, Visual Studio's
# C++ tools and Inno Setup 6; a GitHub windows-latest runner has all of them but Inno Setup, which this installs).
#
#   powershell -ExecutionPolicy Bypass -File scripts/tools/build_windows_release.ps1 [-Out dist] [-RequireSigned]
#
# Makes, in -Out:
#   gnoc-chat-<version>-setup.exe      the installer: per-user, no admin, Start menu, `gnoc` command, uninstaller
#   gnoc-chat-<version>-portable.exe   one file, nothing installed: double-click opens gnoc chat
#   gnoc-chat-<version>-windows.zip    the source package (install-windows.cmd), which `gnoc update` uses
#   SHA256SUMS-windows.txt
# Both .exe files carry their own Python with every package installed: the user needs nothing beforehand.
# Every program of ours is signed by scripts/tools/sign_windows.ps1 when a certificate is configured
# (-RequireSigned makes a missing certificate an error, for real releases).

param([string]$Out = 'dist', [switch]$RequireSigned)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $Root
$Version = (Get-Content VERSION | Select-Object -First 1).Trim()
$Build = Join-Path $Root 'build'
$Bundle = Join-Path $Build 'bundle'
$Native = Join-Path $Build 'native'
$Out = [IO.Path]::GetFullPath((Join-Path $Root $Out))
$Sign = Join-Path $PSScriptRoot 'sign_windows.ps1'
function Step($m) { Write-Host ""; Write-Host "== $m" -ForegroundColor Cyan }
function Invoke-Sign([string[]]$files) {
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Sign)
    if ($RequireSigned) { $a += '-Require' }
    & powershell.exe @a @files
    if ($LASTEXITCODE -ne 0) { throw "signing failed" }
}

Step "gnoc chat $Version for Windows"
foreach ($d in @($Build, $Out)) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
New-Item -ItemType Directory -Force -Path $Bundle, $Native, $Out | Out-Null

# --- 1. Python: a private copy of this Python (python.org build), trimmed -------------------------------------
Step "Bundling Python"
$pyBase = (& python -c "import sys; print(sys.base_prefix)").Trim()
$pyVer = (& python -c "import sys; print('%d.%d' % sys.version_info[:2])").Trim()
if ($pyVer -ne '3.12') { Write-Warning "building with Python $pyVer (3.12 is what releases are tested with)" }
$pyDst = Join-Path $Bundle 'python'
robocopy $pyBase $pyDst /E /NFL /NDL /NJH /NJS /NP /XD __pycache__ test tests idlelib turtledemo Doc Tools include libs Scripts site-packages /XF *.pdb *.lib | Out-Null
if ($LASTEXITCODE -ge 8) { throw "copying Python failed (robocopy $LASTEXITCODE)" }
$site = Join-Path $pyDst 'Lib\site-packages'
New-Item -ItemType Directory -Force -Path $site | Out-Null

Step "Installing gnoc's packages into it (hash-pinned)"
& python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes -r requirements.txt --target $site
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
& (Join-Path $pyDst 'python.exe') -m compileall -q -j 0 $site | Out-Null

# --- 2. The program files ---------------------------------------------------------------------------------------
Step "Copying gnoc"
& python scripts/tools/build_windows_zip.py --folder (Join-Path $Bundle 'app')
if ($LASTEXITCODE -ne 0) { throw "copying the program files failed" }
& python scripts/tools/build_windows_zip.py --out $Out
if ($LASTEXITCODE -ne 0) { throw "building the zip failed" }

# --- 3. Native programs: gnoc.exe, gnoc-chat.exe ---------------------------------------------------------------
Step "Compiling the launchers"
Copy-Item windows\* $Native
$parts = ($Version -split '[^0-9]+' | Where-Object { $_ } | Select-Object -First 4)
while ($parts.Count -lt 4) { $parts += '0' }
$parts = $parts | ForEach-Object { [Math]::Min([int64]$_, 65535) }
$numeric = $parts -join ','
Set-Content (Join-Path $Native 'version.h') "#define GNOC_VERSION L`"$Version`"" -Encoding ASCII
@"
#include <winver.h>
VS_VERSION_INFO VERSIONINFO
 FILEVERSION $numeric
 PRODUCTVERSION $numeric
 FILEOS VOS_NT_WINDOWS32
 FILETYPE VFT_APP
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "GreyNOC"
      VALUE "FileDescription", "gnoc chat"
      VALUE "FileVersion", "$Version"
      VALUE "ProductName", "gnoc chat"
      VALUE "ProductVersion", "$Version"
      VALUE "LegalCopyright", "GreyNOC"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"@ | Set-Content (Join-Path $Native 'version.rc') -Encoding ASCII

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "Visual Studio C++ tools not found" }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$cl = '/nologo /O2 /W3 /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS'
@"
@echo off
call "$vcvars" >nul || exit /b 1
cd /d "$Native" || exit /b 1
rc /nologo gnoc.rc || exit /b 1
cl $cl launcher.c gnoc.res /Fe:gnoc.exe /link /SUBSYSTEM:CONSOLE user32.lib || exit /b 1
cl $cl /DGNOC_GUI launcher.c gnoc.res /Fe:gnoc-chat.exe /link /SUBSYSTEM:WINDOWS user32.lib || exit /b 1
"@ | Set-Content (Join-Path $Native 'build1.cmd') -Encoding ASCII
cmd /c (Join-Path $Native 'build1.cmd')
if ($LASTEXITCODE -ne 0) { throw "compiling the launchers failed" }
Copy-Item (Join-Path $Native 'gnoc.exe'), (Join-Path $Native 'gnoc-chat.exe') $Bundle
Invoke-Sign @((Join-Path $Bundle 'gnoc.exe'), (Join-Path $Bundle 'gnoc-chat.exe'))

Step "Checking the bundled build runs"
$env:GNOC_NO_UPDATE_CHECK = '1'
$helpOut = & (Join-Path $Bundle 'gnoc.exe') help; $helpOut | Select-Object -First 3
if ($LASTEXITCODE -ne 0) { throw "the bundled gnoc.exe did not run ($LASTEXITCODE)" }

# --- 4. The portable .exe: the bundle as one signed file ---------------------------------------------------------
Step "Building the portable .exe"
$payload = Join-Path $Native 'payload.zip'
& python -c "import os, sys, zipfile; src, dst = sys.argv[1], sys.argv[2]; z = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=6); [z.write(os.path.join(r, f), os.path.relpath(os.path.join(r, f), src)) for r, _, fs in os.walk(src) for f in fs]; z.close()" $Bundle $payload
if ($LASTEXITCODE -ne 0) { throw "packing the portable payload failed" }
@"
@echo off
call "$vcvars" >nul || exit /b 1
cd /d "$Native" || exit /b 1
rc /nologo portable.rc || exit /b 1
cl $cl portable.c portable.res /Fe:gnoc-chat-portable.exe /link /SUBSYSTEM:WINDOWS user32.lib || exit /b 1
"@ | Set-Content (Join-Path $Native 'build2.cmd') -Encoding ASCII
cmd /c (Join-Path $Native 'build2.cmd')
if ($LASTEXITCODE -ne 0) { throw "compiling the portable .exe failed" }
$portable = Join-Path $Out "gnoc-chat-$Version-portable.exe"
Copy-Item (Join-Path $Native 'gnoc-chat-portable.exe') $portable
Invoke-Sign @($portable)

# --- 5. The installer --------------------------------------------------------------------------------------------
Step "Building the installer"
$iscc = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
if (-not (Test-Path $iscc)) {
    choco install innosetup -y --no-progress | Out-Null
    if (-not (Test-Path $iscc)) { throw "Inno Setup 6 is not installed" }
}
$isccArgs = @("/DAppVersion=$Version", "/DBundleDir=$Bundle", "/DOutDir=$Out", "/Q")
$signing = $env:AZURE_TS_ENDPOINT -or $env:WINDOWS_PFX_BASE64
if ($signing) {
    $isccArgs += '/DSign'
    $isccArgs += "/Sgnocsign=powershell.exe -NoProfile -ExecutionPolicy Bypass -File `$q$Sign`$q -Require `$f"
} elseif ($RequireSigned) { throw "-RequireSigned: no signing certificate is configured" }
& $iscc @isccArgs (Join-Path $Native 'gnoc-chat.iss')
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed ($LASTEXITCODE)" }

# --- 6. Checksums --------------------------------------------------------------------------------------------------
Step "Checksums"
$sums = Get-ChildItem $Out -File | Where-Object { $_.Name -ne 'SHA256SUMS-windows.txt' } | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
$sums | Set-Content (Join-Path $Out 'SHA256SUMS-windows.txt') -Encoding ASCII
$sums | ForEach-Object { Write-Host "  $_" }
Get-ChildItem $Out -File | ForEach-Object { Write-Host ("  {0,-45} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB)) }
