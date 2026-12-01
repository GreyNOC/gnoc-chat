# Sign Windows files (Authenticode, SHA-256, timestamped) for the gnoc chat release.
#
#   powershell -ExecutionPolicy Bypass -File scripts/tools/sign_windows.ps1 [-Require] <file> [<file> ...]
#
# Which signer is used comes from the environment (GitHub Actions secrets), first match wins:
#   1. Azure Trusted Signing:  AZURE_TS_ENDPOINT (e.g. https://eus.codesigning.azure.net), AZURE_TS_ACCOUNT,
#      AZURE_TS_PROFILE, plus AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET of an app registration
#      that holds the "Trusted Signing Certificate Profile Signer" role.
#   2. A code-signing certificate file:  WINDOWS_PFX_BASE64 (the .pfx, base64) and WINDOWS_PFX_PASSWORD.
# With neither, the files are left unsigned and a warning is printed, or, with -Require, the build fails: a
# release must never go out unsigned by accident.
#
# Inno Setup calls this for the installer and its uninstaller (SignTool=gnocsign), one file at a time.

param([switch]$Require, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Files)

$ErrorActionPreference = 'Stop'
if (-not $Files -or $Files.Count -eq 0) { throw "no files to sign" }

function Find-SignTool {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $tool = Get-ChildItem $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $tool) { throw "signtool.exe not found (install the Windows SDK)" }
    return $tool.FullName
}

$mode = $null
if ($env:AZURE_TS_ENDPOINT -and $env:AZURE_TS_ACCOUNT -and $env:AZURE_TS_PROFILE) { $mode = 'trusted' }
elseif ($env:WINDOWS_PFX_BASE64) { $mode = 'pfx' }

if (-not $mode) {
    $msg = "no signing certificate is configured (AZURE_TS_* or WINDOWS_PFX_*): left unsigned: $($Files -join ', ')"
    if ($Require) { throw $msg }
    Write-Warning $msg
    exit 0
}

$signtool = Find-SignTool
$work = Join-Path ([IO.Path]::GetTempPath()) ("gnoc-sign-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    if ($mode -eq 'trusted') {
        # Microsoft's signtool plugin for Trusted Signing; it authenticates with the AZURE_* variables above
        $pkg = Join-Path $work 'pkg'
        nuget install Microsoft.Trusted.Signing.Client -x -OutputDirectory $pkg -NonInteractive | Out-Null
        $dlib = Get-ChildItem $pkg -Recurse -Filter Azure.CodeSigning.Dlib.dll | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
        if (-not $dlib) { throw "the Trusted Signing client (Azure.CodeSigning.Dlib.dll) was not found" }
        $meta = Join-Path $work 'metadata.json'
        @{ Endpoint = $env:AZURE_TS_ENDPOINT; CodeSigningAccountName = $env:AZURE_TS_ACCOUNT;
           CertificateProfileName = $env:AZURE_TS_PROFILE; ExcludeCredentials = @('ManagedIdentityCredential',
           'WorkloadIdentityCredential', 'SharedTokenCacheCredential', 'VisualStudioCredential',
           'VisualStudioCodeCredential', 'AzureCliCredential', 'AzurePowerShellCredential',
           'AzureDeveloperCliCredential', 'InteractiveBrowserCredential') } | ConvertTo-Json | Set-Content $meta -Encoding UTF8
        & $signtool sign /v /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 /dlib $dlib.FullName /dmdf $meta @Files
    } else {
        $pfx = Join-Path $work 'cert.pfx'
        [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:WINDOWS_PFX_BASE64))
        & $signtool sign /fd SHA256 /f $pfx /p $env:WINDOWS_PFX_PASSWORD /tr http://timestamp.digicert.com /td SHA256 @Files
    }
    if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
    & $signtool verify /pa /q @Files
    if ($LASTEXITCODE -ne 0) { throw "the signature does not verify ($LASTEXITCODE)" }
    Write-Host "signed ($mode): $($Files -join ', ')"
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
