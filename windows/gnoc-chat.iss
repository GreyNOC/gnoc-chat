; gnoc chat for Windows: the installer (Inno Setup 6). Built by scripts/tools/build_windows_release.ps1, which
; passes /DAppVersion=<version> /DBundleDir=<the bundled folder> /DOutDir=<dist>, and /DSign plus /Sgnocsign=...
; when a signing certificate is configured (the uninstaller is then signed too).
;
; Per-user, no administrator rights: everything goes in %LOCALAPPDATA%\Programs\gnoc chat. It adds
;   Start menu > gnoc chat (the window), gnoc code (the window in Code mode), gnoc chat (terminal),
;   the `gnoc` command on the user's PATH, an optional desktop icon,
; and opens gnoc chat at the end, where the first-run setup picks a model. Your settings in %USERPROFILE%\.gnoc are
; never touched, by install, update or uninstall.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef BundleDir
  #define BundleDir "..\build\bundle"
#endif
#ifndef OutDir
  #define OutDir "..\dist"
#endif

[Setup]
AppId={{5C1F6A8E-2B7D-4E2B-9C1A-6F0D3B9E7A41}
AppName=gnoc chat
AppVersion={#AppVersion}
AppVerName=gnoc chat {#AppVersion}
AppPublisher=GreyNOC
AppPublisherURL=https://chat.grey-noc.com/gnoc-chat
AppSupportURL=https://github.com/GreyNOC/gnoc-chat
DefaultDirName={localappdata}\Programs\gnoc chat
DefaultGroupName=gnoc chat
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17134
OutputDir={#OutDir}
OutputBaseFilename=gnoc-chat-{#AppVersion}-setup
SetupIconFile=gnoc.ico
UninstallDisplayIcon={app}\gnoc-chat.exe
UninstallDisplayName=gnoc chat
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no
#ifdef Sign
SignTool=gnocsign
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Put a gnoc chat icon on the desktop"; GroupDescription: "Shortcuts:"
Name: "addtopath"; Description: "Add the gnoc command to the terminal (PowerShell, cmd, Windows Terminal)"; GroupDescription: "Command line:"

[Files]
Source: "{#BundleDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; an update replaces the program files whole: a module removed in the new version must not linger and be imported
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\python"

[Icons]
Name: "{group}\gnoc chat"; Filename: "{app}\gnoc-chat.exe"; Comment: "gnoc chat in a window"
Name: "{group}\gnoc code"; Filename: "{app}\gnoc-chat.exe"; Parameters: "--code"; Comment: "Open a project folder and code with gnoc"
Name: "{group}\gnoc chat (terminal)"; Filename: "{app}\gnoc.exe"; Parameters: "chat"; WorkingDir: "{%USERPROFILE}"; Comment: "gnoc chat in a terminal"
Name: "{group}\Uninstall gnoc chat"; Filename: "{uninstallexe}"
Name: "{autodesktop}\gnoc chat"; Filename: "{app}\gnoc-chat.exe"; Tasks: desktopicon

[Registry]
; the gnoc command: {app} on the user's PATH (removed again by the uninstaller, see [Code])
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\gnoc.exe"; Parameters: "__prepare"; StatusMsg: "Preparing gnoc (workspace and first-run files)..."; Flags: runhidden waituntilterminated
Filename: "{app}\gnoc-chat.exe"; Description: "Open gnoc chat now"; Flags: postinstall nowait skipifsilent

[UninstallRun]
; stop everything gnoc runs in the background (the engine, an open window, a terminal chat) and remove what starts it
; at logon (the gnoc-engine scheduled task, Startup entries): files in use cannot be removed, and an engine left
; running kept flashing terminal windows after an uninstall (2026-12-01)
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\app\windows\cleanup.ps1"" -Quiet"; Flags: runhidden waituntilterminated; RunOnceId: "Cleanup"
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""Get-Process python,pythonw -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -like '{app}\*' } | Stop-Process -Force"""; Flags: runhidden; RunOnceId: "StopGnoc"

[Code]
function NeedsAddPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path) then
    Result := True
  else
    Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

procedure RemoveFromPath(Dir: string);
var
  Path: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path) then
    exit;
  Path := ';' + Path + ';';
  P := Pos(';' + Uppercase(Dir) + ';', Uppercase(Path));
  if P = 0 then
    exit;
  Delete(Path, P, Length(Dir) + 1);
  Path := Copy(Path, 2, Length(Path) - 2);
  RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
