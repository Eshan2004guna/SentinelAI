; Compiled from a staging directory created by scripts/Build-Release.ps1.
#define AppVersion "0.14.0"
#define AppExe "SentinelAI.Desktop.exe"

[Setup]
AppId={{1D29193F-9A92-4CDD-9F13-BE67CB095230}
AppName=SentinelAI
AppVersion={#AppVersion}
AppVerName=SentinelAI {#AppVersion} (Preview)
AppPublisher=SentinelAI Project
AppPublisherURL=https://github.com/Eshan2004guna/SentinelAI
AppSupportURL=https://github.com/Eshan2004guna/SentinelAI/issues
AppUpdatesURL=https://github.com/Eshan2004guna/SentinelAI/releases
DefaultDirName={localappdata}\Programs\SentinelAI
DefaultGroupName=SentinelAI
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19045
UninstallDisplayName=SentinelAI
UninstallDisplayIcon={app}\{#AppExe}
AppMutex=SentinelAI.Desktop.Running.1D29193F-9A92-4CDD-9F13-BE67CB095230
SetupMutex=SentinelAI.Setup.1D29193F-9A92-4CDD-9F13-BE67CB095230
CloseApplications=no
RestartApplications=no
SetupIconFile=SentinelAI.ico
InfoBeforeFile=INSTALL-NOTICE.txt
VersionInfoVersion=0.14.0.0
VersionInfoProductName=SentinelAI
VersionInfoDescription=SentinelAI Windows Preview Installer
VersionInfoCompany=SentinelAI Project
OutputDir=setup
OutputBaseFilename=SentinelAI-Setup-0.14.0-win-x64
WizardStyle=modern
Compression=lzma2/normal
SolidCompression=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "publish\*"; DestDir: "{app}"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\SentinelAI\SentinelAI"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"
Name: "{autodesktop}\SentinelAI"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open SentinelAI"; Flags: nowait postinstall skipifsilent unchecked

; No startup entry, service, scheduled task, driver or removal of security software.
; No deletion of %LOCALAPPDATA%\SentinelAI history or user-selected exports.
; The standard Inno Setup uninstaller removes tracked installed program files
; and shortcuts. It intentionally leaves app data and files created by the user.
