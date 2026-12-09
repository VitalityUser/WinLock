; WinLock v2.0.0 Inno Setup Installer Script
#define MyAppName "WinLock"
#define MyAppVersion "2.0.0"
#define MyAppPublisher "VitalityUser"
#define MyAppURL "https://vitalityuser.github.io/WinLock/"
#define MyAppExeName "WinLock.exe"

[Setup]
AppId={{9E7B4F2A-8C41-4A12-B89D-2E1A5C889F10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://github.com/VitalityUser/WinLock/issues
AppUpdatesURL=https://github.com/VitalityUser/WinLock/releases
DefaultDirName={localappdata}\Programs\WinLock
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\publish\installer
OutputBaseFilename=WinLockSetup-v{#MyAppVersion}-win-x64
SetupIconFile=..\src\WinLock.App\Assets\WinLock.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Launch WinLock guarded in system tray on Windows sign-in"; GroupDescription: "Privacy Protection:"

[Files]
Source: "..\publish\win-x64-standalone\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "WinLock"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
