; Installer for the LIVRET EPARGNE PIN verification service.
;
; Before compiling this script:
;   1. Build the EXE without a console window:
;        gcc -O2 -mwindows -o pin_verify_prod.exe pin_verify_prod.c -lwinscard
;   2. Download NSSM from https://nssm.cc/download, unzip it, and copy
;      win64\nssm.exe into the same folder as this .iss file.
;   3. Put pin_verify_prod.exe in that same folder too.
;   4. Open this file in Inno Setup and click Compile (Ctrl+F9).
;
; The resulting installer creates the service "PinVerifyService", starts
; it automatically on install, and stops/removes it cleanly on uninstall.

#define ServiceName "PinVerifyService"
#define JsonOutputDir "{commonappdata}\PinVerifyService"
#define JsonFilePath "{commonappdata}\PinVerifyService\pin_status.json"
#define RegSubKey "SOFTWARE\PinVerifyService"

[Setup]
AppName=Livret Epargne PIN Verification
AppVersion=1.0
DefaultDirName={autopf}\PinVerifyService
OutputDir=installer
OutputBaseFilename=PinVerifyServiceSetup
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
DisableProgramGroupPage=yes
Compression=lzma
SolidCompression=yes

[Files]
Source: "pin_verify_prod.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "nssm-2.24\win64\nssm.exe"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
; The program writes its status file here; create it with read access for
; standard users so non-admin consumer apps can read pin_status.json.
Name: "{#JsonOutputDir}"; Permissions: users-readexec

[Registry]
; Publish the active JSON path so consumer apps can discover it without hardcoding.
Root: HKLM; Subkey: "{#RegSubKey}"; ValueType: string; ValueName: "JsonPath"; ValueData: "{#JsonFilePath}"; Flags: uninsdeletekey

[Run]
; Lock down the install directory so only SYSTEM and Administrators can read or execute the service binaries.
; Uses well-known SIDs (*S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators) so it works on any Windows language.
Filename: "{sys}\icacls.exe"; \
    Parameters: """{app}"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" /grant:r ""*S-1-5-32-544:(OI)(CI)F"""; \
    Flags: runhidden waituntilterminated; StatusMsg: "Securing service directory..."

; If a previous install left the service behind, clear it first.
; Wrapped in cmd.exe so a "service not found" error here never aborts setup.
Filename: "{sys}\cmd.exe"; \
    Parameters: "/c ""{app}\nssm.exe"" stop {#ServiceName} >nul 2>&1 & ""{app}\nssm.exe"" remove {#ServiceName} confirm >nul 2>&1 & exit /b 0"; \
    Flags: runhidden waituntilterminated; StatusMsg: "Removing any existing service..."

Filename: "{app}\nssm.exe"; \
    Parameters: "install {#ServiceName} ""{app}\pin_verify_prod.exe"""; \
    Flags: runhidden waituntilterminated; StatusMsg: "Installing the service..."

Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} AppDirectory ""{app}"""; \
    Flags: runhidden waituntilterminated

Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} DisplayName ""Livret Epargne PIN Verification"""; \
    Flags: runhidden waituntilterminated

Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} Start SERVICE_AUTO_START"; \
    Flags: runhidden waituntilterminated

Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} DependOnService SCardSvr"; \
    Flags: runhidden waituntilterminated

; Restart the service automatically if it ever crashes (after a short delay).
Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} AppExit Default Restart"; \
    Flags: runhidden waituntilterminated

Filename: "{app}\nssm.exe"; \
    Parameters: "set {#ServiceName} AppRestartDelay 2000"; \
    Flags: runhidden waituntilterminated

Filename: "{app}\nssm.exe"; \
    Parameters: "start {#ServiceName}"; \
    Flags: runhidden waituntilterminated; StatusMsg: "Starting the service..."

[UninstallRun]
Filename: "{app}\nssm.exe"; Parameters: "stop {#ServiceName}"; \
    Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{app}\nssm.exe"; Parameters: "remove {#ServiceName} confirm"; \
    Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
