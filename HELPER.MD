# PIN Verify Service: Build, Test and Installer Guide

Reference for building, testing and packaging `pin_verify_prod.c` (unattended EMV PIN verification for LIVRET EPARGNE) as a Windows service installed with Inno Setup and NSSM.

> Note: the commands and scripts below were written as a reference and were not run by the author. Test each stage before shipping.

---

## 1. Overview

- Source: `pin_verify_prod.c`
- Toolchain: MSYS2 UCRT64 (GCC), library `winscard`
- Behavior: watches the smart card reader, and on every event (card read, PIN result, card removed) rewrites one JSON status file in place.
- Service wrapper: NSSM
- Installer: Inno Setup 6

---

## 2. Configuring the JSON output path

Priority order (highest wins):

1. Command line: `--json-path "<path>"`
2. Windows Registry (64-bit view): `HKLM\SOFTWARE\PinVerifyService` → `JsonPath` (`REG_SZ` or `REG_EXPAND_SZ`)
3. Built-in default: `%ProgramData%\PinVerifyService\pin_status.json` (typically `C:\ProgramData\PinVerifyService\pin_status.json`)

The Inno Setup installer (`pin_verify_installer.iss`) creates `%ProgramData%\PinVerifyService` with `users-read` permissions and writes `JsonPath` to `HKLM\SOFTWARE\PinVerifyService` so consumer apps can discover it automatically. Missing parent folders are created automatically at runtime.

### Rules for the path

- Prefer a local path under `%ProgramData%` or a UNC path. Mapped drive letters (`D:`) may not exist for a service account.
- The account running the service needs write access to the folder (create, write, rename), and consuming apps need read access.
- The program writes `<path>.<pid>.tmp` and renames it atomically, so the temp file lives in the same folder.

---

## 3. Build commands

Run from the folder containing `pin_verify_prod.c` in an MSYS2 UCRT64 shell (or any shell with `C:\msys64\ucrt64\bin` on PATH).

### GCC / MinGW

| Purpose | Command |
|---|---|
| Test build (console visible, stderr shown) | `gcc -Wall -O2 -o pin_verify_test.exe pin_verify_prod.c -lwinscard` |
| Production build for NSSM (recommended) | `gcc -O2 -s -o pin_verify_prod.exe pin_verify_prod.c -lwinscard` |
| Production build, no console window | `gcc -O2 -s -mwindows -o pin_verify_prod.exe pin_verify_prod.c -lwinscard` |

**Why the service build has no `-mwindows`:** a service shows no window anyway, and NSSM can capture stderr into log files, which is valuable for diagnosing problems. Under `-mwindows`, stderr capture may not work reliably.

### MSVC (x64 Native Tools prompt)

| Purpose | Command |
|---|---|
| Production, no console | `cl /O2 /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup pin_verify_prod.c winscard.lib` |
| Test, with console | `cl /O2 pin_verify_prod.c winscard.lib` |

### Check for missing DLLs

```
ldd pin_verify_prod.exe
```

Anything listed from `C:\msys64\ucrt64\bin` must ship with the installer. `winscard.dll` is a Windows system file, so do not bundle it.

---

## 4. Running and testing live in VS Code

### One-time setup

1. Add `C:\msys64\ucrt64\bin` to the Windows PATH (adjust if MSYS2 is elsewhere).
2. Install the VS Code "C/C++" extension (optional, for IntelliSense).

### Build and run the test binary

```
gcc -Wall -O2 -o pin_verify_test.exe pin_verify_prod.c -lwinscard
.\pin_verify_test.exe
.\pin_verify_test.exe --json-path "C:\temp\status.json"
```

Stop with Ctrl+C. Keep the test binary name different from the production one.

### Watch the JSON live (second PowerShell terminal)

```powershell
while ($true) { Clear-Host; Get-Content D:\CLIENT\pin_status.json; Start-Sleep 1 }
```

A loop is used instead of `Get-Content -Wait` because the program replaces the file by renaming, and `-Wait` can lose track of a replaced file.

### Test checklist

| # | Action | Expected result |
|---|---|---|
| 1 | Start with no INI file | File is created in `D:\CLIENT` |
| 2 | INI points to a new nested folder | Folders and file are created |
| 3 | Run with `--json-path` | Command line wins over INI |
| 4 | Bad path (non-existent drive) | Error message on stderr (use the test build) |
| 5 | Start with no card | Reader detected messages |
| 6 | Insert card, enter correct PIN | `state_code` 3, `pin_ok` true |
| 7 | Insert card, enter wrong PIN | `state_code` 12, `pin_ok` false |
| 8 | Remove card | `state_code` 4 |
| 9 | Unplug and replug reader | Program reconnects by itself |

---

## 5. Installer project layout

```
installer\
  pin_verify_prod.exe
  nssm.exe              (64-bit, from the win64 folder of the NSSM download)
  pin_verify.ini
  setup.iss
```

---

## 6. Testing the service manually with NSSM

Do this first, in an **Administrator** terminal, so you know the service works before automating it.

Create the log folder:

```
mkdir C:\ProgramData\PinVerify\logs
```

Install and configure:

```
nssm install PinVerifyService "C:\Program Files\PinVerify\pin_verify_prod.exe"
nssm set PinVerifyService AppDirectory "C:\Program Files\PinVerify"
nssm set PinVerifyService DisplayName "PIN Verify Service"
nssm set PinVerifyService Description "Unattended EMV PIN verification for LIVRET EPARGNE"
nssm set PinVerifyService Start SERVICE_AUTO_START
nssm set PinVerifyService DependOnService SCardSvr
nssm set PinVerifyService AppStdout "C:\ProgramData\PinVerify\logs\out.log"
nssm set PinVerifyService AppStderr "C:\ProgramData\PinVerify\logs\err.log"
nssm set PinVerifyService AppRotateFiles 1
nssm set PinVerifyService AppRotateBytes 1048576
nssm set PinVerifyService AppExit Default Restart
nssm set PinVerifyService AppRestartDelay 2000
```

Control commands:

```
nssm start PinVerifyService
nssm status PinVerifyService
nssm stop PinVerifyService
nssm restart PinVerifyService
nssm edit PinVerifyService
nssm remove PinVerifyService confirm
```

### Service issues to watch for

- **Smart card service dependency:** `DependOnService SCardSvr` makes Windows start the smart card service first.
- **Account:** NSSM runs as LocalSystem by default. That account must be able to write to the JSON folder. Mapped drives are usually not visible to it.
- **Smart card scope:** the code uses `SCARD_SCOPE_USER`. This normally works under LocalSystem. If the console test sees the reader but the service does not, look here first (consider `SCARD_SCOPE_SYSTEM`). Always test with the real reader.
- **Reading the JSON:** the consuming application needs read permission on the folder, since the file is created by LocalSystem.
- **Antivirus:** unsigned executables that touch smart cards are sometimes flagged. Test on a clean machine.

---

## 7. Inno Setup script (`setup.iss`)

```iss
[Setup]
AppName=PIN Verify Service
AppVersion=1.0.0
DefaultDirName={commonpf}\PinVerify
DefaultGroupName=PinVerify
OutputBaseFilename=PinVerifySetup
OutputDir=output
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
Compression=lzma
SolidCompression=yes
DisableProgramGroupPage=yes

[Dirs]
Name: "{commonappdata}\PinVerify\logs"

[Files]
Source: "pin_verify_prod.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "nssm.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "pin_verify.ini"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Run]
Filename: "{app}\nssm.exe"; Parameters: "install PinVerifyService ""{app}\pin_verify_prod.exe"""; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppDirectory ""{app}"""; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService DisplayName ""PIN Verify Service"""; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService Start SERVICE_AUTO_START"; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService DependOnService SCardSvr"; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppStdout ""{commonappdata}\PinVerify\logs\out.log"""; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppStderr ""{commonappdata}\PinVerify\logs\err.log"""; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppRotateFiles 1"; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppExit Default Restart"; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "set PinVerifyService AppRestartDelay 2000"; Flags: runhidden
Filename: "{app}\nssm.exe"; Parameters: "start PinVerifyService"; Flags: runhidden

[UninstallRun]
Filename: "{app}\nssm.exe"; Parameters: "stop PinVerifyService"; Flags: runhidden; RunOnceId: "StopSvc"
Filename: "{app}\nssm.exe"; Parameters: "remove PinVerifyService confirm"; Flags: runhidden; RunOnceId: "RemoveSvc"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    { stop and remove an existing service so upgrades can replace the exe }
    Exec(ExpandConstant('{app}\nssm.exe'), 'stop PinVerifyService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{app}\nssm.exe'), 'remove PinVerifyService confirm', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
```

### Notes on the script

- The `[Code]` section handles reinstalling over an older version. On a first install those commands fail harmlessly.
- `onlyifdoesntexist` on the INI means upgrades do not overwrite a customer's edited settings.
- `[Dirs]` creates the log folder, so the NSSM log paths are valid.
- If the JSON path in the INI is on a drive or share the service account cannot access, the service will start but produce no output. Check `err.log`.

### Compile the installer

In the Inno Setup IDE: open `setup.iss` and press **F9** (Build > Compile).

From a command line:

```
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" setup.iss
```

The installer is written to the `output` folder as `PinVerifySetup.exe`.

---

## 8. Release checklist

1. Build the production exe (section 3).
2. Run `ldd` and confirm no extra DLLs are needed.
3. Put `pin_verify_prod.exe`, `nssm.exe`, `pin_verify.ini` and `setup.iss` in the installer folder.
4. Compile the installer.
5. On a clean test machine: install, plug in the reader, insert a card, and confirm the JSON updates.
6. Reboot and confirm the service starts automatically.
7. Unplug and replug the reader and confirm it recovers.
8. Uninstall and confirm the service and files are removed.
9. Check `C:\ProgramData\PinVerify\logs\err.log` for unexpected errors.

---

## 9. Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| No JSON file created | Bad or unwritable path | `err.log`; folder permissions; drive letter visible to the service account |
| Service starts but never sees the reader | Smart card scope or service dependency | `SCardSvr` running; `SCARD_SCOPE_USER` vs `SCARD_SCOPE_SYSTEM` |
| Works in console, not as service | Different account or session | Run the service under the same context during testing |
| Reader name not found | `READER_NAME_HINT` (`CT7`) does not match | Check the reader's name in Device Manager |
| Installer upgrade fails to replace exe | Service still running | The `[Code]` block stops and removes it first |
| Compile error about `ensure_parent_dirs` | Function used before it is defined | Add `static int ensure_parent_dirs(const char *file_path);` near the top |