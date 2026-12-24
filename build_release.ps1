$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Gcc = "C:\winlibs-x86_64-posix-seh-gcc-13.2.0-mingw-w64msvcrt-11.0.1-r6\mingw64\bin\gcc.exe"
if (-not (Test-Path $Gcc)) {
    $GccCmd = Get-Command gcc -ErrorAction Stop
    $Gcc = $GccCmd.Source
}

$IsccCandidates = @(
    "C:\Program Files\Inno Setup 7\ISCC.exe",
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)
$Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) {
    throw "Inno Setup compiler (ISCC.exe) not found."
}

Write-Host "[1/3] Compiling hardened release binary..."
$Flags = @(
    "-O2",
    "-s",
    "-mwindows",
    "-DNDEBUG",
    "-DSEC_REQUIRE_STAMP=1",
    "-fno-ident",
    "-fno-asynchronous-unwind-tables",
    "-fomit-frame-pointer",
    "-ffunction-sections",
    "-fdata-sections",
    "-Wl,--gc-sections",
    "-Wl,--nxcompat",
    "-Wl,--dynamicbase",
    "-Wl,--high-entropy-va",
    "-Wl,--build-id=none",
    "-o", "pin_verify_prod.exe",
    "pin_verify_prod.c",
    "-ladvapi32"
)
& $Gcc @Flags
if ($LASTEXITCODE -ne 0) { throw "GCC compilation failed (exit $LASTEXITCODE)" }

Write-Host "[2/3] Stamping .text section integrity CRC32..."
& python "tools\stamp_integrity.py" "pin_verify_prod.exe"
if ($LASTEXITCODE -ne 0) { throw "Integrity stamping failed (exit $LASTEXITCODE)" }

Write-Host "[3/3] Building Inno Setup installer..."
& $Iscc "pin_verify_installer.iss"
if ($LASTEXITCODE -ne 0) { throw "ISCC failed (exit $LASTEXITCODE)" }

Write-Host "Build complete: $Root\installer\PinVerifyServiceSetup.exe"
