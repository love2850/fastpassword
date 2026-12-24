@echo off
rem Launch the Rust desktop version (CPUI). Keep this file ASCII-only for cmd.exe.
setlocal
cd /d "%~dp0"

set "APP=%~dp0_rust\target\release\FastPassword.exe"
if exist "%APP%" goto run

echo [1/2] Release binary not found, building with cargo...
where cargo >nul 2>&1
if errorlevel 1 (
    echo [X] cargo not found. Please install Rust toolchain from https://rustup.rs first.
    pause
    exit /b 1
)
cargo build --release --manifest-path "%~dp0_rust\Cargo.toml" -p fp-app
if errorlevel 1 (
    echo [X] Build failed. Check the error messages above.
    pause
    exit /b 1
)

:run
echo [2/2] Starting %APP%
start "" "%APP%"
endlocal
