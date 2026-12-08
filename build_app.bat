@echo off
title NejmaX - Release Builder
color 0a
echo ======================================================================
echo    BUILDING STANDALONE RELEASE (.EXE) - TAURI 2.0
echo ======================================================================
echo.

set PATH=C:\Users\anasr\.cargo\bin;%PATH%
cd /d "%~dp0"

echo [*] Building NejmaX Core & Background Service (Release)...
cargo build --manifest-path src-tauri\Cargo.toml --release --bin nejmax-core --bin nejmax-service
copy /Y src-tauri\target\release\nejmax-core.exe src-tauri\bin\nejmax-core.exe >nul
copy /Y src-tauri\target\release\nejmax-service.exe src-tauri\bin\nejmax-service.exe >nul

echo [*] Building Standalone Installer (NSIS)...
npm run tauri build

echo.
echo ======================================================================
echo    BUILD FINISHED!
echo    Executable is located at:
echo    src-tauri\target\release\pc_tunnel_app.exe
echo ======================================================================
pause
