@echo off
title NejmaX - Standard User
cd /d "%~dp0"
cmd.exe /k "set PATH=C:\Users\anasr\.cargo\bin;%PATH% && npm run tauri dev"
