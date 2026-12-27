@echo off
setlocal
title GuardCrew AI - Local servers
pushd "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
    echo GuardCrew needs its Python environment. See the setup steps in README.md.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m backend.launch %*
if errorlevel 1 pause
popd
