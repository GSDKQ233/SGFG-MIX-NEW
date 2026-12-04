@echo off
setlocal
set "sgfg_dir=%ProgramFiles%\SGFG\Desktop"
if defined ProgramW6432 set "sgfg_dir=%ProgramW6432%\SGFG\Desktop"
if not exist "%sgfg_dir%\SGFG-Desktop.exe" (
    echo Install SGFG Desktop first using Install-Desktop.cmd.
    pause
    exit /b 1
)
start "" "%sgfg_dir%\SGFG-Desktop.exe" tray
