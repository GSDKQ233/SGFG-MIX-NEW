@echo off
setlocal
start "" /wait "%~dp0SGFG-Desktop.exe" install
set "sgfg_result=%errorlevel%"
if not "%sgfg_result%"=="0" (
    if exist "%LocalAppData%\SGFG\sing-box-omhy-1.4\desktop-setup.log" type "%LocalAppData%\SGFG\sing-box-omhy-1.4\desktop-setup.log"
    if "%~1"=="" pause
)
exit /b %sgfg_result%
