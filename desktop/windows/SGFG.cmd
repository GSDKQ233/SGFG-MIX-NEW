@echo off
setlocal
set "PYTHONUTF8=1"
set "sgfg_dir=%ProgramFiles%\SGFG\Desktop"
if defined ProgramW6432 set "sgfg_dir=%ProgramW6432%\SGFG\Desktop"
if exist "%sgfg_dir%\python\python.exe" (
    "%sgfg_dir%\python\python.exe" -I -B -S "%sgfg_dir%\sgfg.py" %*
) else (
    python -B "%~dp0sgfg.py" %*
)
set "sgfg_result=%errorlevel%"
if not "%sgfg_result%"=="0" if "%~1"=="" pause
exit /b %sgfg_result%
