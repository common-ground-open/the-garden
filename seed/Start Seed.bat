@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 start_seed.py
  goto :end
)
where python >nul 2>nul
if %errorlevel%==0 (
  python start_seed.py
  goto :end
)
echo Python 3.9+ was not found on PATH. Install Python 3 from python.org and double-click again.
pause
:end
