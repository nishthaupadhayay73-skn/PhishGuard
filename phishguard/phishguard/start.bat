@echo off
:: PhishGuard – one-click launcher for Windows
:: Double-click this file to start the dashboard and open the browser.

set PYEXE=
for %%P in (
    "%LocalAppData%\Programs\Python\Python315\python.exe"
    "%LocalAppData%\Programs\Python\Python314\python.exe"
    "%LocalAppData%\Programs\Python\Python313\python.exe"
    "%LocalAppData%\Programs\Python\Python312\python.exe"
    "C:\Python315\python.exe"
    "C:\Python312\python.exe"
) do (
    if exist %%P (
        set PYEXE=%%P
        goto :found
    )
)

:: Fallback: try PATH
where python >nul 2>&1
if %errorlevel%==0 (
    set PYEXE=python
    goto :found
)

echo ERROR: Python not found. Install Python 3.10+ from python.org
pause
exit /b 1

:found
echo Starting PhishGuard...
echo Dashboard will open at http://127.0.0.1:8000
echo Press Ctrl+C in this window to stop.
echo.

:: Open browser after 2 s
start "" cmd /c "timeout /t 2 >nul && start http://127.0.0.1:8000"

:: Start server (stays in this window so Ctrl+C stops it cleanly)
cd /d "%~dp0"
%PYEXE% -m phishguard serve

pause
