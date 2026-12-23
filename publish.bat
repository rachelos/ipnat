@echo off
set "REMOTE_URL=git@github.com:rachelos/ipnat.git"
cd /d "%~dp0"

echo =========================================
echo  Publish ipnat to Git
echo =========================================

git --version >nul 2>&1
if errorlevel 1 (
    if exist "D://Programs//Git//cmd//git.exe" set "PATH=D://Programs//Git//cmd;%PATH%"/r/n)
git --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] git is not installed or not in PATH.
    goto :fail
)

git rev-parse --is-inside-work-tree >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Not a git repository: %CD%
    goto :fail
)

git remote get-url origin >nul 2>&1
if errorlevel 1 (
    echo Adding remote origin: %REMOTE_URL%
    git remote add origin %REMOTE_URL%
    if errorlevel 1 goto :fail
)

git add -A
if errorlevel 1 goto :fail

git diff --cached --quiet
if not errorlevel 1 (
    echo Nothing to commit, working tree clean.
    goto :push
)

set "MSG=%~1"
if "%MSG%"=="" set "MSG=Update project"

echo Committing with message: %MSG%
git commit -m "%MSG%"
if errorlevel 1 goto :fail

:push
echo Pushing to origin...
git push -u origin HEAD
if errorlevel 1 goto :fail

echo =========================================
echo  Publish succeeded.
echo =========================================
pause
exit /b 0

:fail
echo =========================================
echo  Publish FAILED.
echo =========================================
pause
exit /b 1
