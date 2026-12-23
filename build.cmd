@echo off
setlocal enabledelayedexpansion

:: Application name and entry file
set APP_NAME=ipnat
set MAIN_FILE=main.go

:: Create output directory
if not exist "build" mkdir build

echo =========================================
echo  Cross-platform build: %APP_NAME%
echo =========================================

:: 1. Windows 64-bit
echo [1/6] Building Windows 64-bit (windows/amd64)...
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
go build -ldflags="-s -w" -o build/%APP_NAME%-windows-amd64.exe %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: 2. Windows 32-bit (optional, for legacy systems)
echo [2/6] Building Windows 32-bit (windows/386)...
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=386
go build -ldflags="-s -w" -o build/%APP_NAME%-windows-386.exe %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: 3. Linux 64-bit
echo [3/6] Building Linux 64-bit (linux/amd64)...
set CGO_ENABLED=0
set GOOS=linux
set GOARCH=amd64
go build -ldflags="-s -w" -o build/%APP_NAME%-linux-amd64 %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: 4. Linux ARM64
echo [4/6] Building Linux ARM64 (linux/arm64)...
set CGO_ENABLED=0
set GOOS=linux
set GOARCH=arm64
go build -ldflags="-s -w" -o build/%APP_NAME%-linux-arm64 %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: 5. macOS Intel 64-bit
echo [5/6] Building macOS Intel (darwin/amd64)...
set CGO_ENABLED=0
set GOOS=darwin
set GOARCH=amd64
go build -ldflags="-s -w" -o build/%APP_NAME%-darwin-amd64 %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: 6. macOS Apple Silicon M1/M2/M3 (ARM64)
echo [6/6] Building macOS ARM64 (darwin/arm64)...
set CGO_ENABLED=0
set GOOS=darwin
set GOARCH=arm64
go build -ldflags="-s -w" -o build/%APP_NAME%-darwin-arm64 %MAIN_FILE%
if %errorlevel% neq 0 (echo Build failed & pause & exit /b)

:: Restore default environment variables
set GOOS=windows
set GOARCH=amd64

echo =========================================
echo  All platforms built successfully.
echo  Output files are in the build directory.
echo =========================================
dir build
pause
