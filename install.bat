@echo off
setlocal

set SRC=%~dp0
set DEST=C:\Peregrine
set SYS=%DEST%\PeregrineKernelComponent.sys
set INF=%DEST%\PeregrineKernelComponent.inf

echo === Peregrine Install ===

:: Check admin
net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: Run as Administrator
    exit /b 1
)

:: Copy files
if not exist "%DEST%" mkdir "%DEST%"
copy /Y "%SRC%src\PeregrineKernelComponent\PeregrineKernelComponent\PeregrineKernelComponent.inf" "%INF%"
if exist "%SRC%src\PeregrineKernelComponent\x64\Release\PeregrineKernelComponent.sys" (
    copy /Y "%SRC%src\PeregrineKernelComponent\x64\Release\PeregrineKernelComponent.sys" "%SYS%"
)

:: Sign before the INF install copies it into system32\DRIVERS: the build output is
:: unsigned, and an unsigned (or self-signed-but-unsigned-on-disk) image cannot load
:: even with test signing enabled - sc start just returns 577.
set SIGNTOOL="C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
set THUMB=15EE67CCF442F128D890F26746071E98A2F79682
if exist %SIGNTOOL% (
    %SIGNTOOL% sign /sm /fd sha256 /sha1 %THUMB% "%SYS%" >nul 2>&1
    if errorlevel 1 echo WARN: signtool failed, %SYS% stays unsigned
) else (
    echo WARN: signtool not found, %SYS% stays unsigned
)

:: Stop old service/filter if running
sc.exe stop Peregrine >nul 2>&1
fltmc unload Peregrine >nul 2>&1
sc.exe delete Peregrine >nul 2>&1
timeout /t 1 /nobreak >nul

:: Install via INF
rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 %INF%

echo.
echo === Installed. Start with: ===
echo   sc.exe start Peregrine
echo   -or-
echo   fltmc load Peregrine
echo.
echo === Uninstall with: ===
echo   uninstall.bat
echo.

pause
