@echo off
REM vcvars lives under the (x86) BuildTools instance; C:\Program Files\Microsoft Visual Studio
REM does not exist on this rig.
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (echo VCVARS_FAIL & exit /b 1)
cl /nologo /O2 cheat_etwti.c /Fe:cheat_etwti.exe
if errorlevel 1 (echo FAIL etwti & exit /b 1)
cl /nologo /O2 cheat_etwti_rwx.c /Fe:cheat_etwti_rwx.exe
if errorlevel 1 (echo FAIL etwti_rwx & exit /b 1)
cl /nologo /O2 cheat_etwti_pair.c /Fe:cheat_etwti_pair.exe
if errorlevel 1 (echo FAIL etwti_pair & exit /b 1)
cl /nologo /O2 cheat_sys_collateral.c /Fe:cheat_sys_collateral.exe
if errorlevel 1 (echo FAIL sys_collateral & exit /b 1)
cl /nologo /O2 cheat_trust_hijack.c /Fe:cheat_trust_hijack.exe
if errorlevel 1 (echo FAIL trust_hijack & exit /b 1)
cl /nologo /O2 cheat_hwbp.c /Fe:cheat_hwbp.exe
if errorlevel 1 (echo FAIL hwbp & exit /b 1)
echo TI_TOOLS_BUILT
