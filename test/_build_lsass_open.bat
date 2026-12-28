@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (echo VCVARS_FAIL & exit /b 1)
cl /nologo /O2 cheat_lsass_open.c /Fe:cheat_lsass_open.exe
if errorlevel 1 (echo FAIL lsass_open & exit /b 1)
echo LSASS_OPEN_BUILT
