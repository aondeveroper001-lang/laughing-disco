@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\test
cl /nologo /O2 cheat_hwbp.c /Fe:cheat_hwbp.exe
echo BUILD_EXIT=%ERRORLEVEL%
