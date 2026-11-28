@echo off
setlocal
if not exist build mkdir build
g++ -std=c++17 -Oz -fno-builtin -nostdlib -nodefaultlibs -ffunction-sections -fdata-sections -fno-exceptions -fno-rtti -fno-threadsafe-statics -fmerge-all-constants -Wl,--gc-sections -Wl,-e,mainCRTStartup -o build\mock_test.exe tools\mock_test.cpp -lgdi32 -luser32 -lkernel32 -lwinmm || exit /b 1
build\mock_test.exe
echo exit=%ERRORLEVEL%
