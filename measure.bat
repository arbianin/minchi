@echo off
setlocal
set FREE=-std=c++17 -Oz -flto -fno-builtin -nostdlib -nodefaultlibs ^
    -ffunction-sections -fdata-sections -fno-exceptions -fno-rtti ^
    -fno-threadsafe-statics -fno-ident -fno-tree-loop-distribute-patterns ^
    -fno-asynchronous-unwind-tables -fno-unwind-tables ^
    -fno-inline-small-functions -fno-ipa-modref -fno-ipa-reference ^
    -fno-ipa-profile -fno-tree-dce -fno-tree-ccp -fno-jump-tables ^
    -fmerge-all-constants -fno-align-functions -fno-align-loops ^
    -Wl,--gc-sections -Wl,--build-id=none -Wl,--subsystem,console
g++ %FREE% -Wl,--image-base,0x180000000 -Wl,-e,mainCRTStartup -Wl,-Map=build\real.map -o build\sym.exe src\main.cpp -lgdi32 -luser32 -lkernel32 -lwinmm || exit /b 1
echo ok
