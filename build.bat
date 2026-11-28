@echo off
setlocal
if not exist build mkdir build

set CXX=g++
set FREE=-std=c++17 -Oz -flto -fno-builtin -nostdlib -nodefaultlibs -s ^
    -ffunction-sections -fdata-sections -fno-exceptions -fno-rtti ^
    -fno-threadsafe-statics -fno-ident -fno-tree-loop-distribute-patterns ^
    -fno-asynchronous-unwind-tables -fno-unwind-tables ^
    -fno-inline-small-functions -fno-ipa-modref -fno-ipa-reference ^
    -fno-ipa-profile -fno-tree-dce -fno-tree-ccp -fno-jump-tables ^
    -fmerge-all-constants -fno-align-functions -fno-align-loops ^
    -Wl,--gc-sections -Wl,--build-id=none -Wl,--subsystem,console
set CFREE=-Oz -ffunction-sections -fdata-sections -fno-ident ^
    -fno-tree-loop-distribute-patterns -fmerge-all-constants ^
    -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-align-functions

%CXX% %FREE% -Wl,--image-base,0x180000000 -Wl,-e,mainCRTStartup ^
    -o build\payload.exe src\main.cpp -lgdi32 -luser32 -lkernel32 -lwinmm
if errorlevel 1 (echo BUILD FAILED: payload & exit /b 1)

%CXX% -x c %CFREE% -c -o build\minilzma.o src\minilzma.c
if errorlevel 1 (echo BUILD FAILED: minilzma & exit /b 1)
%CXX% -x c %CFREE% -c -o build\bra86.o src\lzma\Bra86.c
if errorlevel 1 (echo BUILD FAILED: bra86 & exit /b 1)

%CXX% %FREE% -c -o build\stub.o src\stub.cpp
if errorlevel 1 (echo BUILD FAILED: stub & exit /b 1)

%CXX% -fno-builtin -nostdlib -nodefaultlibs -s -Wl,--gc-sections -Wl,--build-id=none ^
    -Wl,--subsystem,console -Wl,--file-alignment,64 -Wl,--section-alignment,64 ^
    -Wl,-e,stubMain -o build\stub.exe build\stub.o build\minilzma.o build\bra86.o -lkernel32
if errorlevel 1 (echo BUILD FAILED: stub link & exit /b 1)

if not exist build\pack.exe (
    call build_pack.bat
    if errorlevel 1 (echo BUILD FAILED: packer & exit /b 1)
)

build\pack.exe build\stub.exe build\payload.exe minchi.exe
if errorlevel 1 (echo BUILD FAILED: pack & exit /b 1)

for %%F in (minchi.exe) do echo built minchi.exe - %%~zF bytes
