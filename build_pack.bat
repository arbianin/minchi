@echo off
setlocal
set LZ=-x c -O2 -DZ7_ST -w
g++ %LZ% -c tools\lzma\LzmaEnc.c    -o build\lz_enc.o || exit /b 1
g++ %LZ% -c tools\lzma\LzFind.c     -o build\lz_find.o || exit /b 1
g++ %LZ% -c tools\lzma\LzFindOpt.c  -o build\lz_findopt.o || exit /b 1
g++ %LZ% -c tools\lzma\LzFindMt.c   -o build\lz_findmt.o || exit /b 1
g++ %LZ% -c tools\lzma\Threads.c    -o build\lz_threads.o || exit /b 1
g++ %LZ% -c tools\lzma\LzmaLib.c    -o build\lz_lib.o || exit /b 1
g++ %LZ% -c tools\lzma\LzmaDec.c    -o build\lz_dec.o || exit /b 1
g++ %LZ% -c tools\lzma\Bra86.c      -o build\lz_bra.o || exit /b 1
g++ %LZ% -c tools\lzma\Alloc.c      -o build\lz_alloc.o || exit /b 1
g++ %LZ% -c tools\lzma\CpuArch.c    -o build\lz_cpu.o || exit /b 1
g++ %LZ% -c src\minilzma.c -o build\minilzma.o || exit /b 1
g++ -std=c++17 -O2 -c -o build\pack_main.o tools\pack.cpp || exit /b 1
g++ -s -o build\pack.exe build\pack_main.o build\lz_enc.o build\lz_find.o build\lz_findopt.o build\lz_findmt.o build\lz_threads.o build\lz_lib.o build\lz_dec.o build\lz_bra.o build\minilzma.o build\lz_alloc.o build\lz_cpu.o || exit /b 1
