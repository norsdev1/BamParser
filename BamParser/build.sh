#!/bin/sh
# Linux'ta çapraz derleyiciyle exe derler. Dış kütüphane yok: sadece Windows'un kendi parçaları.
set -e
CXX=${CXX:-x86_64-w64-mingw32-g++}
WINDRES=${WINDRES:-x86_64-w64-mingw32-windres}
$WINDRES res.rc -O coff -o res.o
$CXX -O2 -std=c++17 -municode -mwindows -static -s -D_WIN32_WINNT=0x0A00 -DUNICODE main.cpp res.o \
  -ld2d1 -ldwrite -lwindowscodecs -lcomctl32 -lole32 -luuid -lshell32 -ldwmapi -lwintrust -lcrypt32 -lsecur32 -ladvapi32 -lgdi32 -o BamParser.exe
rm -f res.o
# Kendi exe'miz kendi kurallarına takılmamalı (desenler exe'de şifreli durmalı)
g++ -O2 -std=c++17 -o /tmp/qbam_detect test/detect_cli.cpp
hits=$(/tmp/qbam_detect BamParser.exe)
[ -z "$hits" ] || { echo "HATA: BamParser.exe kendi kurallarına takılıyor: $hits"; exit 1; }
echo "BamParser.exe hazır"
