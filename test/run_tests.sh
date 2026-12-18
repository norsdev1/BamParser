#!/bin/sh
# BamParser motor testleri (Linux):
#  1) motor bellek hatası yakalayıcısıyla (ASan/UBSan) derlenir
#  2) derlenmiş örnek exe'ler + her kural için yapay örnekler + rastgele bozulmuş exe'ler üretilir
#  3) varsa referans YARA (4.6) ile sonuçlar birebir karşılaştırılır; fark varsa hata verir
# Gerekenler: g++, x86_64-w64-mingw32-g++, python3; karşılaştırma için YARA=/yol/yara (isteğe bağlı)
set -e
cd "$(dirname "$0")"
T=${TMPDIR:-/tmp}/qbam_tests
rm -rf "$T"; mkdir -p "$T/fx"
g++ -O2 -std=c++17 -Wall -Wextra -o "$T/detect" detect_cli.cpp
g++ -O1 -g -std=c++17 -fsanitize=address,undefined -fno-sanitize-recover=all -o "$T/detect_asan" detect_cli.cpp
CXX=x86_64-w64-mingw32-g++
for f in fx_clean fx_clicker fx_clicker_imports fx_clicker_imports2 fx_injector; do $CXX -O1 -static $f.cpp -o "$T/fx/$f.exe"; done
$CXX -O1 -static fx_injector_nt.cpp -lntdll -o "$T/fx/fx_injector_nt.exe"
$CXX -O1 -shared -static fx_exports_wpm.cpp -o "$T/fx/fx_exports_wpm.dll"
BASE32=${BASE32:-$T/fx/fx_exports_wpm.dll}   # 32-bit taban yoksa 64-bit dll kullanılır
python3 gen_cases.py "$T/syn" "$T/fx/fx_clean.exe" "$BASE32" "$T/fx/fx_exports_wpm.dll" > /dev/null
for seed in 1234 99 2026; do SEED=$seed python3 fuzz_cases.py "$T/fz$seed" 1000 "$T"/fx/*.exe "$T"/fx/*.dll; done
find "$T/fx" "$T/syn" "$T"/fz* -type f | sort > "$T/list.txt"
echo "$(wc -l < "$T/list.txt") dosya taranıyor (bellek hatası kontrolüyle)..."
xargs -d '\n' -a "$T/list.txt" "$T/detect_asan" > "$T/ours.txt"
sort -o "$T/ours.txt" "$T/ours.txt"
echo "kendi motor: $(wc -l < "$T/ours.txt") eşleşme, bellek hatası yok"
if [ -n "$YARA" ]; then
  : > "$T/ref.txt"
  while IFS= read -r f; do "$YARA" -w reference_rules.yar "$f" >> "$T/ref.txt"; done < "$T/list.txt"
  sort -o "$T/ref.txt" "$T/ref.txt"
  if cmp -s "$T/ref.txt" "$T/ours.txt"; then echo "referans YARA ile birebir aynı ($(wc -l < "$T/ref.txt") eşleşme)"
  else echo "FARK VAR:"; diff "$T/ref.txt" "$T/ours.txt" | head -20; exit 1; fi
else
  echo "YARA verilmedi, referans karşılaştırması atlandı (YARA=/yol/yara ./run_tests.sh)"
fi
