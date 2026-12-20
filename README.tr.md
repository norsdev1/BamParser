# BamParser

[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F69%20clean-brightgreen?logo=virustotal&logoColor=white)](https://www.virustotal.com/gui/file/3e71b522965a947de4ea24ff9dc71a278f0ea4b5e394d21551a8aed82ef8559b)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)](#)
[![Language](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white)](#)

🇬🇧 [English](README.md) · 🇹🇷 Türkçe

Manuel SS (screenshare) ve Windows adli bilişimi için **BAM (Background Activity Moderator)** okuyucu.
FiveM dahil her oyunun SS kontrolünde ya da bir PC'de son çalışan programları incelemek için kullanılır.
Windows'un `bam` kaydından son çalışan programları okur, imzasını kontrol eder ve şüpheli olanları işaretler.

Tek `.exe`, yönetici olarak açılır, arayüz İngilizce. **Dış kütüphane / başkasının lisansı yok:**
arayüz, yazı ve simgeler Windows'un kendi parçalarıyla (Direct2D, DirectWrite, WIC) çizilir,
tespit motoru tamamen kendi kodumuz (`detect.h`).

> Ekran görüntüsünü buraya ekle: `docs/screenshot.png`

## Özellikler

- **BAM listesi:** çalışan her exe için dosya simgesi, son çalışma zamanı, yol, kullanıcı
- **İmza:** Signed / Unsigned / Invalid / Deleted — katalog imzalı sistem dosyaları da tanınır
- **Entropy:** dosyanın 0–8 arası rastgelelik değeri; 7.80 üstünde YARA sütununda `High entropy`
- **YARA sütunu:** 39 tespit kuralı (clicker, injector, packer, cleaner, spoofer, loader, DMA, token çalma…)
- **Kırmızı satır:** imzasız / geçersiz imza / silinmiş / kurala takılan dosyalar aynı kırmızıyla
- **BAM Check penceresi:** BAM temizlenmiş mi ve `bam` servisi çalışıyor mu kontrol eder
- **Filtreler + arama:** Unsigned, Deleted, Since logon, YARA; sütun başlığına basınca sıralar, tekrar basınca ters çevirir
- **Sağ tık:** Copy name / Copy path — **Klavye:** oklar, Page Up/Down, Home/End, Ctrl+F, Ctrl+C, F5, Esc
- **Kasmaz:** sadece bir şey değişince çizer, tarama arka planda düşük öncelikle çalışır

## BAM nedir, nasıl çalışır

Windows, arka plandaki uygulamaları kısmak için her programın **son çalışma zamanını**
`HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` altında tutar.
Her kaydın adı `\Device\HarddiskVolumeX\...` yolu, verisinin ilk 8 baytı ise FILETIME (UTC) zamandır.
Program bu kayıtları okur, cihaz yolunu sürücü harfine çevirir (`QueryDosDevice`), imzayı
`WinVerifyTrust` + katalog ile doğrular ve dosyayı kurallardan geçirir.

## BAM Check

Üst çubuktaki **BAM Check** butonu ayrı bir pencere açar, iki kontrol yapar:

- **BAM cleaning check** — kayıtların sayısına ve zaman dağılımına bakar. Boş, çok az ya da hepsi
  oturumdan sonraya sıkışmış kayıt → `BAM likely cleaned` (kırmızı). Detayda ham sayıları gösterir.
  (İpucu, kesin kanıt değil — yeni format atılmış PC'de de tetiklenebilir.)
- **BAM service status** — `bam` servisini SCM'den sorgular. Durdurulmuş / yok → kırmızı.

## Tespit kuralları

Kurallar `detect.h` içindeki kendi motorumuzda. Çoğu dosyadaki metinlere, bir kısmı
PE import/section/entropy davranışına bakar. Her desen derleme sırasında `QS()` ile şifrelenir,
böylece **programın kendisi kendi kurallarına takılmaz**.

`unsigned_only` işaretli kurallar geçerli imzalı dosyalarda gösterilmez (oyunlar ve overlay'ler
çok yanlış alarm verdiği için).

## Kendi imzanı ekleme

Sahada yeni bir cheat/loader gördüysen eklemek kolay. **Her zaman iki yeri birlikte güncelle:**
motor (`detect.h`) ve referans (`test/reference_rules.yar`). Örnek: "`skyhack`" ve "`skyloader`"
metinlerini geçen dosyaları yakalayan bir kural ekleyelim.

**1. `detect.h` — desen dizisini tanımla** (sınıfın üye satırına):
```cpp
int ... , afr[4],
    refl[4], reclass[3], spft[6], mov[5], antiss[4],
    sky[2];              // <-- yeni: 2 metin
```

**2. `detect.h` — kurucuda (`Engine()`) desenleri ekle** (`m_.Build();` satırından önce):
```cpp
AddAll(sky, { QS("skyhack"), QS("skyloader") }, true, M::AW);
```
- `QS("...")` — metni şifreler, exe'de düz görünmez (self-detection olmaz)
- `true` — büyük/küçük harf duyarsız
- `M::AW` — hem ASCII hem UTF-16 (wide) arar

**3. `detect.h` — taramada kuralı tetikle** (`Scan` içinde, `return hits;` satırından önce):
```cpp
if (n < 50 * MB && Any(f, sky, 2)) add(QS("Cheat_Sky"), QS("Sky cheat"), true);
```
- `Any(f, sky, 2)` — bu 2 metinden biri bulunduysa
- `"Cheat_Sky"` — kural kimliği (testlerde kullanılır), `"Sky cheat"` — tabloda görünen ad
- son `true` — `unsigned_only`: imzalı dosyalarda gösterme (`false` yaparsan her dosyada çıkar)

**4. `test/reference_rules.yar` — aynısını YARA olarak ekle** (dosyanın sonuna):
```yara
rule Cheat_Sky {
    meta: name = "Sky cheat" unsigned_only = 1
    strings:
        $a = "skyhack" nocase ascii wide
        $b = "skyloader" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}
```

**5. Derle ve test et:**
```
./build.sh
YARA=/yol/yara ./test/run_tests.sh
```
Test, motorun YARA ile **birebir aynı** sonucu verdiğini doğrular. İki yeri farklı eklersen test
mismatch (fark) der; aynı eklersen geçer.

> İpucu: Çok kısa / genel kelime koyma (`esp`, `hack` gibi) — temiz programlara da takılır.
> Markanın ayırt edici tam adını kullan.

## Derleme (Linux / WSL)

```
sudo apt install g++-mingw-w64-x86-64-posix g++
./build.sh
```
`build.sh` derledikten sonra exe'yi kendi motoruyla tarar; exe kendi kurallarına takılırsa hata verir.

## Test

```
YARA=/yol/yara ./test/run_tests.sh
```
Derlenmiş örnek exe'ler, her kural için yapay örnekler ve rastgele bozulmuş exe'ler üretir;
motoru bellek hatası (ASan/UBSan) yakalayıcısıyla çalıştırır. `YARA` verilirse sonuçları
`test/reference_rules.yar` ile birebir karşılaştırır.

## Yapımcı

made by **Nors** — <https://github.com/norsdev1>

Projede başka bir kişinin ya da programın ismi/lisansı kullanılmaz; eski cheat tespit adları
(AutoHotkey, KeyAuth, Discord webhook vb.) sadece *tespit edilen şeyin* adıdır.
