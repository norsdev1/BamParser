# BamParser

[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F69%20clean-brightgreen?logo=virustotal&logoColor=white)](https://www.virustotal.com/gui/file/3e71b522965a947de4ea24ff9dc71a278f0ea4b5e394d21551a8aed82ef8559b)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)](#)
[![Language](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white)](#)

🇬🇧 English · 🇹🇷 [Türkçe](README.tr.md)

A **BAM (Background Activity Moderator)** reader for manual screenshare (SS) checks and Windows forensics.
Use it for screenshare checks in any game (FiveM included) or to review what recently ran on a PC.
It reads the last-run programs from the Windows `bam` registry, verifies their signatures, and flags the suspicious ones.

Single `.exe`, runs as administrator, English UI. **No external libraries or third-party licenses:**
the interface, text and icons are drawn with Windows' own components (Direct2D, DirectWrite, WIC),
and the detection engine is entirely our own code (`detect.h`).

> Add a screenshot here: `docs/screenshot.png`

## Features

- **BAM list:** file icon, last-run time, path and user for every executed program
- **Signature:** Signed / Unsigned / Invalid / Deleted — catalog-signed system files are recognized too
- **Entropy:** the file's 0–8 randomness value; above 7.80 the YARA column shows `High entropy`
- **YARA column:** 39 detection rules (clicker, injector, packer, cleaner, spoofer, loader, DMA, token stealer…)
- **Red rows:** unsigned / invalid-signature / deleted / rule-matched files all share the same red
- **BAM Check window:** checks whether BAM has been cleaned and whether the `bam` service is running
- **Filters + search:** Unsigned, Deleted, Since logon, YARA; click a column header to sort, click again to reverse
- **Right-click:** Copy name / Copy path — **Keyboard:** arrows, Page Up/Down, Home/End, Ctrl+F, Ctrl+C, F5, Esc
- **No lag:** redraws only when something changes; scanning runs in the background at low priority

## What BAM is and how it works

To throttle background apps, Windows stores the **last-run time** of every program under
`HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>`.
Each value's name is a `\Device\HarddiskVolumeX\...` path, and the first 8 bytes of its data are a FILETIME (UTC).
BamParser reads these records, converts the device path to a drive letter (`QueryDosDevice`),
verifies the signature (`WinVerifyTrust` + catalog), and runs the file through the detection rules.

## BAM Check

The **BAM Check** button in the top bar opens a separate window with two checks:

- **BAM cleaning check** — looks at the number of records and their time distribution. Empty, very few, or all
  records clustered after logon → `BAM likely cleaned` (red). The detail pane shows the raw numbers.
  (A hint, not proof — it can also trigger on a freshly reinstalled PC.)
- **BAM service status** — queries the `bam` service via the SCM. Stopped / missing → red.

## Detection rules

The rules live in our own engine in `detect.h`. Most look at strings in the file; some look at
PE import/section/entropy behavior. Every pattern is encrypted at compile time with `QS()`,
so **the program never matches its own rules**.

Rules marked `unsigned_only` are not shown for validly signed files (games and overlays
produce too many false positives otherwise).

## Adding your own signature

If you spot a new cheat/loader in the field, adding it is easy. **Always update both places:**
the engine (`detect.h`) and the reference (`test/reference_rules.yar`). Example: let's add a rule that
catches files containing the strings "`skyhack`" and "`skyloader`".

**1. `detect.h` — declare the pattern array** (in the class member line):
```cpp
int ... , afr[4],
    refl[4], reclass[3], spft[6], mov[5], antiss[4],
    sky[2];              // <-- new: 2 strings
```

**2. `detect.h` — add the patterns in the constructor (`Engine()`)** (before `m_.Build();`):
```cpp
AddAll(sky, { QS("skyhack"), QS("skyloader") }, true, M::AW);
```
- `QS("...")` — encrypts the string so it never appears in plain text in the exe (no self-detection)
- `true` — case-insensitive
- `M::AW` — searches both ASCII and UTF-16 (wide)

**3. `detect.h` — fire the rule in the scan** (inside `Scan`, before `return hits;`):
```cpp
if (n < 50 * MB && Any(f, sky, 2)) add(QS("Cheat_Sky"), QS("Sky cheat"), true);
```
- `Any(f, sky, 2)` — if one of these 2 strings was found
- `"Cheat_Sky"` — the rule id (used in tests), `"Sky cheat"` — the name shown in the table
- the trailing `true` — `unsigned_only`: don't show for signed files (`false` = show for every file)

**4. `test/reference_rules.yar` — add the same thing as YARA** (at the end of the file):
```yara
rule Cheat_Sky {
    meta: name = "Sky cheat" unsigned_only = 1
    strings:
        $a = "skyhack" nocase ascii wide
        $b = "skyloader" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}
```

**5. Build and test:**
```
./build.sh
YARA=/path/to/yara ./test/run_tests.sh
```
The test verifies the engine produces **exactly the same** result as YARA. If you add the two places
differently the test reports a mismatch; add them the same way and it passes.

> Tip: don't use very short/generic words (`esp`, `hack`) — they hit clean programs too.
> Use the brand's distinctive full name.

## Build (Linux / WSL)

```
sudo apt install g++-mingw-w64-x86-64-posix g++
./build.sh
```
After compiling, `build.sh` scans the exe with its own engine and fails if the exe matches its own rules.

## Test

```
YARA=/path/to/yara ./test/run_tests.sh
```
It builds sample exes, generates synthetic cases for every rule plus randomly corrupted exes, and runs
the engine under a memory-error checker (ASan/UBSan). If `YARA` is set, it compares the results
against `test/reference_rules.yar` exactly.

## Author

made by **Nors** — <https://github.com/norsdev1>

No other person's or program's name/license is used in this project; the old cheat detection names
(AutoHotkey, KeyAuth, Discord webhook, etc.) are only the names of *what is being detected*.
