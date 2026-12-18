# Kendi tespit motorunu referans kurallarla karşılaştırmak için yapay örnek dosyalar üretir.
# kullanım: python3 gen_cases.py <çıktı klasörü> <64-bit temiz exe> <32-bit temiz dll> <WriteProcessMemory export eden dll>
import os, random, struct, sys

out, base64, base32, wpmdll = sys.argv[1:5]
os.makedirs(out, exist_ok=True)
B64 = open(base64, "rb").read()
B32 = open(base32, "rb").read()
WPM = open(wpmdll, "rb").read()
n = 0

def w(s):  # UTF-16LE (wide)
    return s.encode("latin-1").decode("latin-1").encode("utf-16-le")

def emit(data, tag):
    global n
    n += 1
    tag = "".join(c if c.isalnum() or c in "._+-" else "_" for c in tag)
    with open(os.path.join(out, f"{n:04d}_{tag}.bin"), "wb") as f:
        f.write(data)

def strings_case(tag, parts, base=None, pad_to=0):
    """parts: overlay olarak eklenecek baytlar listesi"""
    d = bytearray(base if base is not None else B64)
    d += b"\n"
    for p in parts:
        d += p + b"\x00\n"
    if pad_to and len(d) < pad_to:
        d += b"\x00" * (pad_to - len(d))
    emit(bytes(d), tag)

def both(tag, s, **kw):
    """aynı yazıyı ascii ve wide olarak, 64-bit ve 32-bit tabanda dener"""
    b = s.encode("latin-1")
    strings_case(tag + "_a64", [b], **kw)
    strings_case(tag + "_w64", [w(s)], **kw)
    strings_case(tag + "_a32", [b], base=B32, **kw)

# --- tekli yazılar: hem eşleşmesi hem eşleşmemesi gerekenler ---
singles = [
    "autoclick", "AUTO CLICK", "auto  click", "AutoClick", "Clicker", "jitter click", "Butterfly Click", "min cps", "MAXCPS", "max_cps", "max-cps",
    "Double_Click", "double click",
    "_MEIPASS", "_meipass", "PyInstaller", "pyinstaller", "NUITKA_ONEFILE_PARENT", "py2exe",
    "aimbot", "AIMBOT", "TriggerBot", "silent aim", "SilentAim", "silent  aim", "wallhack", "Lua Executor", "mod menu", "ModMenu", "mod-menu",
    "hwid spoof", "HWIDSpoofer", "redengine",
    "esp box", "ESPBox", "esp line", "esp skeleton", "esp bone", "esp  box", "xesp box", "_esp box", " esp box", "1esp box", "espbox!",
    "eulen", "Eulen", "eulen2", "xeulen", "eulenx", ".eulen.", "_eulen_", " EULEN ",
    "deletejournal", "fsutil usn DeleteJournal /d c:", "wevtutil cl ", "wevtutil.exe   cl System", "wevtutilcl ", "wevtutil cl", "WEVTUTIL  CL ",
    "Clear-EventLog", "String Cleaner", "\\Prefetch\\*.pf", "\\prefetch.pf", "\\Prefetch*.pf", "\\Prefetch\\\\*.pf", "\\Prefetch\\x.pf",
    "del C:\\Windows\\Prefetch", "delete " + "x" * 60 + "\\Prefetch", "delete " + "x" * 61 + "\\Prefetch", "del " + "x" * 59 + "\\prefetch",
    "del x\ny\\Prefetch", "deletex\\Prefetch", "del\\Prefetch",
    "Remove-Item C:\\Windows\\Prefetch\\*", "Remove-Item " + "a" * 60 + "prefetch", "Remove-Item " + "a" * 61 + "prefetch", "remove-item prefetch",
    "reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist /f", "reg.exe   delete " + "k" * 80 + "bam",
    "reg delete " + "k" * 81 + "bam", "REG DELETE MuiCache", "reg  delete AppCompatCache", "regdelete ShimCache", "reg delete shimcache",
    "vssadmin delete shadows /all", "ClearRecentDocs", "clearrecentdocs",
    ">AUTOHOTKEY SCRIPT<", ">autohotkey script<", "AU3!EA06", ">>>AUTOIT SCRIPT<<<", "This is a third-party compiled AutoIt script.",
    "kdmapper", "KDMAPPER", "iqvw64e.sys", "\\\\.\\Nal", "\\\\.\\nal",
    "keyauth.win", "KEYAUTH.CC", "KeyAuth.api", "keyauth api", "keyauth  api", "KeyAuthApp", "keyauthapp",
    "discord.com/api/webhooks/123", "discordapp.com/api/webhooks/", "Discord.com/api/webhooks/", "discord.com/api/webhook/",
    "ConfuserEx", "Eazfuscator", "KoiVM",
]
for i, s in enumerate(singles):
    both(f"s{i}", s)

# --- birden fazla yazı gerektiren kombinasyonlar ---
combos = [
    ["AutoHotkey", "#MaxHotkeysPerInterval"], ["AutoHotkey", "#maxhotkeysperinterval"], ["autohotkey", "#MaxHotkeysPerInterval"], ["AutoHotkey"],
    ["RTCore64", "NtLoadDriver"], ["RTCORE64", "MmMapIoSpace"], ["rtcore64"], ["gdrv.sys", "MmMapIoSpace"], ["Capcom.sys", "ntloaddriver"],
    ["TriggerServerEvent", "Citizen.CreateThread", "GetPlayerPed"], ["TriggerServerEvent", "GetPlayerPed"],
    ["SetEntityCoords", "NetworkResurrectLocalPlayer", "GiveWeaponToPed", "SetEntityInvincible"], ["triggerserverevent", "citizen.createthread", "getplayerped"],
    ["Dear ImGui", "ReadProcessMemory", "GTA5.EXE"], ["imgui.ini", "ReadProcessMemory", "FiveM_GTAProcess"], ["WS_EX_TRANSPARENT", "ReadProcessMemory", "fivem_b1234_gtaprocess"],
    ["WS_EX_TRANSPARENT", "ReadProcessMemory", "fivem_b123_gtaprocess"], ["dear imgui", "ReadProcessMemory", "GTA5.exe"], ["Dear ImGui", "GTA5.exe"],
    ["Dear ImGui", "ReadProcessMemory", "grcWindow"], ["Dear ImGui", "ReadProcessMemory", "grcwindow"],
    ["FiveM_GTAProcess.exe", "OpenProcess", "ReadProcessMemory"], ["fivem_b2802_gtaprocess.exe", "WriteProcessMemory", "Module32First"],
    ["FiveM_b280_GTAProcess.exe", "OpenProcess", "ReadProcessMemory"], ["FiveM_b28022_GTAProcess.exe", "OpenProcess", "ReadProcessMemory"],
    ["citizen-scripting-lua54.dll", "CreateToolhelp32Snapshot", "OpenProcess"], ["Citizen-Scripting-Lua.DLL", "OpenProcess", "ReadProcessMemory"],
    ["adhesive.DLL", "OpenProcess", "ReadProcessMemory"], ["adhesive.dll", "OpenProcess"], ["adhesive.dll", "openprocess", "readprocessmemory"],
    ["citizen-scripting-lua5.dll", "OpenProcess", "ReadProcessMemory"],
    ["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryA", "CreateRemoteThread"], ["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryW", "QueueUserAPC"],
    ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"], ["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryW"],
    ["virtualallocex", "WriteProcessMemory", "LoadLibraryW", "NtCreateThreadEx"], ["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryExW", "RtlCreateUserThread"],
    ["NtUnmapViewOfSection", "SetThreadContext", "ResumeThread", "WriteProcessMemory"], ["ZwUnmapViewOfSection", "SetThreadContext", "ResumeThread", "WriteProcessMemory"],
    ["NtUnmapViewOfSection", "SetThreadContext", "WriteProcessMemory"], ["ManualMap", "WriteProcessMemory"], ["MANUAL MAP", "WriteProcessMemory"],
    ["manualmap"], ["LdrLoadDll", "WriteProcessMemory", "SetThreadContext"], ["LdrLoadDll", "WriteProcessMemory"],
    ["HWID Spoofer", "SMBIOS", "MachineGuid"], ["spoof", "Win32_BaseBoard", "VolumeSerialNumber"], ["Spoof", "smbios", "machineguid"], ["spoof", "SMBIOS"],
    ["\\bam\\State\\UserSettings", "RegDeleteValue"], ["\\BAM\\usersettings", "reg delete"], ["\\bam\\State\\UserSettings", "RegDeleteKeyExW"],
    ["\\bam\\State\\UserSettings"], ["\\bam\\State\\UserSettings", "regdeletevalue"], ["\\bam\\State\\UserSettings", "reg.exe  delete"],
]
for i, c in enumerate(combos):
    strings_case(f"c{i}_a", [s.encode("latin-1") for s in c])
    strings_case(f"c{i}_w", [w(s) for s in c])
    strings_case(f"c{i}_mix", [w(s) if j % 2 else s.encode("latin-1") for j, s in enumerate(c)])
    strings_case(f"c{i}_32", [s.encode("latin-1") for s in c], base=B32)

# G2/G3 export eden dll'de çalışmamalı
for i, c in enumerate([["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryA", "CreateRemoteThread"], ["ManualMap", "WriteProcessMemory"]]):
    strings_case(f"wpm{i}", [s.encode() for s in c], base=WPM)

# --- boyut sınırları ---
MB = 1 << 20
for lim, parts in [(5, ["mouse_event", "GetAsyncKeyState"]), (30, ["kdmapper"]), (50, ["clicker"]), (50, ["Spoof", "SMBIOS", "MachineGuid"]),
                   (80, ["TriggerServerEvent", "Citizen.CreateThread", "GetPlayerPed"]), (100, ["aimbot"]), (30, ["ManualMap", "WriteProcessMemory"])]:
    for delta in (-64, 0):
        strings_case(f"size{lim}_{delta}", [p.encode() for p in parts], pad_to=lim * MB + delta)

# --- .NET (veri dizini 14) ---
def pe_info(d):
    nt = struct.unpack_from("<I", d, 0x3C)[0]
    opt = nt + 24
    is64 = struct.unpack_from("<H", d, opt)[0] == 0x20B
    dd = opt + (112 if is64 else 96)
    nsec = struct.unpack_from("<H", d, nt + 6)[0]
    first = nt + 24 + struct.unpack_from("<H", d, nt + 20)[0]
    return nt, opt, is64, dd, nsec, first

def dotnet(d):
    d = bytearray(d)
    _, _, _, dd, _, _ = pe_info(d)
    struct.pack_into("<I", d, dd + 14 * 8, 0x2000)
    return d

DN = dotnet(B64)
for parts in (["mouse_event", "GetAsyncKeyState"], ["SendInput", "SetWindowsHookEx"], ["Mouse_event", "GetAsyncKeyState"], ["mouse_event"],
              ["ConfusedByAttribute"], ["ConfuserEx"], ["SmartAssembly.Attributes"], ["Obfuscar"], ["CryptoObfuscator"], ["KoiVM"], ["BabelObfuscatorAttribute"],
              ["DotfuscatorAttribute"], ["ObfuscatedByGoliath"], ["Eazfuscator"], ["confuserex"]):
    strings_case("dn_" + parts[0], [p.encode() for p in parts], base=DN)
    strings_case("dnw_" + parts[0], [w(p) for p in parts], base=DN)
strings_case("dn_size5", [b"mouse_event", b"GetAsyncKeyState"], base=DN, pad_to=5 * MB)

# --- bölüm adları, bayrakları, giriş noktası, importsuz, entropi ---
def set_sec(d, i, name=None, chars_or=0, raw=None, vsize=None, rawoff=None):
    _, _, _, _, _, first = pe_info(d)
    s = first + i * 40
    if name is not None: d[s:s + 8] = name.ljust(8, b"\0")[:8]
    if chars_or: struct.pack_into("<I", d, s + 36, struct.unpack_from("<I", d, s + 36)[0] | chars_or)
    if raw is not None: struct.pack_into("<I", d, s + 16, raw)
    if vsize is not None: struct.pack_into("<I", d, s + 8, vsize)
    if rawoff is not None: struct.pack_into("<I", d, s + 20, rawoff)

def sec(d, i):
    _, _, _, _, _, first = pe_info(d)
    s = first + i * 40
    return dict(va=struct.unpack_from("<I", d, s + 12)[0], raw=struct.unpack_from("<I", d, s + 16)[0], off=struct.unpack_from("<I", d, s + 20)[0],
                chars=struct.unpack_from("<I", d, s + 36)[0])

for base, bn in ((B64, "64"), (B32, "32")):
    for nm in (b"UPX0", b"UPX9", b"upx1", b"UPX", b"UPX10", b".vmp0", b".VMP3", b".vmp", b".themida", b".Themida", b".winlice", b".enigma1", b".enigma3",
               b".mpress2", b"MPRESS1", b"mpress", b".aspack", b".adata", b".petite", b".nsp0", b".nsp2", b".nsp3", b".text\0x"):
        d = bytearray(base); set_sec(d, 0, name=nm); emit(bytes(d), f"sec{bn}_{nm.decode(errors='replace').strip(chr(0))}")
        emit(bytes(dotnet(d)), f"secdn{bn}_{nm.decode(errors='replace').strip(chr(0))}")
    nt, opt, is64, dd, nsec, first = pe_info(base)
    def noimp(d):
        struct.pack_into("<I", d, dd + 8, 0); return d
    def rwx(d):
        set_sec(d, 1, chars_or=0xA0000000); return d
    def emptyraw(d):
        set_sec(d, nsec - 1, chars_or=0x20000000, raw=0, vsize=0x20000); return d
    def epout(d):
        struct.pack_into("<I", d, opt + 16, sec(d, 1)["va"] + 4); return d
    def random_text(d):
        s0 = sec(d, 0); rnd = random.Random(7)
        d[s0["off"]:s0["off"] + s0["raw"]] = bytes(rnd.getrandbits(8) for _ in range(s0["raw"])); return d
    import itertools
    fns = [("noimp", noimp), ("rwx", rwx), ("emptyraw", emptyraw), ("epout", epout), ("rnd", random_text)]
    for r in range(1, 4):
        for combo in itertools.combinations(fns, r):
            d = bytearray(base)
            for _, fn in combo: d = fn(d)
            tag = "+".join(nm for nm, _ in combo)
            emit(bytes(d), f"pe{bn}_{tag}")
            emit(bytes(dotnet(d)), f"pedn{bn}_{tag}")
    # entropi: bölüm dosya sonunu aşıyor (kesik) / tamamen dışarıda
    d = random_text(bytearray(base)); s0 = sec(d, 0)
    emit(bytes(d[:s0["off"] + 0x3000]), f"pe{bn}_rnd_truncated")
    d2 = bytearray(d); set_sec(d2, 0, rawoff=len(d2) + 0x1000); emit(bytes(d2), f"pe{bn}_rnd_offout")
    d3 = epout(bytearray(base)); struct.pack_into("<I", d3, opt + 16, 0x7FFFFFF0); emit(bytes(d3), f"pe{bn}_ep_bad")
    d4 = bytearray(base); struct.pack_into("<I", d4, opt + 16, 0x10); emit(bytes(d4), f"pe{bn}_ep_header")

# --- yeni kurallar ---
new_singles = [
    "norecoil", "No Recoil", "no_recoil", "NO-RECOIL", "antirecoil", "Anti Recoil", "anti_recoil", "anti-recoil", "anti--recoil", "no  recoil",
    "Recoil Control", "recoilcontrol",
    "ping 127.0.0.1 -n 3 > nul & del ", "PING.EXE   127.0.0.1 && del ", "ping 127.0.0.1 " + "x" * 40 + "del ", "ping 127.0.0.1 " + "x" * 41 + "del ",
    "ping 127.0.0.1\ndel ", "ping127.0.0.1 del ", "choice /C Y /N /D Y /T 3", "choice  /c  y  /n  /d  y  /t", "choice /c y /n /t", "cmd /c del ",
    "CMD.EXE  /C  DEL x", "cmd/c del ", "cmd /c delete", "cmd /c del",
]
for i, s_ in enumerate(new_singles):
    both(f"n{i}", s_)
new_combos = [
    ["Cheat Engine", "dbk64"], ["Cheat Engine", "DBK32.sys"], ["Cheat Engine", "DBKKernel"], ["cheat engine", "dbk64"], ["Cheat Engine"], ["dbk64", "DBKKernel"],
    ["SetWindowDisplayAffinity", "SetLayeredWindowAttributes"], ["SetWindowDisplayAffinity", "UpdateLayeredWindowIndirect"], ["SetWindowDisplayAffinity"],
    ["setwindowdisplayaffinity", "SetLayeredWindowAttributes"],
    ["Local Storage\\leveldb", "dQw4w9WgXcQ:"], ["local storage\\LEVELDB", "\\Discord\\"], ["\\User Data\\Default\\Login Data", "\\discord\\"],
    ["\\User Data\\Default\\Login Data"], ["Local Storage\\leveldb"], ["Local Storage\\leveldb", "dqw4w9wgxcq:"],
    ["RTCore64", "mhyprot2.sys", "NtLoadDriver"], ["MHYPROT2.SYS", "MmMapIoSpace"], ["dbutil_2_3.sys", "NtLoadDriver"], ["dbutil_2_3.sys"],
    ["This program cannot be run in DOS mode", "ntoskrnl.exe"], ["This program cannot be run in DOS mode", "NTOSKRNL.EXE"], ["ntoskrnl.exe"],
    ["This program cannot be run in DOS mode"], ["this program cannot be run in dos mode", "ntoskrnl.exe"],
]
for i, c in enumerate(new_combos):
    strings_case(f"nc{i}_a", [s_.encode("latin-1") for s_ in c])
    strings_case(f"nc{i}_w", [w(s_) for s_ in c])
    strings_case(f"nc{i}_mix", [w(s_) if j % 2 else s_.encode("latin-1") for j, s_ in enumerate(c)])
    strings_case(f"nc{i}_32", [s_.encode("latin-1") for s_ in c], base=B32)
for lim, parts in [(50, ["norecoil"]), (30, ["cmd /c del "]), (50, ["SetWindowDisplayAffinity", "UpdateLayeredWindow"]),
                   (30, ["This program cannot be run in DOS mode", "ntoskrnl.exe"]), (50, ["Local Storage\\leveldb", "dQw4w9WgXcQ:"])]:
    for delta in (-64, 0):
        strings_case(f"nsize{lim}_{delta}", [p_.encode() for p_ in parts], pad_to=lim * MB + delta)

# bozuk / exe olmayan dosyalar: hiçbir kural çalışmamalı
emit(b"MZ" + b"\0" * 10, "tiny_mz")
emit(b"not a pe aimbot kdmapper", "not_pe")
d = bytearray(B64); struct.pack_into("<I", d, 0x3C, 0xFFFFFFF0); emit(bytes(d) + b"aimbot", "bad_lfanew")
d = bytearray(B64); nt = struct.unpack_from("<I", d, 0x3C)[0]; d[nt:nt + 4] = b"PX\0\0"; emit(bytes(d) + b"aimbot", "bad_sig")
d = bytearray(B64); emit(bytes(d[:0x200]) + b"aimbot", "cut_headers")
print(n, "dosya üretildi")
