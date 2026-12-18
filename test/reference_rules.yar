// Referans kurallar: kendi motorumuzun (detect.h) YARA ile aynı sonucu verdiğini test etmek için. Programa gömülmez.
// Kategoriler: A clicker, B-C koruma, E script exe, F packed, G injector + oyuna özel kurallar.
// Yeni kural eklerken: önce detect.h, sonra buraya aynısını ekle ve test/run_tests.sh çalıştır.
// meta:
//   name          = tabloda görünen ad
//   unsigned_only = 1 ise geçerli imzalı dosyalarda gösterilmez (oyunlar ve overlay'ler çok yanlış alarm verir)

import "pe"
import "math"

private rule IsPE { condition: uint16(0) == 0x5A4D and pe.is_pe }
private rule IsDotNet { condition: IsPE and pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0 }

// ---------------- A: Clicker ----------------
rule Clicker_A {
    meta: name = "Generic A (clicker strings)" unsigned_only = 1
    strings:
        $a = /auto ?click/i ascii wide
        $b = "clicker" nocase ascii wide
        $c = "jitter click" nocase ascii wide
        $d = "butterfly click" nocase ascii wide
        $e = /m(in|ax)[ _]?cps/i ascii wide
        $f = "double_click" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Clicker_A2 {
    meta: name = "Generic A2 (clicker imports)"
    condition:
        IsPE and not IsDotNet and filesize < 10MB and
        (pe.imports(/user32\.dll/i, /^(SendInput|mouse_event)$/) > 0) and
        (pe.imports(/user32\.dll/i, /^(GetAsyncKeyState|SetWindowsHookEx[AW])$/) > 0) and
        pe.number_of_imported_functions < 150   // büyük normal programları ele
}

rule Clicker_A3 {
    meta: name = "Generic A3 (C# clicker)"
    strings:
        $m1 = "mouse_event" ascii
        $m2 = "SendInput" ascii
        $k1 = "GetAsyncKeyState" ascii
        $k2 = "SetWindowsHookEx" ascii
    condition: IsDotNet and filesize < 5MB and any of ($m*) and any of ($k*)
}

// ---------------- B: Native koruma / packer ----------------
rule Protector_B {
    meta: name = "Generic B (packer/protector)" unsigned_only = 1
    condition:
        IsPE and not IsDotNet and
        for any s in pe.sections : (
            s.name matches /^(UPX[0-9]|\.vmp[0-9]|\.themida|\.winlice|\.enigma[12]|\.mpress[12]|MPRESS[12]|\.aspack|\.adata|\.petite|\.nsp[0-2])$/i
        )
}

// ---------------- C/D: C# koruma (obfuscator) ----------------
rule Protector_CD {
    meta: name = "Generic C (C# obfuscator)"
    strings:
        $a = "ConfusedByAttribute" ascii
        $b = "ConfuserEx" ascii wide
        $c = "DotfuscatorAttribute" ascii
        $d = "BabelObfuscatorAttribute" ascii
        $e = "ObfuscatedByGoliath" ascii
        $f = "SmartAssembly.Attributes" ascii
        $g = "Eazfuscator" ascii wide
        $h = "Obfuscar" ascii
        $i = "CryptoObfuscator" ascii
        $j = "KoiVM" ascii wide
    condition: IsDotNet and any of them
}

// ---------------- E: Script dilinden paketlenmiş exe ----------------
rule Python_E {
    meta: name = "Generic E (python exe)" unsigned_only = 1
    strings:
        $mei = { 4D 45 49 0C 0B 0A 0B 0E }   // paketleyici arşiv imzası
        $a = "_MEIPASS" ascii wide
        $b = "PyInstaller" ascii
        $c = "NUITKA_ONEFILE_PARENT" ascii wide
        $d = "py2exe" ascii
    condition: IsPE and any of them
}

// ---------------- F: Packed ----------------
rule Packed_F {
    meta: name = "Generic F (high entropy)" unsigned_only = 1
    condition:
        IsPE and not IsDotNet and filesize < 150MB and
        for any s in pe.sections : (
            (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and s.raw_data_size > 0x2000 and
            math.entropy(s.raw_data_offset, s.raw_data_size) > 7.2
        )
}

private rule P_RWX {   // hem yazılabilir hem çalıştırılabilir bölüm
    condition: IsPE and for any s in pe.sections : (
        (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and (s.characteristics & pe.SECTION_MEM_WRITE) != 0)
}
private rule P_FewImports { condition: IsPE and not IsDotNet and pe.number_of_imported_functions < 10 }
private rule P_EmptyRaw {  // diskte boş, bellekte büyük çalıştırılabilir bölüm (sıkıştırılmış exe tarzı)
    condition: IsPE and for any s in pe.sections : (
        s.raw_data_size == 0 and s.virtual_size > 0x10000 and (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0)
}
private rule P_EntryOutside { // giriş noktası ilk bölümde değil
    condition: IsPE and pe.number_of_sections > 1 and not (
        pe.entry_point >= pe.sections[0].raw_data_offset and
        pe.entry_point < pe.sections[0].raw_data_offset + pe.sections[0].raw_data_size)
}

rule Packed_F3 {
    meta: name = "Generic F3 (heavily packed)" unsigned_only = 1
    condition: not IsDotNet and (3 of (P_RWX, P_FewImports, P_EmptyRaw, P_EntryOutside) or (Packed_F and P_FewImports))
}

rule Packed_F2 {
    meta: name = "Generic F2 (packed layout)" unsigned_only = 1
    condition: not IsDotNet and not Packed_F3 and 2 of (P_RWX, P_FewImports, P_EmptyRaw, P_EntryOutside)
}

// ---------------- G: Injector ----------------
rule Injector_G {
    meta: name = "Generic G (injector imports)" unsigned_only = 1
    condition:
        IsPE and
        pe.imports(/kernel32\.dll/i, /^OpenProcess$/) > 0 and
        pe.imports(/kernel32\.dll/i, /^VirtualAllocEx$/) > 0 and
        pe.imports(/kernel32\.dll/i, /^WriteProcessMemory$/) > 0 and
        (pe.imports(/kernel32\.dll/i, /^(CreateRemoteThread(Ex)?|QueueUserAPC|SetThreadContext)$/) > 0 or
         pe.imports(/ntdll\.dll/i, /^(NtCreateThreadEx|RtlCreateUserThread)$/) > 0)
}

rule Injector_G2 {
    meta: name = "Generic G2 (injector strings)" unsigned_only = 1
    strings:
        $va = "VirtualAllocEx" ascii wide
        $wp = "WriteProcessMemory" ascii wide
        $t1 = "CreateRemoteThread" ascii wide
        $t2 = "NtCreateThreadEx" ascii wide
        $t3 = "RtlCreateUserThread" ascii wide
        $t4 = "QueueUserAPC" ascii wide
        $ll = /LoadLibrary[AW]/ ascii wide
    condition: IsPE and not Injector_G and filesize < 30MB and not pe.exports("WriteProcessMemory") and $va and $wp and $ll and any of ($t*)
}

// ---------------- Oyuna özel ----------------
rule FiveM_Target {
    meta: name = "FiveM targeting" unsigned_only = 1
    strings:
        $p1 = /FiveM_(b[0-9]{4}_)?GTAProcess\.exe/i ascii wide
        $p2 = /citizen-scripting-lua(54)?\.dll/i ascii wide
        $p3 = "adhesive.dll" nocase ascii wide
        $api1 = "OpenProcess" ascii wide
        $api2 = "ReadProcessMemory" ascii wide
        $api3 = "WriteProcessMemory" ascii wide
        $api4 = "CreateToolhelp32Snapshot" ascii wide
        $api5 = "Module32First" ascii wide
    condition: IsPE and filesize < 50MB and any of ($p*) and 2 of ($api*)
}

rule Cheat_S {
    meta: name = "Specific (cheat strings)"
    strings:
        $a = "aimbot" nocase ascii wide
        $b = "triggerbot" nocase ascii wide
        $c = /silent ?aim/i ascii wide
        $d = "wallhack" nocase ascii wide
        $e = "lua executor" nocase ascii wide
        $f = /mod ?menu/i ascii wide
        $g = /hwid ?spoof/i ascii wide
        $h = /\besp ?(box|line|skeleton|bone)/i ascii wide
        $i = "eulen" nocase ascii wide fullword
        $j = "redengine" nocase ascii wide
    condition: IsPE and filesize < 100MB and any of them
}

rule Cleaner_S {
    meta: name = "Cleaner (trace wiper)" unsigned_only = 1
    strings:
        $c1 = "deletejournal" nocase ascii wide
        $c2 = /wevtutil(\.exe)? +cl /i ascii wide
        $c3 = "Clear-EventLog" nocase ascii wide
        $c4 = "String Cleaner" nocase ascii wide
        $c5 = /\\Prefetch\\?\*?\.pf/i ascii wide
        $c6 = /del(ete)? .{0,60}\\Prefetch/i ascii wide
        $c7 = /Remove-Item .{0,60}Prefetch/i ascii wide
        $c8 = /reg(\.exe)? +delete .{0,80}(bam|UserAssist|MuiCache|AppCompatCache|ShimCache)/i ascii wide
        $c9 = "vssadmin delete shadows" nocase ascii wide
        $c10 = "ClearRecentDocs" ascii wide
        $bam = /\\bam\\(State\\)?UserSettings/i ascii wide
        $rd1 = /RegDelete(Value|Key)/ ascii wide
        $rd2 = /reg(\.exe)? +delete/i ascii wide
    condition: IsPE and (any of ($c*) or ($bam and any of ($rd*)))
}

// ---------------- Ek kurallar ----------------
rule Script_AHK {
    meta: name = "AutoHotkey (macro)"
    strings:
        $a = ">AUTOHOTKEY SCRIPT<" ascii wide
        $b = "AutoHotkey" ascii wide
        $c = "#MaxHotkeysPerInterval" nocase ascii wide
    condition: IsPE and ($a or ($b and $c))
}

rule Script_AutoIt {
    meta: name = "AutoIt (compiled script)" unsigned_only = 1
    strings:
        $a = "AU3!EA06" ascii
        $b = ">>>AUTOIT SCRIPT<<<" ascii wide
        $c = "This is a third-party compiled AutoIt script." ascii wide
    condition: IsPE and any of them
}

rule Driver_Mapper {
    meta: name = "Driver mapper (kernel)"
    strings:
        $a = "kdmapper" nocase ascii wide
        $b = "iqvw64e.sys" nocase ascii wide
        $c = "\\\\.\\Nal" ascii wide
        $d = "RTCore64" nocase ascii wide
        $e = "gdrv.sys" nocase ascii wide
        $f = "capcom.sys" nocase ascii wide
        $g = "MmMapIoSpace" ascii wide
        $h = "NtLoadDriver" ascii wide
        $i = "mhyprot2.sys" nocase ascii wide
        $j = "dbutil_2_3.sys" nocase ascii wide
    condition: IsPE and filesize < 30MB and (any of ($a, $b, $c) or (any of ($d, $e, $f, $i, $j) and any of ($g, $h)))
}

rule Loader_Auth {
    meta: name = "Loader (KeyAuth)"
    strings:
        $a = "keyauth.win" nocase ascii wide
        $b = "KeyAuthApp" ascii wide
        $c = "keyauth.cc" nocase ascii wide
        $d = /KeyAuth(\.| )api/i ascii wide
    condition: IsPE and any of them
}

rule FiveM_LuaMenu {
    meta: name = "FiveM Lua menu" unsigned_only = 1
    strings:
        $a = "TriggerServerEvent" ascii wide
        $b = "Citizen.CreateThread" ascii wide
        $c = "GetPlayerPed" ascii wide
        $d = "SetEntityCoords" ascii wide
        $e = "NetworkResurrectLocalPlayer" ascii wide
        $f = "GiveWeaponToPed" ascii wide
        $g = "SetEntityInvincible" ascii wide
    condition: IsPE and filesize < 80MB and 3 of them
}

rule Overlay_ESP {
    meta: name = "External overlay (ESP)" unsigned_only = 1
    strings:
        $ui1 = "Dear ImGui" ascii
        $ui2 = "imgui.ini" ascii wide
        $ui3 = "WS_EX_TRANSPARENT" ascii wide
        $rpm = "ReadProcessMemory" ascii wide
        $g1 = /FiveM_(b[0-9]{4}_)?GTAProcess/i ascii wide
        $g2 = "GTA5.exe" nocase ascii wide
        $g3 = "grcWindow" ascii wide
    condition: IsPE and filesize < 50MB and any of ($ui*) and $rpm and any of ($g*)
}

rule Injector_G3 {
    meta: name = "Generic G3 (hollowing / manual map)" unsigned_only = 1
    strings:
        $u = /(Nt|Zw)UnmapViewOfSection/ ascii wide
        $c = "SetThreadContext" ascii wide
        $r = "ResumeThread" ascii wide
        $w = "WriteProcessMemory" ascii wide
        $m1 = "ManualMap" nocase ascii wide
        $m2 = "manual map" nocase ascii wide
        $m3 = "LdrLoadDll" ascii wide
    condition: IsPE and filesize < 30MB and not pe.exports("WriteProcessMemory") and (($u and $c and $r and $w) or (any of ($m1, $m2) and $w) or ($m3 and $w and $c))
}

rule Spoofer_S {
    meta: name = "Spoofer"
    strings:
        $s = /spoof/i ascii wide
        $h1 = "SMBIOS" ascii wide
        $h2 = "Win32_BaseBoard" ascii wide
        $h3 = "MachineGuid" ascii wide
        $h4 = "VolumeSerialNumber" ascii wide
        $h5 = "NetworkAddress" ascii wide
        $h6 = "Win32_DiskDrive" ascii wide
    condition: IsPE and filesize < 50MB and $s and 2 of ($h*)
}

rule Webhook_S {
    meta: name = "Discord webhook" unsigned_only = 1
    strings:
        $a = /discord(app)?\.com\/api\/webhooks\// ascii wide
    condition: IsPE and $a
}

// ---------------- Yeni kurallar ----------------
rule Tool_CheatEngine {
    meta: name = "Cheat Engine"
    strings:
        $a = "Cheat Engine" ascii wide
        $b = /dbk(32|64)/ nocase ascii wide
        $c = "DBKKernel" ascii wide
    condition: IsPE and $a and ($b or $c)
}

rule Overlay_StreamProof {
    meta: name = "Stream-proof overlay" unsigned_only = 1
    strings:
        $s = "SetWindowDisplayAffinity" ascii wide
        $l1 = "SetLayeredWindowAttributes" ascii wide
        $l2 = "UpdateLayeredWindow" ascii wide
    condition: IsPE and filesize < 50MB and (pe.characteristics & pe.DLL) == 0 and $s and any of ($l*)
}

rule SelfDelete {
    meta: name = "Self-delete" unsigned_only = 1
    strings:
        $p = /ping(\.exe)? +127\.0\.0\.1 .{0,40}del /i ascii wide
        $c = /choice +\/c +y +\/n +\/d +y +\/t/i ascii wide
        $d = /cmd(\.exe)? +\/c +del /i ascii wide
    condition: IsPE and filesize < 30MB and any of them
}

rule Recoil_Macro {
    meta: name = "Recoil macro" unsigned_only = 1
    strings:
        $a = /(no|anti)[ _\-]?recoil/i ascii wide
        $b = "recoil control" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Token_Stealer {
    meta: name = "Token stealer" unsigned_only = 1
    strings:
        $l = "Local Storage\\leveldb" nocase ascii wide
        $k = "dQw4w9WgXcQ:" ascii wide
        $d = "\\discord\\" nocase ascii wide
        $c = "\\User Data\\Default\\Login Data" nocase ascii wide
    condition: IsPE and filesize < 50MB and (($l and ($k or $d)) or ($c and $d))
}

rule Embedded_Driver {
    meta: name = "Embedded driver" unsigned_only = 1
    strings:
        $dos = "This program cannot be run in DOS mode" ascii
        $nt = "ntoskrnl.exe" nocase ascii
    condition: IsPE and filesize < 30MB and #dos >= 2 and $nt
}

// ---------------- Yeni: loader / injector araçları / DMA / Defender / anti-forensic ----------------
rule Loader_AuthGG {
    meta: name = "Loader (auth.gg)" unsigned_only = 1
    strings:
        $a = "auth.gg" nocase ascii wide
        $b = "authgg" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Injector_Tool {
    meta: name = "Injector (tool)" unsigned_only = 1
    strings:
        $a = "extreme injector" nocase ascii wide
        $b = "xenos injector" nocase ascii wide
        $c = "winject" nocase ascii wide
        $d = "gh injector" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule DMA_Cheat {
    meta: name = "DMA cheat (hardware)" unsigned_only = 1
    strings:
        $a = "pcileech" nocase ascii wide
        $b = "leechcore" nocase ascii wide
        $c = "memprocfs" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule AVKiller_S {
    meta: name = "Defender killer" unsigned_only = 1
    strings:
        $a = "defender control" nocase ascii wide
        $b = "defendercontrol" nocase ascii wide
        $c = "nsudo" nocase ascii wide
        $d = "disable-windowsdefender" nocase ascii wide
        $e = "set-mppreference -disablerealtimemonitoring" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule AntiForensic_S {
    meta: name = "Anti-forensic (timestamp)" unsigned_only = 1
    strings:
        $a = "timestomp" nocase ascii wide
        $b = "setmace" nocase ascii wide
        $c = "$usnjrnl" nocase ascii wide
        $d = "fsutil usn deletejournal" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

// ---------------- Yeni 2. parti ----------------
rule Injector_Reflective {
    meta: name = "Reflective DLL inject" unsigned_only = 1
    strings:
        $a = "reflectiveloader" nocase ascii wide
        $b = "reflective loader" nocase ascii wide
        $c = "reflective dll" nocase ascii wide
        $d = "reflectivedll" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Tool_ReClass {
    meta: name = "ReClass (memory tool)" unsigned_only = 1
    strings:
        $a = "reclass.net" nocase ascii wide
        $b = "reclassex" nocase ascii wide
        $c = "reclass64" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Spoofer_Terms {
    meta: name = "HWID spoofer" unsigned_only = 1
    strings:
        $a = "hwid changer" nocase ascii wide
        $b = "hwid reset" nocase ascii wide
        $c = "serial spoofer" nocase ascii wide
        $d = "disk spoofer" nocase ascii wide
        $e = "mac changer" nocase ascii wide
        $f = "smbios spoof" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule Cheat_Movement {
    meta: name = "Movement cheat (bhop)" unsigned_only = 1
    strings:
        $a = "bunnyhop" nocase ascii wide
        $b = "bunny hop" nocase ascii wide
        $c = "auto bhop" nocase ascii wide
        $d = "autobhop" nocase ascii wide
        $e = "bhop script" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}

rule AntiSS_S {
    meta: name = "Process/window hider" unsigned_only = 1
    strings:
        $a = "hidetoolz" nocase ascii wide
        $b = "process hider" nocase ascii wide
        $c = "window hider" nocase ascii wide
        $d = "screenshare bypass" nocase ascii wide
    condition: IsPE and filesize < 50MB and any of them
}
