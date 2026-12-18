// BamParser - tarama mantığı (BAM okuma, imza, kurallar, entropi)
#pragma once
#include <windows.h>
#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>
#include <sddl.h>
#include <bcrypt.h>
#include <ntsecapi.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cwctype>
#include <cmath>

enum class Sig { Pending, Signed, Unsigned, Invalid, Deleted };

struct Entry {
    std::wstring path;          // C:\... (harfsiz bölümde \\?\GLOBALROOT\Device\...)
    std::string name, pathU8, user, signer;
    ULONGLONG t = 0;            // FILETIME (UTC)
    double entropy = -1;        // dosyanın entropisi (0-8), -1 = yok
    bool thisBoot = false;
    Sig sig = Sig::Pending;
    std::vector<std::string> flags;
};

inline std::string U8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}
inline std::string LowerA(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

// ---------------- BAM ----------------
using DevMap = std::vector<std::pair<std::wstring, std::wstring>>; // \Device\HarddiskVolume3 -> C:
inline DevMap GetDevMap() {
    DevMap m; wchar_t buf[MAX_PATH];
    for (wchar_t c = L'A'; c <= L'Z'; c++) {
        wchar_t d[3] = { c, L':', 0 };
        if (QueryDosDeviceW(d, buf, MAX_PATH)) m.push_back({ buf, d });
    }
    return m;
}
inline std::wstring ToDosPath(const std::wstring& dev, const DevMap& m) {
    for (auto& [k, v] : m)
        if (dev.size() > k.size() && _wcsnicmp(dev.c_str(), k.c_str(), k.size()) == 0 && dev[k.size()] == L'\\')
            return v + dev.substr(k.size());
    return L"\\\\?\\GLOBALROOT" + dev;   // harfsiz bölüm/VHD: dosya hâlâ açılabilsin, yanlışlıkla "Deleted" olmasın
}
inline std::string SidName(const wchar_t* sid) {
    PSID p; std::string r = U8(sid);
    if (ConvertStringSidToSidW(sid, &p)) {
        wchar_t n[256], d[256]; DWORD nn = 256, dn = 256; SID_NAME_USE u;
        if (LookupAccountSidW(nullptr, p, n, &nn, d, &dn, &u)) r = U8(n);
        LocalFree(p);
    }
    return r;
}

// Son etkileşimli kullanıcı girişinin zamanı; bulunamazsa açılış zamanı
inline ULONGLONG LastLogon(ULONGLONG boot) {
    ULONG n; PLUID ls; ULONGLONG best = 0;
    if (LsaEnumerateLogonSessions(&n, &ls) != 0) return boot;
    for (ULONG i = 0; i < n; i++) {
        PSECURITY_LOGON_SESSION_DATA d = nullptr;
        if (LsaGetLogonSessionData(&ls[i], &d) != 0 || !d) continue;
        std::wstring dom(d->LogonDomain.Buffer ? d->LogonDomain.Buffer : L"", d->LogonDomain.Length / 2);
        bool human = d->LogonType == Interactive || d->LogonType == RemoteInteractive || d->LogonType == CachedInteractive;
        if (human && dom != L"Window Manager" && dom != L"Font Driver Host") best = std::max(best, (ULONGLONG)d->LogonTime.QuadPart);
        LsaFreeReturnBuffer(d);
    }
    LsaFreeReturnBuffer(ls);
    return best ? best : boot;
}

// err: 0 = tamam, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND (BAM yok)
inline std::vector<Entry> ReadBam(LONG& err) {
    std::vector<Entry> out;
    const wchar_t* roots[] = { L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                               L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings" }; // eski Win10
    DevMap dm = GetDevMap();
    FILETIME now; GetSystemTimeAsFileTime(&now);
    ULONGLONG logon = LastLogon(((ULONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime) - GetTickCount64() * 10000ULL);
    err = ERROR_FILE_NOT_FOUND;
    for (auto root : roots) {
        HKEY h;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, root, 0, KEY_READ, &h);
        if (r != ERROR_SUCCESS) { if (r == ERROR_ACCESS_DENIED) err = r; continue; }
        err = 0;
        wchar_t sid[256];
        for (DWORD i = 0;; i++) {
            DWORD sl = 256;
            if (RegEnumKeyExW(h, i, sid, &sl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hs;
            if (RegOpenKeyExW(h, sid, 0, KEY_READ, &hs) != ERROR_SUCCESS) continue;
            std::string user = SidName(sid);
            static wchar_t name[32768]; BYTE data[1024];
            for (DWORD j = 0;; j++) {
                DWORD nl = 32768, dl = sizeof(data), type;
                LONG e = RegEnumValueW(hs, j, name, &nl, nullptr, &type, data, &dl);
                if (e == ERROR_MORE_DATA) continue;
                if (e != ERROR_SUCCESS) break;
                if (type != REG_BINARY || dl < 8 || _wcsnicmp(name, L"\\Device\\", 8) != 0) continue; // UWP / Version vb.
                Entry en;
                en.path = ToDosPath(name, dm);
                en.pathU8 = U8(en.path);
                size_t s = en.path.find_last_of(L'\\');
                en.name = U8(en.path.substr(s + 1));
                en.user = user;
                memcpy(&en.t, data, 8);
                en.thisBoot = en.t >= logon;
                out.push_back(std::move(en));
            }
            RegCloseKey(hs);
        }
        RegCloseKey(h);
        break; // yeni anahtar bulunduysa eskisine bakma (çift kayıt olmasın)
    }
    std::sort(out.begin(), out.end(), [](const Entry& a, const Entry& b) { return a.t > b.t; });
    return out;
}

// ---------------- BAM bypass kontrolleri (temizlenmi\u015f mi / servis durdu mu) ----------------
struct BamCheck { std::string name, result, detail; int status; };   // 0=ok(ye\u015fil) 1=k\u00f6t\u00fc(k\u0131rm\u0131z\u0131) 2=\u015f\u00fcpheli(amber)

inline std::string SvcStateName(DWORD s) {
    switch (s) {
    case SERVICE_RUNNING: return "Running";
    case SERVICE_STOPPED: return "Stopped";
    case SERVICE_START_PENDING: return "Start pending";
    case SERVICE_STOP_PENDING: return "Stop pending";
    case SERVICE_PAUSED: return "Paused";
    default: return "Unknown";
    }
}
inline std::string AgoStr(ULONGLONG t, ULONGLONG now) {
    if (t == 0 || t > now) return "unknown";
    ULONGLONG sec = (now - t) / 10000000ULL;
    if (sec < 60) return std::to_string(sec) + " sec ago";
    ULONGLONG mn = sec / 60;
    if (mn < 60) return std::to_string(mn) + " min ago";
    ULONGLONG hr = mn / 60;
    if (hr < 48) return std::to_string(hr) + " hours ago";
    return std::to_string(hr / 24) + " days ago";
}
// BAM servisini sorgular (SCM). admin gerekir, program zaten admin.
inline void QueryBamSvc(bool& found, bool& denied, DWORD& state) {
    found = denied = false; state = 0;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { if (GetLastError() == ERROR_ACCESS_DENIED) denied = true; return; }
    SC_HANDLE sv = OpenServiceW(scm, L"bam", SERVICE_QUERY_STATUS);
    if (sv) { found = true; SERVICE_STATUS ss{}; if (QueryServiceStatus(sv, &ss)) state = ss.dwCurrentState; CloseServiceHandle(sv); }
    else if (GetLastError() == ERROR_ACCESS_DENIED) denied = true;
    CloseServiceHandle(scm);
}
inline std::vector<BamCheck> RunBamChecks(const std::vector<Entry>& es) {
    const std::string line = "\r\n----------------------------------------\r\n";
    std::vector<BamCheck> out;
    FILETIME nowft; GetSystemTimeAsFileTime(&nowft);
    ULONGLONG now = ((ULONGLONG)nowft.dwHighDateTime << 32) | nowft.dwLowDateTime;
    ULONGLONG logon = LastLogon(now - GetTickCount64() * 10000ULL);

    // 1) Temizlik: BAM normalde g\u00fcnlerce birikir. Bo\u015f / \u00e7ok az / hepsi \u00e7ok yeni ise temizlenmi\u015f olabilir.
    {
        BamCheck c; c.name = "BAM cleaning check";
        size_t n = es.size(), preLogon = 0;
        ULONGLONG oldest = 0, newest = 0;
        for (auto& e : es) {
            if (e.t == 0) continue;
            if (!oldest || e.t < oldest) oldest = e.t;
            if (e.t > newest) newest = e.t;
            if (e.t < logon) preLogon++;
        }
        ULONGLONG spanMin = (newest > oldest) ? (newest - oldest) / 600000000ULL : 0;
        if (n == 0)                               { c.status = 1; c.result = "BAM is empty - likely wiped"; }
        else if (n < 6)                           { c.status = 1; c.result = "Very few entries (" + std::to_string(n) + ") - possibly cleaned"; }
        else if (preLogon == 0 && spanMin < 30)   { c.status = 1; c.result = "All entries are recent - BAM likely cleaned"; }
        else                                      { c.status = 0; c.result = "BAM has not been cleaned"; }
        c.detail = c.name + line + c.result + "\r\n\r\n"
                 + "Entries: " + std::to_string(n) + "\r\n"
                 + "Oldest: " + (n ? AgoStr(oldest, now) : std::string("-")) + "\r\n"
                 + "Before this logon: " + std::to_string(preLogon);
        out.push_back(c);
    }
    // 2) Servis: hileciler BAM servisini durdurup kay\u0131t tutmas\u0131n\u0131 engelliyor.
    {
        BamCheck c; c.name = "BAM service status";
        bool found, denied; DWORD state;
        QueryBamSvc(found, denied, state);
        std::string sstate = found ? SvcStateName(state) : (denied ? "Access denied" : "Not found");
        if (found && state == SERVICE_RUNNING)      { c.status = 0; c.result = "BAM is running"; }
        else if (found && state == SERVICE_STOPPED) { c.status = 1; c.result = "BAM service is STOPPED"; }
        else if (!found && !denied)                 { c.status = 1; c.result = "BAM service not found - disabled or removed"; }
        else if (denied)                            { c.status = 1; c.result = "Could not query - run as administrator"; }
        else                                        { c.status = 1; c.result = "BAM state: " + sstate; }
        c.detail = c.name + line + c.result + "\r\n\r\nState: " + sstate;
        out.push_back(c);
    }
    return out;
}

// ---------------- \u0130mza ----------------
inline std::string SignerOf(HANDLE state) {
    auto* pd = WTHelperProvDataFromStateData(state);
    if (!pd) return {};
    auto* s = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!s || !s->csCertChain) return {};
    auto* c = WTHelperGetProvCertFromChain(s, 0);
    wchar_t n[256];
    if (c && c->pCert && CertGetNameStringW(c->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, n, 256) > 1) return U8(n);
    return {};
}
inline LONG VerifyWith(WINTRUST_DATA& wd, std::string& signer) {
    GUID g = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL; // SS sırasında internete gitmesin, hızlı olsun
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd);
    std::string sn = SignerOf(wd.hWVTStateData);
    if (!sn.empty()) signer = sn;
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd);
    return r;
}
// sistem dosyalarının çoğu katalogla imzalı (dosyanın içinde imza yok)
inline bool CatalogSigned(const std::wstring& path, std::string& signer) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    // derleyicinin wintrust kütüphanesinde *2 fonksiyonları yok, dll'den alıyoruz
    static auto acquire2 = (decltype(&CryptCATAdminAcquireContext2))GetProcAddress(LoadLibraryW(L"wintrust.dll"), "CryptCATAdminAcquireContext2");
    static auto hash2 = (decltype(&CryptCATAdminCalcHashFromFileHandle2))GetProcAddress(LoadLibraryW(L"wintrust.dll"), "CryptCATAdminCalcHashFromFileHandle2");
    bool ok = false;
    HCATADMIN ca;
    GUID drv = DRIVER_ACTION_VERIFY;
    if (acquire2 && hash2 && acquire2(&ca, &drv, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
        BYTE hash[64]; DWORD hl = sizeof(hash);
        if (hash2(ca, f, &hl, hash, 0)) {
            HCATINFO ci = CryptCATAdminEnumCatalogFromHash(ca, hash, hl, 0, nullptr);
            if (ci) {
                CATALOG_INFO inf{ sizeof(inf) };
                if (CryptCATCatalogInfoFromContext(ci, &inf, 0)) {
                    std::wstring tag; wchar_t hx[3];
                    for (DWORD i = 0; i < hl; i++) { swprintf(hx, 3, L"%02X", hash[i]); tag += hx; }
                    WINTRUST_CATALOG_INFO wc{ sizeof(wc) };
                    wc.pcwszCatalogFilePath = inf.wszCatalogFile;
                    wc.pcwszMemberFilePath = path.c_str();
                    wc.pcwszMemberTag = tag.c_str();
                    wc.pbCalculatedFileHash = hash;
                    wc.cbCalculatedFileHash = hl;
                    wc.hMemberFile = f;
                    wc.hCatAdmin = ca;
                    WINTRUST_DATA wd{};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wc;
                    ok = VerifyWith(wd, signer) == ERROR_SUCCESS;
                }
                CryptCATAdminReleaseCatalogContext(ca, ci, 0);
            }
        }
        CryptCATAdminReleaseContext(ca, 0);
    }
    CloseHandle(f);
    return ok;
}
inline Sig CheckSig(const std::wstring& path, std::string& signer) {
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return Sig::Deleted;
    WINTRUST_FILE_INFO fi{ sizeof(fi) };
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd{};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    LONG r = VerifyWith(wd, signer);
    if (r == ERROR_SUCCESS) return Sig::Signed;
    if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN)
        return CatalogSigned(path, signer) ? Sig::Signed : Sig::Unsigned;
    return Sig::Invalid; // değiştirilmiş dosya, self-signed, süresi geçmiş vb.
}

// ---------------- Kurallar + entropi (kendi motorumuz, detect.h) ----------------
#include "detect.h"

struct FileScan { std::vector<std::string> flags; double entropy = -1; };
inline const qd::Engine& Engine() { static const qd::Engine e; return e; }   // ilk kullanımda bir kez kurulur (thread-safe)

// Dosya bir kez belleğe eşlenir; kurallar ve entropi aynı veriden hesaplanır.
// signedOk: dosya geçerli imzalıysa "unsigned_only" kurallar gösterilmez.
inline FileScan ScanFile(const std::wstring& path, bool signedOk) {
    FileScan r;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return r;
    LARGE_INTEGER sz{};
    GetFileSizeEx(f, &sz);
    // shortcut: 150 MB üstü dosyalarda kurallar çalışmaz, entropi ilk 64 MB'tan ölçülür; hileler küçük, gerekirse artır
    const ULONGLONG kRuleLimit = 150ull << 20, kEntropyLimit = 64ull << 20;
    ULONGLONG n = ULONGLONG(sz.QuadPart);
    if (n > 0) {
        SIZE_T mapLen = SIZE_T(n < kRuleLimit ? n : kEntropyLimit);
        if (HANDLE m = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
            if (auto* v = (const uint8_t*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, mapLen)) {
                r.entropy = qd::Entropy(v, std::min<SIZE_T>(mapLen, SIZE_T(kEntropyLimit)));
                if (n < kRuleLimit)
                    for (auto& h : Engine().Scan(v, mapLen))
                        if (!(h.unsignedOnly && signedOk)) r.flags.push_back(h.name);
                UnmapViewOfFile(v);
            }
            CloseHandle(m);
        }
    }
    CloseHandle(f);
    return r;
}

inline std::string FmtTime(ULONGLONG t) {
    FILETIME ft{ (DWORD)t, (DWORD)(t >> 32) };
    SYSTEMTIME u, l;
    if (!t || !FileTimeToSystemTime(&ft, &u) || !SystemTimeToTzSpecificLocalTime(nullptr, &u, &l)) return "-";
    char b[32];
    snprintf(b, sizeof(b), "%02d.%02d.%04d %02d:%02d:%02d", l.wDay, l.wMonth, l.wYear, l.wHour, l.wMinute, l.wSecond);
    return b;
}
