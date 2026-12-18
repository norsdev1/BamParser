// BamParser - kendi tespit motoru: exe başlığı okuma + tek geçişte çoklu yazı arama + kurallar.
// Dış kütüphane yok, Windows'a bağımlı değil (Linux'ta test edilebilsin diye).
#pragma once
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace qd {

// Desenler derleme anında şifrelenir: düz yazı exe'de durursa program kendi exe'sini işaretler.
template <size_t N> struct Enc {
    char d[N]{};
    constexpr Enc(const char (&s)[N]) { for (size_t i = 0; i < N; i++) d[i] = char(s[i] ^ char(0x5A + i * 7)); }
    std::string str() const {
        std::string r(N - 1, '\0');
        for (size_t i = 0; i + 1 < N; i++) r[i] = char(d[i] ^ char(0x5A + i * 7));
        return r;
    }
};
#define QS(s) ([] { static constexpr ::qd::Enc<sizeof(s)> e(s); return e.str(); }())

inline uint8_t Low(uint8_t c) { return (c >= 'A' && c <= 'Z') ? uint8_t(c + 32) : c; }
template <class T> T Rd(const uint8_t* p) { T v; memcpy(&v, p, sizeof(v)); return v; }

inline double Entropy(const uint8_t* p, size_t n) {
    if (!n) return 0;
    size_t c[256] = {};
    for (size_t i = 0; i < n; i++) c[p[i]]++;
    double e = 0;
    for (size_t v : c) if (v) { double q = double(v) / double(n); e -= q * std::log2(q); }
    return e;
}

// ---------------- Exe (PE) başlığı ----------------
struct Section { std::string name; uint32_t vsize, va, rawSize, rawOff, chars; };
struct Pe {
    bool ok = false, is64 = false, dotnet = false;
    uint16_t nsec = 0, chars = 0;   // chars: dosya özellikleri (0x2000 = DLL)
    std::vector<Section> secs;
    std::vector<std::pair<std::string, std::string>> imports;   // (dll, fonksiyon)
    int nImportFns = 0;
    std::vector<std::string> exports;
    int64_t ep = -1;   // giriş noktasının dosya içindeki yeri, -1 = çevrilemedi

    // dllSub: küçük harfle dll adı parçası ("kernel32.dll"); fns: tam fonksiyon adlarından biri
    bool Imports(const std::string& dllSub, std::initializer_list<std::string> fns) const {
        for (auto& [d, f] : imports) {
            std::string l = d;
            for (auto& c : l) c = char(Low(uint8_t(c)));
            if (l.find(dllSub) == std::string::npos) continue;
            for (auto& x : fns) if (f == x) return true;
        }
        return false;
    }
    bool Exports(const std::string& name) const {
        for (auto& e : exports)
            if (e.size() == name.size() && std::equal(e.begin(), e.end(), name.begin(), [](char a, char b) { return Low(uint8_t(a)) == Low(uint8_t(b)); }))
                return true;
        return false;
    }
};

inline Pe ParsePe(const uint8_t* b, size_t n) {
    Pe p;
    if (n < 64 || Rd<uint16_t>(b) != 0x5A4D) return p;
    int32_t lf = int32_t(Rd<uint32_t>(b + 0x3C));
    if (lf < 0) return p;
    size_t nt = size_t(lf), hs = nt + 4 + 20;
    if (n < hs || Rd<uint32_t>(b + nt) != 0x00004550 || n < hs + 224) return p;
    size_t opt = hs;
    p.is64 = Rd<uint16_t>(b + opt) == 0x20B;
    if (n < hs + (p.is64 ? 240 : 224)) return p;
    p.ok = true;
    auto fits = [&](size_t off, size_t sz) { return off <= n && sz <= n - off; };

    p.nsec = Rd<uint16_t>(b + nt + 6);
    p.chars = Rd<uint16_t>(b + nt + 22);
    size_t first = nt + 4 + 20 + Rd<uint16_t>(b + nt + 20);
    uint32_t fileAlign = Rd<uint32_t>(b + opt + 36), secAlign = Rd<uint32_t>(b + opt + 32);
    size_t dd = opt + (p.is64 ? 112 : 96);
    uint32_t ddCount = std::min<uint32_t>(Rd<uint32_t>(b + opt + (p.is64 ? 108 : 92)), 16);

    int scount = std::min<int>(p.nsec, 96);
    for (int i = 0; i < scount; i++) {
        size_t s = first + size_t(i) * 40;
        if (!fits(s, 40)) break;
        Section x;
        int len = 8;
        while (len > 0 && b[s + len - 1] == 0) len--;
        x.name.assign((const char*)b + s, size_t(len));
        x.vsize = Rd<uint32_t>(b + s + 8); x.va = Rd<uint32_t>(b + s + 12);
        x.rawSize = Rd<uint32_t>(b + s + 16); x.rawOff = Rd<uint32_t>(b + s + 20); x.chars = Rd<uint32_t>(b + s + 36);
        p.secs.push_back(x);
    }

    // Adres (RVA) -> dosya içi yer. Referans motorla aynı kurallar (hizalama, ham boyut, başlık alanı).
    auto rva2off = [&](uint64_t rva) -> int64_t {
        uint32_t lowest = 0xFFFFFFFF, srva = 0, soff = 0, sraw = 0;
        for (int i = 0; i < std::min<int>(p.nsec, 96); i++) {
            size_t s = first + size_t(i) * 40;
            if (!fits(s, 40)) return -1;
            uint32_t va = Rd<uint32_t>(b + s + 12), vs = Rd<uint32_t>(b + s + 8), rs = Rd<uint32_t>(b + s + 16), ro = Rd<uint32_t>(b + s + 20);
            if (lowest > va) lowest = va;
            uint32_t vsz = std::max(vs, rs);
            if (rva >= va && rva - va < vsz && srva <= va) {
                uint32_t al = std::min(fileAlign, 0x200u);
                srva = va; soff = ro; sraw = rs;
                if (al && soff % al) soff -= soff % al;
                if (secAlign >= 0x1000) soff &= ~0x1FFu;
            }
        }
        if (rva < lowest) { srva = 0; soff = 0; sraw = uint32_t(n); }
        if (rva - srva >= sraw) return -1;
        int64_t r = int64_t(soff) + int64_t(rva - srva);
        return r >= int64_t(n) ? -1 : r;
    };
    p.ep = rva2off(Rd<uint32_t>(b + opt + 16));

    if (ddCount > 14 && fits(dd + 14 * 8, 8)) p.dotnet = Rd<uint32_t>(b + dd + 14 * 8) != 0;

    // Import'lar (dizin sayısına bakılmaz, referans motor da bakmıyor)
    if (fits(dd + 8, 8) && Rd<uint32_t>(b + dd + 8)) {
        int64_t off = rva2off(Rd<uint32_t>(b + dd + 8));
        int parsed = 0;
        for (size_t d = size_t(off); off >= 0 && fits(d, 20) && Rd<uint32_t>(b + d + 12) && parsed < 16384; d += 20) {
            parsed++;
            int64_t no = rva2off(Rd<uint32_t>(b + d + 12));
            if (no < 0) continue;
            size_t lim = std::min<size_t>(n - size_t(no), 256), l = 0;
            bool valid = true;
            for (; l < lim && b[no + l]; l++) {
                uint8_t c = b[no + l];
                if (c < ' ' || c > 0x7E || c == '"' || c == '*' || c == '<' || c == '>' || c == '?' || c == '|') { valid = false; break; }
            }
            if (!valid || l == 0 || l >= lim) continue;
            std::string dll((const char*)b + no, l);
            int64_t t = rva2off(Rd<uint32_t>(b + d));
            if (t <= 0) t = rva2off(Rd<uint32_t>(b + d + 16));
            if (t < 0) continue;
            size_t step = p.is64 ? 8 : 4;
            int fparsed = 0;
            for (size_t q = size_t(t); fits(q, step) && fparsed < 16384 && p.nImportFns < 16384; q += step) {
                uint64_t v = p.is64 ? Rd<uint64_t>(b + q) : Rd<uint32_t>(b + q);
                if (!v) break;
                fparsed++;
                std::string name;
                bool has = false;
                if (!(v & (p.is64 ? 0x8000000000000000ull : 0x80000000ull))) {
                    int64_t o = rva2off(v);
                    if (o >= 0 && fits(size_t(o), 4)) {
                        size_t start = size_t(o) + 2, m = std::min<size_t>(n - start, 512);
                        name.assign((const char*)b + start, strnlen((const char*)b + start, m));
                        has = true;
                        bool ok = !name.empty();
                        for (char c : name)
                            if (!isalnum(uint8_t(c)) && !strchr("._?@$()<>", c)) { ok = false; break; }
                        if (!ok) continue;
                    }
                } else if (v <= (p.is64 ? 0x800000000000FFFFull : 0x8000FFFFull)) {
                    name = "ord" + std::to_string(unsigned(v & 0xFFFF));
                    has = true;
                }
                if (has) { p.imports.push_back({ dll, name }); p.nImportFns++; }
            }
        }
    }

    // Export adları
    if (fits(dd, 8) && Rd<uint32_t>(b + dd)) {
        int64_t e = rva2off(Rd<uint32_t>(b + dd));
        if (e >= 0 && fits(size_t(e), 40)) {
            uint32_t cnt = std::min<uint32_t>(Rd<uint32_t>(b + e + 24), 16384);
            int64_t names = rva2off(Rd<uint32_t>(b + e + 32));
            for (uint32_t i = 0; names >= 0 && i < cnt && fits(size_t(names) + i * 4, 4); i++) {
                int64_t o = rva2off(Rd<uint32_t>(b + names + i * 4));
                if (o < 0) continue;
                p.exports.emplace_back((const char*)b + o, strnlen((const char*)b + o, std::min<size_t>(n - size_t(o), 512)));
            }
        }
    }
    return p;
}

// ---------------- Çoklu yazı arama (Aho-Corasick, dosya tek geçişte taranır) ----------------
class Matcher {
    struct Out { int id; bool cs; std::string bytes; };
    std::vector<std::array<int32_t, 256>> go_;
    std::vector<int32_t> fail_;
    std::vector<std::vector<int>> out_;
    std::vector<Out> outs_;
    int count_ = 0;
    int NewState() { go_.emplace_back(); go_.back().fill(-1); out_.emplace_back(); return int(go_.size()) - 1; }
    void Insert(const std::string& bytes, int id, bool cs) {
        int s = 0;
        for (uint8_t c : bytes) {
            c = Low(c);
            if (go_[s][c] < 0) { int t = NewState(); go_[s][c] = t; }
            s = go_[s][c];
        }
        outs_.push_back({ id, cs, bytes });
        out_[s].push_back(int(outs_.size()) - 1);
    }
public:
    enum { A = 1, W = 2, AW = 3 };
    Matcher() { NewState(); }
    // nocase: büyük/küçük harf fark etmez. enc: ascii (A), wide/UTF-16 (W) ya da ikisi (AW).
    int Add(const std::string& s, bool nocase, int enc) {
        int id = count_++;
        if (enc & A) Insert(s, id, !nocase);
        if (enc & W) { std::string w; for (char c : s) { w += c; w += '\0'; } Insert(w, id, !nocase); }
        return id;
    }
    int Count() const { return count_; }
    void Build() {
        fail_.assign(go_.size(), 0);
        std::vector<int> q;
        for (int c = 0; c < 256; c++) {
            int t = go_[0][c];
            if (t < 0) go_[0][c] = 0;
            else { fail_[t] = 0; q.push_back(t); }
        }
        for (size_t h = 0; h < q.size(); h++) {
            int s = q[h];
            for (int i : out_[fail_[s]]) out_[s].push_back(i);
            for (int c = 0; c < 256; c++) {
                int t = go_[s][c];
                if (t < 0) go_[s][c] = go_[fail_[s]][c];
                else { fail_[t] = go_[fail_[s]][c]; q.push_back(t); }
            }
        }
    }
    void Scan(const uint8_t* b, size_t n, std::vector<char>& found) const {
        found.assign(size_t(count_), 0);
        int s = 0;
        for (size_t i = 0; i < n; i++) {
            s = go_[s][Low(b[i])];
            if (out_[s].empty()) continue;
            for (int k : out_[s]) {
                const Out& o = outs_[size_t(k)];
                if (found[size_t(o.id)]) continue;
                // büyük/küçük harf duyarlıysa birebir doğrula
                if (!o.cs || memcmp(b + i + 1 - o.bytes.size(), o.bytes.data(), o.bytes.size()) == 0) found[size_t(o.id)] = 1;
            }
        }
    }
};

// ---------------- Karmaşık desenler (boşluk, aralık, rakam) ----------------
// L: yazı, O: isteğe bağlı yazı, S: bir ya da daha fazla boşluk, G: en fazla n karakter (satır sonu hariç), D: n rakam.
// Hepsi büyük/küçük harf duyarsız; wide modda her karakterin ardından 0 baytı gelir.
struct Tok { char k; std::string s; int n; };
inline bool SeqAt(const uint8_t* b, size_t n, size_t p, const std::vector<Tok>& t, size_t ti, size_t st) {
    if (ti == t.size()) return true;
    auto ch = [&](size_t q, uint8_t& c) {
        if (q >= n || (st == 2 && (q + 1 >= n || b[q + 1] != 0))) return false;
        c = Low(b[q]);
        return true;
    };
    auto lit = [&](size_t& q, const std::string& s) {
        for (char x : s) { uint8_t c; if (!ch(q, c) || c != uint8_t(x)) return false; q += st; }
        return true;
    };
    const Tok& k = t[ti];
    size_t q = p;
    uint8_t c;
    switch (k.k) {
    case 'L': return lit(q, k.s) && SeqAt(b, n, q, t, ti + 1, st);
    case 'O': if (lit(q, k.s) && SeqAt(b, n, q, t, ti + 1, st)) return true; return SeqAt(b, n, p, t, ti + 1, st);
    case 'S':
        for (int i = 0; i < 256 && ch(q, c) && c == ' '; i++) { q += st; if (SeqAt(b, n, q, t, ti + 1, st)) return true; }
        return false;
    case 'G':
        for (int i = 0;; i++) {
            if (SeqAt(b, n, q, t, ti + 1, st)) return true;
            if (i == k.n || !ch(q, c) || c == '\n') return false;
            q += st;
        }
    case 'D':
        for (int i = 0; i < k.n; i++) { if (!ch(q, c) || c < '0' || c > '9') return false; q += st; }
        return SeqAt(b, n, q, t, ti + 1, st);
    }
    return false;
}
// İlk parça ('L') her yerde aranır; ascii ve wide ikisi de denenir. wordBefore: önünde harf/rakam/_ olmamalı.
inline bool SeqFind(const uint8_t* b, size_t n, const std::vector<Tok>& t, bool wordBefore = false) {
    uint8_t first = uint8_t(t[0].s[0]);
    for (size_t st = 1; st <= 2; st++)
        for (size_t p = 0; p < n; p++) {
            if (Low(b[p]) != first) continue;
            if (wordBefore && p >= st) { uint8_t c = b[p - st]; if (isalnum(c) || c == '_') continue; }
            if (SeqAt(b, n, p, t, 0, st)) return true;
        }
    return false;
}
// Tam kelime: önü ve arkası harf/rakam değil (ascii ya da wide)
inline bool FullWord(const uint8_t* b, size_t n, const std::string& w) {
    for (size_t st = 1; st <= 2; st++)
        for (size_t p = 0; p + w.size() * st <= n; p++) {
            size_t q = p, i = 0;
            for (; i < w.size(); i++, q += st) {
                if (Low(b[q]) != uint8_t(w[i]) || (st == 2 && (q + 1 >= n || b[q + 1] != 0))) break;
            }
            if (i < w.size()) continue;
            if (p >= st && isalnum(b[p - st])) continue;
            if (q < n && isalnum(b[q])) continue;
            return true;
        }
    return false;
}

// ---------------- Kurallar ----------------
struct Hit { std::string id, name; bool unsignedOnly; };   // id: kural kimliği (testler için)

class Engine {
    Matcher m_;
    // desen numaraları
    int clk[11], a3m[2], a3k[2], cd[10], py[5], g2[7], fm_api[5], fm_p[4], ch[13], cl_lit[5], cl_pre[6], bam[2], rd1[2], ahk[3], ait[3],
        drv[10], ka[5], lua[7], ov_ui[3], ov_rpm, ov_g[3], g3[8], sp_s, sp_h[6], wh[2],
        ce[4], sp_aff, sp_lay[2], sd_pre[5], rc[9], tk[4], ed_dos, ed_nt,
        authgg[2], injt[4], dma[3], avk[5], afr[4],
        refl[4], reclass[3], spft[6], mov[5], antiss[4];
    std::string secNames[22], cheatSeqFirst;

    template <size_t K> void AddAll(int (&ids)[K], std::initializer_list<std::string> list, bool nocase, int enc) { AddAll(&ids[0], list, nocase, enc); }
    void AddAll(int* ids, std::initializer_list<std::string> list, bool nocase, int enc) {
        size_t i = 0;
        for (auto& s : list) ids[i++] = m_.Add(s, nocase, enc);
    }
    // büyük/küçük harf duyarlı, çakışmayan tekrar sayısı (ascii)
    static int CountCs(const uint8_t* b, size_t n, const std::string& p) {
        int c = 0;
        for (const uint8_t* q = b; (q = std::search(q, b + n, p.begin(), p.end())) != b + n; q += p.size()) c++;
        return c;
    }
    static bool Any(const std::vector<char>& f, const int* ids, size_t k) { for (size_t i = 0; i < k; i++) if (f[size_t(ids[i])]) return true; return false; }
    static int CountOf(const std::vector<char>& f, const int* ids, size_t k) { int c = 0; for (size_t i = 0; i < k; i++) c += f[size_t(ids[i])]; return c; }

public:
    Engine() {
        using M = Matcher;
        // A: clicker yazıları
        AddAll(clk, { QS("autoclick"), QS("auto click"), QS("clicker"), QS("jitter click"), QS("butterfly click"), QS("mincps"), QS("min cps"),
                      QS("min_cps"), QS("maxcps"), QS("max cps"), QS("max_cps") }, true, M::AW);
        dblClick_ = m_.Add(QS("double_click"), true, M::AW);
        AddAll(a3m, { QS("mouse_event"), QS("SendInput") }, false, M::A);
        AddAll(a3k, { QS("GetAsyncKeyState"), QS("SetWindowsHookEx") }, false, M::A);
        // C: C# obfuscator
        cd[0] = m_.Add(QS("ConfusedByAttribute"), false, M::A);
        cd[1] = m_.Add(QS("ConfuserEx"), false, M::AW);
        cd[2] = m_.Add(QS("DotfuscatorAttribute"), false, M::A);
        cd[3] = m_.Add(QS("BabelObfuscatorAttribute"), false, M::A);
        cd[4] = m_.Add(QS("ObfuscatedByGoliath"), false, M::A);
        cd[5] = m_.Add(QS("SmartAssembly.Attributes"), false, M::A);
        cd[6] = m_.Add(QS("Eazfuscator"), false, M::AW);
        cd[7] = m_.Add(QS("Obfuscar"), false, M::A);
        cd[8] = m_.Add(QS("CryptoObfuscator"), false, M::A);
        cd[9] = m_.Add(QS("KoiVM"), false, M::AW);
        // E: script exe
        py[0] = m_.Add(QS("MEI\x0C\x0B\x0A\x0B\x0E"), false, M::A);   // paketleyici arşiv imzası
        py[1] = m_.Add(QS("_MEIPASS"), false, M::AW);
        py[2] = m_.Add(QS("PyInstaller"), false, M::A);
        py[3] = m_.Add(QS("NUITKA_ONEFILE_PARENT"), false, M::AW);
        py[4] = m_.Add(QS("py2exe"), false, M::A);
        // G2 / G3 / oyuna özel API adları
        AddAll(g2, { QS("VirtualAllocEx"), QS("WriteProcessMemory"), QS("CreateRemoteThread"), QS("NtCreateThreadEx"), QS("RtlCreateUserThread"),
                     QS("QueueUserAPC"), QS("LoadLibraryA") }, false, M::AW);
        llW_ = m_.Add(QS("LoadLibraryW"), false, M::AW);
        AddAll(fm_api, { QS("OpenProcess"), QS("ReadProcessMemory"), QS("WriteProcessMemory"), QS("CreateToolhelp32Snapshot"), QS("Module32First") }, false, M::AW);
        AddAll(fm_p, { QS("fivem_"), QS("citizen-scripting-lua.dll"), QS("citizen-scripting-lua54.dll"), QS("adhesive.dll") }, true, M::AW);
        // Specific: hile yazıları
        AddAll(ch, { QS("aimbot"), QS("triggerbot"), QS("silent aim"), QS("silentaim"), QS("wallhack"), QS("lua executor"), QS("mod menu"),
                     QS("modmenu"), QS("hwid spoof"), QS("hwidspoof"), QS("redengine"), QS("esp"), QS("eulen") }, true, M::AW);
        // Cleaner: düz yazılar + karmaşık desenlerin ön koşulları
        AddAll(cl_lit, { QS("deletejournal"), QS("clear-eventlog"), QS("string cleaner"), QS("vssadmin delete shadows"), QS("\\prefetch") }, true, M::AW);
        clrRecent_ = m_.Add(QS("ClearRecentDocs"), false, M::AW);
        AddAll(cl_pre, { QS("wevtutil"), QS("del"), QS("remove-item "), QS("reg"), QS("prefetch"), QS("delete") }, true, M::AW);
        AddAll(bam, { QS("\\bam\\usersettings"), QS("\\bam\\state\\usersettings") }, true, M::AW);
        AddAll(rd1, { QS("RegDeleteValue"), QS("RegDeleteKey") }, false, M::AW);
        // Makro / derlenmiş script
        ahk[0] = m_.Add(QS(">AUTOHOTKEY SCRIPT<"), false, M::AW);
        ahk[1] = m_.Add(QS("AutoHotkey"), false, M::AW);
        ahk[2] = m_.Add(QS("#maxhotkeysperinterval"), true, M::AW);
        ait[0] = m_.Add(QS("AU3!EA06"), false, M::A);
        ait[1] = m_.Add(QS(">>>AUTOIT SCRIPT<<<"), false, M::AW);
        ait[2] = m_.Add(QS("This is a third-party compiled AutoIt script."), false, M::AW);
        // Driver mapper
        AddAll(drv, { QS("kdmapper"), QS("iqvw64e.sys"), QS("rtcore64"), QS("gdrv.sys"), QS("capcom.sys") }, true, M::AW);
        drv[5] = m_.Add(QS("\\\\.\\Nal"), false, M::AW);
        drv[6] = m_.Add(QS("MmMapIoSpace"), false, M::AW);
        drv[7] = m_.Add(QS("NtLoadDriver"), false, M::AW);
        drv[8] = m_.Add(QS("mhyprot2.sys"), true, M::AW);
        drv[9] = m_.Add(QS("dbutil_2_3.sys"), true, M::AW);
        // Loader
        AddAll(ka, { QS("keyauth.win"), QS("keyauth.cc"), QS("keyauth.api"), QS("keyauth api") }, true, M::AW);
        ka[4] = m_.Add(QS("KeyAuthApp"), false, M::AW);
        // Lua menü
        AddAll(lua, { QS("TriggerServerEvent"), QS("Citizen.CreateThread"), QS("GetPlayerPed"), QS("SetEntityCoords"), QS("NetworkResurrectLocalPlayer"),
                      QS("GiveWeaponToPed"), QS("SetEntityInvincible") }, false, M::AW);
        // Overlay
        ov_ui[0] = m_.Add(QS("Dear ImGui"), false, M::A);
        ov_ui[1] = m_.Add(QS("imgui.ini"), false, M::AW);
        ov_ui[2] = m_.Add(QS("WS_EX_TRANSPARENT"), false, M::AW);
        ov_rpm = m_.Add(QS("ReadProcessMemory"), false, M::AW);
        ov_g[0] = fm_p[0];
        ov_g[1] = m_.Add(QS("gta5.exe"), true, M::AW);
        ov_g[2] = m_.Add(QS("grcWindow"), false, M::AW);
        // G3
        AddAll(g3, { QS("NtUnmapViewOfSection"), QS("ZwUnmapViewOfSection"), QS("SetThreadContext"), QS("ResumeThread"), QS("WriteProcessMemory"),
                     QS("LdrLoadDll") }, false, M::AW);
        g3[6] = m_.Add(QS("manualmap"), true, M::AW);
        g3[7] = m_.Add(QS("manual map"), true, M::AW);
        // Spoofer
        sp_s = m_.Add(QS("spoof"), true, M::AW);
        AddAll(sp_h, { QS("SMBIOS"), QS("Win32_BaseBoard"), QS("MachineGuid"), QS("VolumeSerialNumber"), QS("NetworkAddress"), QS("Win32_DiskDrive") }, false, M::AW);
        // Webhook
        AddAll(wh, { QS("discord.com/api/webhooks/"), QS("discordapp.com/api/webhooks/") }, false, M::AW);
        // Cheat Engine (adı değiştirilmiş olsa da)
        ce[0] = m_.Add(QS("Cheat Engine"), false, M::AW);
        AddAll(ce + 1, { QS("dbk32"), QS("dbk64") }, true, M::AW);
        ce[3] = m_.Add(QS("DBKKernel"), false, M::AW);
        // Ekran kaydında görünmeyen pencere
        sp_aff = m_.Add(QS("SetWindowDisplayAffinity"), false, M::AW);
        AddAll(sp_lay, { QS("SetLayeredWindowAttributes"), QS("UpdateLayeredWindow") }, false, M::AW);
        // Kendini silme: karmaşık desenlerin ön koşulları
        AddAll(sd_pre, { QS("ping"), QS("127.0.0.1"), QS("choice"), QS("cmd"), QS("del ") }, true, M::AW);
        // Recoil makrosu
        AddAll(rc, { QS("norecoil"), QS("no recoil"), QS("no_recoil"), QS("no-recoil"), QS("antirecoil"), QS("anti recoil"), QS("anti_recoil"),
                     QS("anti-recoil"), QS("recoil control") }, true, M::AW);
        // Token / şifre çalma
        tk[0] = m_.Add(QS("local storage\\leveldb"), true, M::AW);
        tk[1] = m_.Add(QS("dQw4w9WgXcQ:"), false, M::AW);
        tk[2] = m_.Add(QS("\\discord\\"), true, M::AW);
        tk[3] = m_.Add(QS("\\user data\\default\\login data"), true, M::AW);
        // Gömülü sürücü
        ed_dos = m_.Add(QS("This program cannot be run in DOS mode"), false, M::A);
        ed_nt = m_.Add(QS("ntoskrnl.exe"), true, M::A);
        // Yeni: auth.gg loader, injector araçları, DMA donanım hilesi, Defender kapatıcı, anti-forensic
        AddAll(authgg, { QS("auth.gg"), QS("authgg") }, true, M::AW);
        AddAll(injt, { QS("extreme injector"), QS("xenos injector"), QS("winject"), QS("gh injector") }, true, M::AW);
        AddAll(dma, { QS("pcileech"), QS("leechcore"), QS("memprocfs") }, true, M::AW);
        AddAll(avk, { QS("defender control"), QS("defendercontrol"), QS("nsudo"),
                      QS("disable-windowsdefender"), QS("set-mppreference -disablerealtimemonitoring") }, true, M::AW);
        AddAll(afr, { QS("timestomp"), QS("setmace"), QS("$usnjrnl"), QS("fsutil usn deletejournal") }, true, M::AW);
        // Yeni 2. parti: reflective inject, ReClass, spoofer terimleri, hareket hilesi, SS gizleyici
        AddAll(refl, { QS("reflectiveloader"), QS("reflective loader"), QS("reflective dll"), QS("reflectivedll") }, true, M::AW);
        AddAll(reclass, { QS("reclass.net"), QS("reclassex"), QS("reclass64") }, true, M::AW);
        AddAll(spft, { QS("hwid changer"), QS("hwid reset"), QS("serial spoofer"), QS("disk spoofer"), QS("mac changer"), QS("smbios spoof") }, true, M::AW);
        AddAll(mov, { QS("bunnyhop"), QS("bunny hop"), QS("auto bhop"), QS("autobhop"), QS("bhop script") }, true, M::AW);
        AddAll(antiss, { QS("hidetoolz"), QS("process hider"), QS("window hider"), QS("screenshare bypass") }, true, M::AW);
        m_.Build();
        // B: packer bölüm adları (küçük harf)
        const std::string sn[] = { QS("upx"), QS(".vmp"), QS(".themida"), QS(".winlice"), QS(".enigma1"), QS(".enigma2"), QS(".mpress1"), QS(".mpress2"),
                                   QS("mpress1"), QS("mpress2"), QS(".aspack"), QS(".adata"), QS(".petite"), QS(".nsp0"), QS(".nsp1"), QS(".nsp2") };
        for (size_t i = 0; i < 16; i++) secNames[i] = sn[i];
    }

    // b/n: dosyanın tamamı (en fazla 150 MB). Eşleşen kurallar dosyadaki sırayla döner.
    std::vector<Hit> Scan(const uint8_t* b, size_t n) const {
        std::vector<Hit> hits;
        Pe pe = ParsePe(b, n);
        if (!pe.ok) return hits;   // her kural exe ister
        std::vector<char> f;
        m_.Scan(b, n, f);
        const size_t MB = 1 << 20;
        const bool dn = pe.dotnet;
        auto add = [&](std::string id, std::string name, bool uo) { hits.push_back({ std::move(id), std::move(name), uo }); };
        auto anyOf = [&](std::initializer_list<int> ids) { for (int i : ids) if (f[size_t(i)]) return true; return false; };

        // A
        if (n < 50 * MB && (Any(f, clk, 11) || f[size_t(dblClick_)])) add(QS("Clicker_A"), QS("Generic A (clicker strings)"), true);
        if (!dn && n < 10 * MB && pe.Imports(QS("user32.dll"), { QS("SendInput"), QS("mouse_event") }) &&
            pe.Imports(QS("user32.dll"), { QS("GetAsyncKeyState"), QS("SetWindowsHookExA"), QS("SetWindowsHookExW") }) && pe.nImportFns < 150)
            add(QS("Clicker_A2"), QS("Generic A2 (clicker imports)"), false);
        if (dn && n < 5 * MB && Any(f, a3m, 2) && Any(f, a3k, 2)) add(QS("Clicker_A3"), QS("Generic A3 (C# clicker)"), false);
        // B
        if (!dn) {
            bool packer = false;
            for (auto& s : pe.secs) {
                std::string l = s.name;
                for (auto& c : l) c = char(Low(uint8_t(c)));
                if (l.size() == 4 && l.compare(0, 3, secNames[0]) == 0 && isdigit(uint8_t(l[3]))) packer = true;       // UPX0-9
                if (l.size() == 5 && l.compare(0, 4, secNames[1]) == 0 && isdigit(uint8_t(l[4]))) packer = true;       // .vmp0-9
                for (size_t i = 2; i < 16; i++) if (l == secNames[i]) packer = true;
            }
            if (packer) add(QS("Protector_B"), QS("Generic B (packer/protector)"), true);
        }
        // C
        if (dn && Any(f, cd, 10)) add(QS("Protector_CD"), QS("Generic C (C# obfuscator)"), false);
        // E
        if (Any(f, py, 5)) add(QS("Python_E"), QS("Generic E (python exe)"), true);
        // F
        bool F = false, rwx = false, few = !dn && pe.nImportFns < 10, emptyRaw = false, entryOut = false;
        for (auto& s : pe.secs) {
            bool x = s.chars & 0x20000000u;
            // referans motor gibi: bölüm dosya sonunu aşıyorsa dosya sonuna kadar ölçülür
            if (!dn && n < 150 * MB && x && s.rawSize > 0x2000 && size_t(s.rawOff) < n &&
                Entropy(b + s.rawOff, std::min<size_t>(s.rawSize, n - s.rawOff)) > 7.2)
                F = true;
            if (x && (s.chars & 0x80000000u)) rwx = true;
            if (s.rawSize == 0 && s.vsize > 0x10000 && x) emptyRaw = true;
        }
        // bölüm tablosu dosya dışındaysa karşılaştırma yanlış sayılır, yani "ilk bölümde değil" doğru olur (referansla aynı)
        if (pe.nsec > 1)
            entryOut = pe.secs.empty() || !(pe.ep >= int64_t(pe.secs[0].rawOff) && pe.ep < int64_t(pe.secs[0].rawOff) + int64_t(pe.secs[0].rawSize));
        if (F) add(QS("Packed_F"), QS("Generic F (high entropy)"), true);
        int packedScore = rwx + few + emptyRaw + entryOut;
        bool F3 = !dn && (packedScore >= 3 || (F && few));
        if (F3) add(QS("Packed_F3"), QS("Generic F3 (heavily packed)"), true);
        if (!dn && !F3 && packedScore >= 2) add(QS("Packed_F2"), QS("Generic F2 (packed layout)"), true);
        // G
        const std::string k32 = QS("kernel32.dll");
        bool G = pe.Imports(k32, { QS("OpenProcess") }) && pe.Imports(k32, { QS("VirtualAllocEx") }) && pe.Imports(k32, { QS("WriteProcessMemory") }) &&
                 (pe.Imports(k32, { QS("CreateRemoteThread"), QS("CreateRemoteThreadEx"), QS("QueueUserAPC"), QS("SetThreadContext") }) ||
                  pe.Imports(QS("ntdll.dll"), { QS("NtCreateThreadEx"), QS("RtlCreateUserThread") }));
        if (G) add(QS("Injector_G"), QS("Generic G (injector imports)"), true);
        bool exportsWpm = pe.Exports(QS("WriteProcessMemory"));
        if (!G && n < 30 * MB && !exportsWpm && f[size_t(g2[0])] && f[size_t(g2[1])] && (f[size_t(g2[6])] || f[size_t(llW_)]) &&
            anyOf({ g2[2], g2[3], g2[4], g2[5] }))
            add(QS("Injector_G2"), QS("Generic G2 (injector strings)"), true);
        // Oyuna özel
        if (n < 50 * MB && CountOf(f, fm_api, 5) >= 2) {
            bool p1 = f[size_t(fm_p[0])] && GtaProc(b, n, true);
            if (p1 || f[size_t(fm_p[1])] || f[size_t(fm_p[2])] || f[size_t(fm_p[3])]) add(QS("FiveM_Target"), QS("FiveM targeting"), true);
        }
        if (n < 100 * MB) {
            bool c = Any(f, ch, 11);
            if (!c && f[size_t(ch[11])])
                c = SeqFind(b, n, { { 'L', QS("esp"), 0 }, { 'O', " ", 0 }, { 'L', QS("box"), 0 } }, true) ||
                    SeqFind(b, n, { { 'L', QS("esp"), 0 }, { 'O', " ", 0 }, { 'L', QS("line"), 0 } }, true) ||
                    SeqFind(b, n, { { 'L', QS("esp"), 0 }, { 'O', " ", 0 }, { 'L', QS("skeleton"), 0 } }, true) ||
                    SeqFind(b, n, { { 'L', QS("esp"), 0 }, { 'O', " ", 0 }, { 'L', QS("bone"), 0 } }, true);
            if (!c && f[size_t(ch[12])]) c = FullWord(b, n, QS("eulen"));
            if (c) add(QS("Cheat_S"), QS("Specific (cheat strings)"), false);
        }
        {
            bool c = f[size_t(cl_lit[0])] || f[size_t(cl_lit[1])] || f[size_t(cl_lit[2])] || f[size_t(cl_lit[3])] || f[size_t(clrRecent_)];
            if (!c && f[size_t(cl_pre[0])])   // wevtutil(.exe)? +cl
                c = SeqFind(b, n, { { 'L', QS("wevtutil"), 0 }, { 'O', QS(".exe"), 0 }, { 'S', "", 0 }, { 'L', QS("cl "), 0 } });
            if (!c && f[size_t(cl_lit[4])])   // \Prefetch\?*?.pf
                c = SeqFind(b, n, { { 'L', QS("\\prefetch"), 0 }, { 'O', "\\", 0 }, { 'O', "*", 0 }, { 'L', QS(".pf"), 0 } });
            if (!c && f[size_t(cl_pre[1])] && f[size_t(cl_lit[4])])   // del(ete)? .{0,60}\Prefetch
                c = SeqFind(b, n, { { 'L', QS("del"), 0 }, { 'O', QS("ete"), 0 }, { 'L', " ", 0 }, { 'G', "", 60 }, { 'L', QS("\\prefetch"), 0 } });
            if (!c && f[size_t(cl_pre[2])] && f[size_t(cl_pre[4])])   // Remove-Item .{0,60}Prefetch
                c = SeqFind(b, n, { { 'L', QS("remove-item "), 0 }, { 'G', "", 60 }, { 'L', QS("prefetch"), 0 } });
            bool rd2 = false;
            if (f[size_t(cl_pre[3])] && f[size_t(cl_pre[5])]) {
                rd2 = SeqFind(b, n, { { 'L', QS("reg"), 0 }, { 'O', QS(".exe"), 0 }, { 'S', "", 0 }, { 'L', QS("delete"), 0 } });
                if (!c && rd2) {   // reg(.exe)? +delete .{0,80}(bam|UserAssist|...)
                    const std::string keys[] = { QS("bam"), QS("userassist"), QS("muicache"), QS("appcompatcache"), QS("shimcache") };
                    for (auto& k : keys)
                        if (!c) c = SeqFind(b, n, { { 'L', QS("reg"), 0 }, { 'O', QS(".exe"), 0 }, { 'S', "", 0 }, { 'L', QS("delete "), 0 }, { 'G', "", 80 }, { 'L', k, 0 } });
                }
            }
            if (!c && Any(f, bam, 2) && (Any(f, rd1, 2) || rd2)) c = true;
            if (c) add(QS("Cleaner_S"), QS("Cleaner (trace wiper)"), true);   // imzalı Windows araçları (fsutil, wevtutil) kendi komutlarını içerir
        }
        if (f[size_t(ahk[0])] || (f[size_t(ahk[1])] && f[size_t(ahk[2])])) add(QS("Script_AHK"), QS("AutoHotkey (macro)"), false);
        if (Any(f, ait, 3)) add(QS("Script_AutoIt"), QS("AutoIt (compiled script)"), true);
        if (n < 30 * MB && (f[size_t(drv[0])] || f[size_t(drv[1])] || f[size_t(drv[5])] ||
                            ((f[size_t(drv[2])] || f[size_t(drv[3])] || f[size_t(drv[4])] || f[size_t(drv[8])] || f[size_t(drv[9])]) &&
                             (f[size_t(drv[6])] || f[size_t(drv[7])]))))
            add(QS("Driver_Mapper"), QS("Driver mapper (kernel)"), false);
        if (Any(f, ka, 5)) add(QS("Loader_Auth"), QS("Loader (KeyAuth)"), false);
        if (n < 80 * MB && CountOf(f, lua, 7) >= 3) add(QS("FiveM_LuaMenu"), QS("FiveM Lua menu"), true);
        if (n < 50 * MB && Any(f, ov_ui, 3) && f[size_t(ov_rpm)] &&
            ((f[size_t(ov_g[0])] && GtaProc(b, n, false)) || f[size_t(ov_g[1])] || f[size_t(ov_g[2])]))
            add(QS("Overlay_ESP"), QS("External overlay (ESP)"), true);
        if (n < 30 * MB && !exportsWpm) {
            bool u = f[size_t(g3[0])] || f[size_t(g3[1])], c = f[size_t(g3[2])], r = f[size_t(g3[3])], w = f[size_t(g3[4])];
            if ((u && c && r && w) || ((f[size_t(g3[6])] || f[size_t(g3[7])]) && w) || (f[size_t(g3[5])] && w && c))
                add(QS("Injector_G3"), QS("Generic G3 (hollowing / manual map)"), true);
        }
        if (n < 50 * MB && f[size_t(sp_s)] && CountOf(f, sp_h, 6) >= 2) add(QS("Spoofer_S"), QS("Spoofer"), false);
        if (Any(f, wh, 2)) add(QS("Webhook_S"), QS("Discord webhook"), true);
        if (f[size_t(ce[0])] && (f[size_t(ce[1])] || f[size_t(ce[2])] || f[size_t(ce[3])])) add(QS("Tool_CheatEngine"), QS("Cheat Engine"), false);
        if (n < 50 * MB && !(pe.chars & 0x2000) && f[size_t(sp_aff)] && Any(f, sp_lay, 2))   // DLL değil: bu fonksiyonları sistem DLL'leri sağlar
            add(QS("Overlay_StreamProof"), QS("Stream-proof overlay"), true);
        if (n < 30 * MB) {
            bool sd = false;
            if (f[size_t(sd_pre[0])] && f[size_t(sd_pre[1])] && f[size_t(sd_pre[4])])   // ping(.exe)? +127.0.0.1 .{0,40}del
                sd = SeqFind(b, n, { { 'L', QS("ping"), 0 }, { 'O', QS(".exe"), 0 }, { 'S', "", 0 }, { 'L', QS("127.0.0.1 "), 0 }, { 'G', "", 40 }, { 'L', QS("del "), 0 } });
            if (!sd && f[size_t(sd_pre[2])])   // choice +/c +y +/n +/d +y +/t
                sd = SeqFind(b, n, { { 'L', QS("choice"), 0 }, { 'S', "", 0 }, { 'L', "/c", 0 }, { 'S', "", 0 }, { 'L', "y", 0 }, { 'S', "", 0 }, { 'L', "/n", 0 },
                                     { 'S', "", 0 }, { 'L', "/d", 0 }, { 'S', "", 0 }, { 'L', "y", 0 }, { 'S', "", 0 }, { 'L', "/t", 0 } });
            if (!sd && f[size_t(sd_pre[3])] && f[size_t(sd_pre[4])])   // cmd(.exe)? +/c +del
                sd = SeqFind(b, n, { { 'L', QS("cmd"), 0 }, { 'O', QS(".exe"), 0 }, { 'S', "", 0 }, { 'L', "/c", 0 }, { 'S', "", 0 }, { 'L', QS("del "), 0 } });
            if (sd) add(QS("SelfDelete"), QS("Self-delete"), true);
        }
        if (n < 50 * MB && Any(f, rc, 9)) add(QS("Recoil_Macro"), QS("Recoil macro"), true);
        if (n < 50 * MB && ((f[size_t(tk[0])] && (f[size_t(tk[1])] || f[size_t(tk[2])])) || (f[size_t(tk[3])] && f[size_t(tk[2])])))
            add(QS("Token_Stealer"), QS("Token stealer"), true);
        if (n < 30 * MB && f[size_t(ed_nt)] && f[size_t(ed_dos)] && CountCs(b, n, QS("This program cannot be run in DOS mode")) >= 2)
            add(QS("Embedded_Driver"), QS("Embedded driver"), true);
        if (n < 50 * MB && Any(f, authgg, 2)) add(QS("Loader_AuthGG"), QS("Loader (auth.gg)"), true);
        if (n < 50 * MB && Any(f, injt, 4)) add(QS("Injector_Tool"), QS("Injector (tool)"), true);
        if (n < 50 * MB && Any(f, dma, 3)) add(QS("DMA_Cheat"), QS("DMA cheat (hardware)"), true);
        if (n < 50 * MB && Any(f, avk, 5)) add(QS("AVKiller_S"), QS("Defender killer"), true);
        if (n < 50 * MB && Any(f, afr, 4)) add(QS("AntiForensic_S"), QS("Anti-forensic (timestamp)"), true);
        if (n < 50 * MB && Any(f, refl, 4)) add(QS("Injector_Reflective"), QS("Reflective DLL inject"), true);
        if (n < 50 * MB && Any(f, reclass, 3)) add(QS("Tool_ReClass"), QS("ReClass (memory tool)"), true);
        if (n < 50 * MB && Any(f, spft, 6)) add(QS("Spoofer_Terms"), QS("HWID spoofer"), true);
        if (n < 50 * MB && Any(f, mov, 5)) add(QS("Cheat_Movement"), QS("Movement cheat (bhop)"), true);
        if (n < 50 * MB && Any(f, antiss, 4)) add(QS("AntiSS_S"), QS("Process/window hider"), true);
        return hits;
    }

private:
    int dblClick_, llW_, clrRecent_;
    // FiveM_(b####_)?GTAProcess(.exe)
    static bool GtaProc(const uint8_t* b, size_t n, bool exe) {
        std::string tail = exe ? QS("gtaprocess.exe") : QS("gtaprocess");
        return SeqFind(b, n, { { 'L', QS("fivem_"), 0 }, { 'L', tail, 0 } }) ||
               SeqFind(b, n, { { 'L', QS("fivem_b"), 0 }, { 'D', "", 4 }, { 'L', "_" + tail, 0 } });
    }
};

}   // namespace qd
