// BamParser - arayüz. Sadece Windows'un kendi parçaları: Direct2D (çizim), DirectWrite (yazı), WIC (simgeler).
// Sürekli kare çizmez: yalnızca bir şey değişince (fare, tuş, tarama ilerlemesi) yeniden çizer.
#include "scan.h"
#include <d2d1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>
#include <thread>
#include <mutex>
#include <atomic>
#include <unordered_map>

// ---------------- Tarama (arka plan) ----------------
static std::mutex g_mx;                    // g_entries'i korur
static std::vector<Entry> g_entries;
static std::atomic<unsigned> g_ver{ 0 };   // g_entries her değiştiğinde artar
static std::atomic<bool> g_running{ false };
static std::atomic<int> g_done{ 0 }, g_total{ 0 };
static std::atomic<int> g_phase{ 0 };      // 0 BAM, 1 imza/kural/entropi, 2 bitti
static std::atomic<LONG> g_err{ 0 };
static HWND g_hwnd;
enum { TIMER_SCAN = 1, TIMER_TIP = 2, TIMER_ICONS = 3 };

static void ScanThread() {
    // Düşük öncelik: SS sırasında oyuncunun PC'sini / yayını kasmasın
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    LONG err;
    std::vector<Entry> es = ReadBam(err);
    {
        std::lock_guard<std::mutex> lk(g_mx);
        g_entries = es; g_err = err; g_ver++;
    }
    g_total = (int)es.size(); g_done = 0; g_phase = 1;
    std::atomic<size_t> next{ 0 };
    auto work = [&] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        for (size_t i; (i = next++) < es.size();) {
            std::string signer;
            Sig s = CheckSig(es[i].path, signer);
            FileScan fs = s == Sig::Deleted ? FileScan{} : ScanFile(es[i].path, s == Sig::Signed);
            std::lock_guard<std::mutex> lk(g_mx);
            auto& e = g_entries[i];
            e.sig = s; e.signer = signer; e.flags = fs.flags; e.entropy = fs.entropy;
            g_done++; g_ver++;
        }
    };
    std::vector<std::thread> ts;
    unsigned n = std::clamp(std::thread::hardware_concurrency() / 2, 2u, 6u);
    for (unsigned i = 0; i < n; i++) ts.emplace_back(work);
    for (auto& t : ts) t.join();
    g_phase = 2; g_ver++;
    g_running = false;
}
static void StartScan() {
    if (g_running.exchange(true)) return;
    g_phase = 0;
    std::thread(ScanThread).detach();
    SetTimer(g_hwnd, TIMER_SCAN, 100, nullptr);   // tarama sürerken saniyede en fazla 10 kez yenile
}

// ---------------- Renkler (Q mavisi) ----------------
static D2D1_COLOR_F Rgb(float r, float g, float b, float a = 1) { return { r, g, b, a }; }
static D2D1_COLOR_F Rgb8(int r, int g, int b) { return { r / 255.f, g / 255.f, b / 255.f, 1 }; }
static const D2D1_COLOR_F C_BG = Rgb(0.055f, 0.063f, 0.078f), C_PANEL = Rgb(0.078f, 0.090f, 0.114f), C_LINE = Rgb(0.137f, 0.157f, 0.200f),
                          C_TEXT = Rgb(0.90f, 0.91f, 0.94f), C_DIM = Rgb(0.56f, 0.59f, 0.66f), C_ACCENT = Rgb(0.29f, 0.51f, 1.0f),
                          C_RED = Rgb(0.94f, 0.32f, 0.37f), C_GREEN = Rgb(0.24f, 0.84f, 0.55f), C_AMBER = Rgb(0.96f, 0.65f, 0.14f),
                          C_HOVER = Rgb(0.11f, 0.125f, 0.16f), C_ROW_RED = Rgb8(90, 35, 35), C_ROW_SEL = Rgb8(32, 58, 112);
static D2D1_COLOR_F Alpha(D2D1_COLOR_F c, float a) { c.a = a; return c; }

static std::wstring W(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

// ---------------- UI'nin kendi kopyası (çizerken kilit yok) ----------------
struct Row {
    std::wstring time, name, path, sig, ent, signer, det, user, key;
    std::string hay;   // aramak için küçük harf
    D2D1_COLOR_F sigCol, entCol;
    Sig s; bool boot, generic, red;
    ULONGLONG t; double entropy;
};
static std::vector<Row> g_rows;
static int g_cUn, g_cDel, g_cBoot, g_cGen, g_cSigned;

static Row MakeRow(const Entry& e) {
    Row r;
    r.t = e.t; r.entropy = e.entropy;
    r.time = W(FmtTime(e.t)); r.name = W(e.name); r.path = e.path; r.signer = W(e.signer); r.user = W(e.user);
    r.key = r.path + L"|" + r.user;
    r.s = e.sig; r.boot = e.thisBoot; r.generic = !e.flags.empty();
    switch (e.sig) {
    case Sig::Signed:   r.sig = L"Signed";   r.sigCol = C_GREEN; break;
    case Sig::Unsigned: r.sig = L"Unsigned"; r.sigCol = C_AMBER; break;
    case Sig::Invalid:  r.sig = L"Invalid";  r.sigCol = C_RED;   break;
    case Sig::Deleted:  r.sig = L"Deleted";  r.sigCol = C_RED;   break;
    default:            r.sig = L"...";      r.sigCol = C_DIM;   break;
    }
    wchar_t b[16];
    if (e.entropy >= 0) { swprintf(b, 16, L"%.2f", e.entropy); r.ent = b; } else r.ent = L"-";
    r.entCol = e.entropy >= 7.2 ? C_AMBER : C_TEXT;
    std::string det;
    if (e.entropy > 7.8) det += "High entropy, ";   // bilgi amaçlı: imzalı paketli programlarda da çıkar, satırı kırmızı yapmaz
    for (auto& f : e.flags) det += f + ", ";
    if (det.size() > 1) det.resize(det.size() - 2); else det = "-";
    r.det = W(det);
    // imzasız, geçersiz imza, silinmiş ya da kurala takılmış: hepsi aynı kırmızı satır
    r.red = r.generic || e.sig == Sig::Deleted || e.sig == Sig::Unsigned || e.sig == Sig::Invalid;
    r.hay = LowerA(e.pathU8 + "|" + e.signer + "|" + e.user + "|" + det);
    return r;
}
static bool SyncRows() {   // veri değiştiyse kopyayı yenile
    static unsigned seen = ~0u;
    unsigned v = g_ver;
    if (v == seen) return false;
    std::lock_guard<std::mutex> lk(g_mx);
    seen = g_ver;
    g_rows.clear();
    g_cUn = g_cDel = g_cBoot = g_cGen = g_cSigned = 0;
    for (auto& e : g_entries) {
        g_rows.push_back(MakeRow(e));
        auto& r = g_rows.back();
        g_cUn += r.s == Sig::Unsigned || r.s == Sig::Invalid; g_cDel += r.s == Sig::Deleted; g_cBoot += r.boot; g_cGen += r.generic; g_cSigned += r.s == Sig::Signed;
    }
    wchar_t title[64];
    swprintf(title, 64, L"BamParser - %d files", (int)g_rows.size());
    SetWindowTextW(g_hwnd, title);
    return true;
}

// ---------------- Filtre + sıralama ----------------
static bool g_fUnsigned, g_fDeleted, g_fLogon, g_fYara;
static std::string g_query;
static int g_sortCol = 1;      // varsayılan: Last run, yeniden eskiye
static bool g_asc = false;
static std::vector<int> g_vis;
static std::wstring g_sel;     // seçili satırın yolu+kullanıcısı (sıra no Refresh sonrası kayıyor)

static bool Pass(const Row& r) {
    if (g_fUnsigned || g_fDeleted || g_fLogon || g_fYara) {   // işaretlilerden herhangi birine uyan
        bool ok = (g_fUnsigned && (r.s == Sig::Unsigned || r.s == Sig::Invalid)) || (g_fDeleted && r.s == Sig::Deleted) ||
                  (g_fLogon && r.boot) || (g_fYara && r.generic);
        if (!ok) return false;
    }
    return g_query.empty() || r.hay.find(g_query) != std::string::npos;
}
// Sütuna göre sırala: 0 File, 1 Last run, 2 Signature, 3 Entropy, 4 YARA, 5 Path, 6 Signer, 7 User
static void SortRows() {
    auto cmp = [](const Row& a, const Row& b) -> int {
        auto num = [](double x, double y) { return x < y ? -1 : x > y; };
        switch (g_sortCol) {
        case 0: return _wcsicmp(a.name.c_str(), b.name.c_str());
        case 1: return a.t < b.t ? -1 : a.t > b.t;
        case 2: return num((int)a.s, (int)b.s);
        case 3: return num(a.entropy, b.entropy);
        case 4: return _wcsicmp(a.det.c_str(), b.det.c_str());
        case 5: return _wcsicmp(a.path.c_str(), b.path.c_str());
        case 6: return _wcsicmp(a.signer.c_str(), b.signer.c_str());
        default: return _wcsicmp(a.user.c_str(), b.user.c_str());
        }
    };
    std::stable_sort(g_vis.begin(), g_vis.end(), [&](int x, int y) { int c = cmp(g_rows[x], g_rows[y]); return g_asc ? c < 0 : c > 0; });
}
static void Refilter() {
    g_vis.clear();
    for (int i = 0; i < (int)g_rows.size(); i++) if (Pass(g_rows[i])) g_vis.push_back(i);
    SortRows();
}

// ---------------- Direct2D / DirectWrite ----------------
static ID2D1Factory* g_d2d;
static IDWriteFactory* g_dw;
static IWICImagingFactory* g_wic;
static ID2D1HwndRenderTarget* g_rt;
static ID2D1SolidColorBrush* g_br;
static IDWriteTextFormat *g_fBase, *g_fTitle, *g_fSmall, *g_fTable;
static float g_scale = 1;   // ekran ölçeği (%150 = 1.5); çizim DIP biriminde, fare pikselde gelir
static HWND g_edit;
static HFONT g_editFont;
static HBRUSH g_editBrush;

// ---------------- BAM Check penceresi ----------------
struct ChkRow { std::wstring status, name, result, detail; D2D1_COLOR_F col; };
static std::vector<ChkRow> g_chk;
static int g_chkSel = 0, g_chkHover = -1;
static HWND g_chkWnd;
static ID2D1HwndRenderTarget* g_rtC;
static ID2D1SolidColorBrush* g_brC;

template <class T> static void Release(T*& p) { if (p) { p->Release(); p = nullptr; } }

static IDWriteTextFormat* MakeFormat(const wchar_t* family, DWRITE_FONT_WEIGHT weight, float size) {
    IDWriteTextFormat* f = nullptr;
    g_dw->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, L"en-us", &f);
    f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    IDWriteInlineObject* dots = nullptr;   // sığmayan yazı "..." ile biter
    g_dw->CreateEllipsisTrimmingSign(f, &dots);
    DWRITE_TRIMMING tr{ DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    f->SetTrimming(&tr, dots);
    if (dots) dots->Release();
    return f;
}
static float TextW(IDWriteTextFormat* f, const std::wstring& s) {
    IDWriteTextLayout* l = nullptr;
    float w = 0;
    if (SUCCEEDED(g_dw->CreateTextLayout(s.c_str(), (UINT32)s.size(), f, 10000, 100, &l))) {
        DWRITE_TEXT_METRICS m;
        if (SUCCEEDED(l->GetMetrics(&m))) w = m.widthIncludingTrailingWhitespace;
        l->Release();
    }
    return w;
}

// Simgeler: HICON -> WIC -> Direct2D bitmap (çizim hedefi yenilenirse önbellek boşaltılır)
static std::unordered_map<std::wstring, ID2D1Bitmap*> g_icons;
static ID2D1Bitmap* g_logo;
static int g_iconBudget;   // tek çizimde yüklenecek simge sayısı (takılmasın diye)
static bool g_iconsPending;
static ID2D1Bitmap* IconBitmap(HICON h) {
    if (!h || !g_rt) return nullptr;
    IWICBitmap* wb = nullptr;
    IWICFormatConverter* cv = nullptr;
    ID2D1Bitmap* bmp = nullptr;
    if (SUCCEEDED(g_wic->CreateBitmapFromHICON(h, &wb)) && SUCCEEDED(g_wic->CreateFormatConverter(&cv)) &&
        SUCCEEDED(cv->Initialize(wb, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeMedianCut)))
        g_rt->CreateBitmapFromWicBitmap(cv, nullptr, &bmp);
    Release(cv);
    Release(wb);
    return bmp;
}
static ID2D1Bitmap* FileIcon(const Row& r) {
    bool exists = r.s != Sig::Deleted;
    std::wstring key = exists ? r.path : L"";   // silinmişler için genel exe simgesi
    auto it = g_icons.find(key);
    if (it != g_icons.end()) return it->second;
    if (g_iconBudget <= 0) { g_iconsPending = true; return nullptr; }
    g_iconBudget--;
    SHFILEINFOW fi{};
    if (exists) SHGetFileInfoW(r.path.c_str(), 0, &fi, sizeof(fi), SHGFI_ICON | SHGFI_LARGEICON);
    if (!fi.hIcon) SHGetFileInfoW(L".exe", FILE_ATTRIBUTE_NORMAL, &fi, sizeof(fi), SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES);
    ID2D1Bitmap* b = IconBitmap(fi.hIcon);
    if (fi.hIcon) DestroyIcon(fi.hIcon);
    return g_icons[key] = b;
}
static void DropDeviceResources() {
    for (auto& [k, b] : g_icons) Release(b);
    g_icons.clear();
    Release(g_logo);
    Release(g_br);
    Release(g_rt);
}
static bool EnsureTarget() {
    if (g_rt) return true;
    RECT rc;
    GetClientRect(g_hwnd, &rc);
    auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96 * g_scale, 96 * g_scale);
    if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_hwnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rt))) return false;
    g_rt->CreateSolidColorBrush(C_TEXT, &g_br);
    HICON li = (HICON)LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, 64, 64, LR_DEFAULTCOLOR);
    g_logo = IconBitmap(li);
    if (li) DestroyIcon(li);
    return true;
}

// ---------------- Çizim yardımcıları ----------------
static D2D1_RECT_F R(float x, float y, float w, float h) { return { x, y, x + w, y + h }; }
static bool In(const D2D1_RECT_F& r, float x, float y) { return x >= r.left && x < r.right && y >= r.top && y < r.bottom; }
static void Fill(const D2D1_RECT_F& r, D2D1_COLOR_F c) { g_br->SetColor(c); g_rt->FillRectangle(r, g_br); }
static void FillRound(const D2D1_RECT_F& r, float rad, D2D1_COLOR_F c) { g_br->SetColor(c); g_rt->FillRoundedRectangle({ r, rad, rad }, g_br); }
static void StrokeRound(const D2D1_RECT_F& r, float rad, D2D1_COLOR_F c) {
    g_br->SetColor(c);
    g_rt->DrawRoundedRectangle({ { r.left + .5f, r.top + .5f, r.right - .5f, r.bottom - .5f }, rad, rad }, g_br, 1);
}
static void Text(const std::wstring& s, IDWriteTextFormat* f, const D2D1_RECT_F& r, D2D1_COLOR_F c) {
    g_br->SetColor(c);
    g_rt->DrawText(s.c_str(), (UINT32)s.size(), f, r, g_br, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}
static void TextCenter(const std::wstring& s, IDWriteTextFormat* f, const D2D1_RECT_F& r, D2D1_COLOR_F c) {
    f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
    Text(s, f, r, c);
    f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
}

// ---------------- Yerleşim (çizim ve fare aynı hesabı kullanır) ----------------
static const float kBarH = 44, kPad = 12, kRowH = 20, kHeadH = 24, kScrollW = 10, kFooterH = 24, kCtlH = 28;
static float g_colW[8] = { 230, 150, 80, 64, 230, 500, 190, 100 };
static const wchar_t* kColName[8] = { L"File", L"Last run", L"Signature", L"Entropy", L"YARA", L"Path", L"Signer", L"User" };
static float g_scrollY, g_scrollX;

struct Pill { const wchar_t* label; bool* on; int* count; D2D1_COLOR_F col; const wchar_t* tip; };
static Pill g_pills[4] = {
    { L"Unsigned", &g_fUnsigned, &g_cUn, C_RED, L"No valid digital signature (unsigned or invalid signature)." },
    { L"Deleted", &g_fDeleted, &g_cDel, C_RED, L"File is no longer at its path: deleted, moved, renamed\nor on a drive that is not connected now." },
    { L"Since logon", &g_fLogon, &g_cBoot, C_ACCENT, L"Executed since the user's last logon (blue dot after the name)." },
    { L"YARA", &g_fYara, &g_cGen, C_RED, L"Files matching a YARA rule." },
};
static std::wstring PillText(int i) { wchar_t t[64]; swprintf(t, 64, L"%ls  %d", g_pills[i].label, *g_pills[i].count); return t; }

struct Layout {
    float W, H;
    D2D1_RECT_F refresh, bamchk, search, pill[4], table, head, body, vbar, hbar, nors;
    float contentW, contentH;
    bool needV, needH;
};
static float ColX(int c) { float x = 0; for (int i = 0; i < c; i++) x += g_colW[i]; return x; }
static Layout Lay() {
    Layout L{};
    RECT rc;
    GetClientRect(g_hwnd, &rc);
    L.W = rc.right / g_scale; L.H = rc.bottom / g_scale;
    // tek üst çubuk: logo + başlık | arama | filtreler | ... | Refresh
    float cy = (kBarH - kCtlH) / 2;
    float bw = TextW(g_fBase, g_running ? L"Scanning..." : L"Refresh") + 32;
    L.refresh = R(L.W - kPad - bw, cy, bw, kCtlH);
    float cbw = TextW(g_fBase, L"BAM Check") + 28;
    L.bamchk = R(L.refresh.left - 8 - cbw, cy, cbw, kCtlH);
    float x = kPad + 30 + TextW(g_fTitle, L"BamParser") + 22;
    L.search = R(x, cy, 260, kCtlH);
    x = L.search.right + 12;
    for (int i = 0; i < 4; i++) {
        float w = TextW(g_fBase, PillText(i)) + 24;
        L.pill[i] = R(x, cy, w, kCtlH);
        x += w + 6;
    }
    float y = kBarH + 8;
    if (g_err == ERROR_ACCESS_DENIED || (g_err == ERROR_FILE_NOT_FOUND && g_phase > 0)) y += 24;
    // tablo
    L.table = { kPad, y, L.W - kPad, L.H - kFooterH - 6 };
    L.contentW = ColX(8);
    L.contentH = g_vis.size() * kRowH;
    float bodyH = L.table.bottom - L.table.top - kHeadH, bodyW = L.table.right - L.table.left;
    L.needH = L.contentW > bodyW;
    if (L.needH) bodyH -= kScrollW;
    L.needV = L.contentH > bodyH;
    if (L.needV) { bodyW -= kScrollW; if (!L.needH && L.contentW > bodyW) { L.needH = true; bodyH -= kScrollW; } }
    L.head = R(L.table.left, L.table.top, bodyW, kHeadH);
    L.body = R(L.table.left, L.table.top + kHeadH, bodyW, std::max(0.f, bodyH));
    L.vbar = R(L.body.right, L.body.top, kScrollW, L.body.bottom - L.body.top);
    L.hbar = R(L.body.left, L.body.bottom, bodyW, kScrollW);
    g_scrollY = std::clamp(g_scrollY, 0.f, std::max(0.f, L.contentH - (L.body.bottom - L.body.top)));
    g_scrollX = std::clamp(g_scrollX, 0.f, std::max(0.f, L.contentW - bodyW));
    // sağ alt: "made by Nors" (tıklanan kısım sadece "Nors")
    float wm = TextW(g_fTable, L"Nors");
    L.nors = R(L.W - kPad - wm, L.H - kFooterH, wm, kFooterH);
    return L;
}

// ---------------- Fare / etkileşim durumu ----------------
enum Kind { K_NONE, K_REFRESH, K_BAMCHK, K_PILL, K_HEAD, K_HDIV, K_ROW, K_NORS, K_VTHUMB, K_HTHUMB, K_VTRACK, K_HTRACK, K_MENU };
struct HitT { Kind k = K_NONE; int i = -1; bool operator==(const HitT& o) const { return k == o.k && i == o.i; } };
static HitT g_hover, g_press;
static float g_mx_, g_my_;         // fare (DIP)
static bool g_tip;                 // gecikmeli ipucu açık mı
static float g_dragStart, g_dragOrig;
static bool g_menu;                // sağ tık menüsü açık mı
static D2D1_RECT_F g_menuRect;
static std::wstring g_menuName, g_menuPath;

static D2D1_RECT_F ThumbV(const Layout& L) {
    float vh = L.body.bottom - L.body.top, th = std::max(24.f, vh * vh / std::max(L.contentH, 1.f));
    float y = L.body.top + (vh - th) * (g_scrollY / std::max(1.f, L.contentH - vh));
    return R(L.vbar.left + 2, y, kScrollW - 4, th);
}
static D2D1_RECT_F ThumbH(const Layout& L) {
    float vw = L.hbar.right - L.hbar.left, tw = std::max(24.f, vw * vw / std::max(L.contentW, 1.f));
    float x = L.hbar.left + (vw - tw) * (g_scrollX / std::max(1.f, L.contentW - vw));
    return R(x, L.hbar.top + 2, tw, kScrollW - 4);
}

static HitT HitTest(const Layout& L, float x, float y) {
    if (g_menu) return In(g_menuRect, x, y) ? HitT{ K_MENU, y < (g_menuRect.top + g_menuRect.bottom) / 2 ? 0 : 1 } : HitT{};
    if (In(L.refresh, x, y)) return { K_REFRESH, 0 };
    if (In(L.bamchk, x, y)) return { K_BAMCHK, 0 };
    for (int i = 0; i < 4; i++) if (In(L.pill[i], x, y)) return { K_PILL, i };
    if (In(L.nors, x, y)) return { K_NORS, 0 };
    if (L.needV) { if (In(ThumbV(L), x, y)) return { K_VTHUMB, 0 }; if (In(L.vbar, x, y)) return { K_VTRACK, 0 }; }
    if (L.needH) { if (In(ThumbH(L), x, y)) return { K_HTHUMB, 0 }; if (In(L.hbar, x, y)) return { K_HTRACK, 0 }; }
    if (In(L.head, x, y)) {
        float cx = x - L.head.left + g_scrollX;
        for (int c = 0; c < 8; c++) {
            float edge = ColX(c + 1);
            if (std::fabs(cx - edge) <= 4) return { K_HDIV, c };
            if (cx < edge) return { K_HEAD, c };
        }
        return {};
    }
    if (In(L.body, x, y)) {
        int k = int((y - L.body.top + g_scrollY) / kRowH);
        if (k >= 0 && k < (int)g_vis.size() && x - L.body.left + g_scrollX < L.contentW) return { K_ROW, k };
    }
    return {};
}

static void EnsureVisible(int k) {
    Layout L = Lay();
    float vh = L.body.bottom - L.body.top, top = k * kRowH;
    if (top < g_scrollY) g_scrollY = top;
    else if (top + kRowH > g_scrollY + vh) g_scrollY = top + kRowH - vh;
}
static int SelIndex() { for (int k = 0; k < (int)g_vis.size(); k++) if (g_rows[g_vis[k]].key == g_sel) return k; return -1; }

static void CopyText(const std::wstring& s) {
    if (!OpenClipboard(g_hwnd)) return;
    EmptyClipboard();
    if (HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (s.size() + 1) * sizeof(wchar_t))) {
        memcpy(GlobalLock(h), s.c_str(), (s.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(h);
        if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
    }
    CloseClipboard();
}

// ---------------- Çizim ----------------
static void Paint() {
    if (!EnsureTarget()) return;
    Layout L = Lay();
    g_iconBudget = 8; g_iconsPending = false;
    int ph = g_phase;
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);

    // --- Üst çubuk: logo + başlık | arama | filtreler | Refresh ---
    Fill(R(0, 0, L.W, kBarH), C_PANEL);
    Fill(R(0, kBarH, L.W, 1), C_LINE);
    float x = kPad;
    if (g_logo) g_rt->DrawBitmap(g_logo, R(x, (kBarH - 22) / 2, 22, 22));
    Text(L"BamParser", g_fTitle, R(x + 30, 0, 300, kBarH), C_TEXT);
    {
        bool hv = g_hover.k == K_REFRESH, pr = g_press.k == K_REFRESH && hv;
        D2D1_COLOR_F c = g_running ? Alpha(C_ACCENT, 0.5f) : pr ? Rgb(0.22f, 0.43f, 0.92f) : hv ? Rgb(0.38f, 0.58f, 1.0f) : C_ACCENT;
        FillRound(L.refresh, 5, c);
        TextCenter(g_running ? L"Scanning..." : L"Refresh", g_fBase, L.refresh, Rgb(1, 1, 1, g_running ? 0.7f : 1));
    }
    {
        bool hv = g_hover.k == K_BAMCHK, pr = g_press.k == K_BAMCHK && hv;
        FillRound(L.bamchk, 5, pr ? C_LINE : hv ? C_HOVER : C_PANEL);
        StrokeRound(L.bamchk, 5, hv ? C_ACCENT : C_LINE);
        TextCenter(L"BAM Check", g_fBase, L.bamchk, hv ? C_TEXT : C_DIM);
    }

    // --- Arama kutusu (yazı alanı Windows'un kendi kutusu) + filtreler ---
    FillRound(L.search, 5, C_BG);
    StrokeRound(L.search, 5, GetFocus() == g_edit ? C_ACCENT : C_LINE);
    for (int i = 0; i < 4; i++) {
        Pill& p = g_pills[i];
        bool on = *p.on, hv = g_hover.k == K_PILL && g_hover.i == i;
        FillRound(L.pill[i], 14, on ? Alpha(p.col, hv ? 0.30f : 0.22f) : hv ? C_HOVER : C_PANEL);
        StrokeRound(L.pill[i], 14, on ? p.col : C_LINE);
        TextCenter(PillText(i), g_fBase, L.pill[i], on ? p.col : (*p.count ? C_TEXT : C_DIM));
    }
    if (g_err == ERROR_ACCESS_DENIED) Text(L"Access denied. Run BamParser as administrator.", g_fBase, R(kPad, L.table.top - 24, 900, 22), C_RED);
    else if (g_err == ERROR_FILE_NOT_FOUND && ph > 0) Text(L"No BAM data on this system.", g_fBase, R(kPad, L.table.top - 24, 900, 22), C_RED);

    // --- Tablo başlığı ---
    Fill(L.head, C_PANEL);
    g_rt->PushAxisAlignedClip(L.head, D2D1_ANTIALIAS_MODE_ALIASED);
    for (int c = 0; c < 8; c++) {
        float cx = L.head.left + ColX(c) - g_scrollX;
        if (g_hover.k == K_HEAD && g_hover.i == c) Fill(R(cx, L.head.top, g_colW[c], kHeadH), Rgb(1, 1, 1, 0.04f));
        std::wstring t = kColName[c];
        if (c == g_sortCol) t += g_asc ? L"  \u25B2" : L"  \u25BC";
        Text(t, g_fTable, R(cx + 8, L.head.top, g_colW[c] - 16, kHeadH), C_DIM);
        if ((g_hover.k == K_HDIV || g_press.k == K_HDIV) && (g_press.k == K_HDIV ? g_press.i : g_hover.i) == c)
            Fill(R(cx + g_colW[c] - 1, L.head.top + 4, 2, kHeadH - 8), C_ACCENT);
    }
    g_rt->PopAxisAlignedClip();

    // --- Satırlar (sadece görünenler) ---
    g_rt->PushAxisAlignedClip(L.body, D2D1_ANTIALIAS_MODE_ALIASED);
    if (g_vis.empty() && ph > 0)
        Text(g_rows.empty() ? L"No programs in BAM yet." : L"No files match. Clear the search or filters.", g_fTable, R(L.body.left + 8, L.body.top, 600, kRowH), C_DIM);
    int first = std::max(0, int(g_scrollY / kRowH)), last = std::min<int>((int)g_vis.size(), int((g_scrollY + (L.body.bottom - L.body.top)) / kRowH) + 1);
    float rowW = std::max(L.contentW - g_scrollX, L.body.right - L.body.left);
    for (int k = first; k < last; k++) {
        const Row& r = g_rows[g_vis[k]];
        float y = L.body.top + k * kRowH - g_scrollY, x0 = L.body.left - g_scrollX;
        bool sel = r.key == g_sel, del = r.s == Sig::Deleted;
        // düz, dolu satır rengi (yarı saydam değil, arada çizgi yok)
        if (sel) Fill(R(L.body.left, y, rowW, kRowH), C_ROW_SEL);
        else if (r.red) Fill(R(L.body.left, y, rowW, kRowH), C_ROW_RED);
        if (g_hover.k == K_ROW && g_hover.i == k && !g_menu) Fill(R(L.body.left, y, rowW, kRowH), Rgb(1, 1, 1, 0.055f));
        D2D1_COLOR_F base = del ? C_DIM : C_TEXT;

        // 1. sütun: simge + ad (+ bu oturumda çalıştıysa mavi nokta)
        if (ID2D1Bitmap* ic = FileIcon(r)) g_rt->DrawBitmap(ic, R(x0 + 8, y + (kRowH - 16) / 2, 16, 16), del ? 0.45f : 1.f);
        float nameX = x0 + 8 + 23, nameW = g_colW[0] - 16 - 23;
        Text(r.name, g_fTable, R(nameX, y, nameW, kRowH), r.red ? C_RED : base);
        if (r.boot) {
            float tw = TextW(g_fTable, r.name);
            if (tw + 8 < nameW) { g_br->SetColor(C_ACCENT); g_rt->FillEllipse(D2D1::Ellipse({ nameX + tw + 7, y + kRowH / 2 }, 2.5f, 2.5f), g_br); }
        }
        const std::wstring* cell[7] = { &r.time, &r.sig, &r.ent, &r.det, &r.path, &r.signer, &r.user };
        D2D1_COLOR_F col[7] = { C_DIM, r.sigCol, r.entCol, r.det == L"-" ? C_DIM : C_RED, base, base, C_DIM };
        for (int c = 1; c < 8; c++) {
            float cx = x0 + ColX(c);
            if (cx > L.body.right || cx + g_colW[c] < L.body.left) continue;
            Text(*cell[c - 1], g_fTable, R(cx + 8, y, g_colW[c] - 16, kRowH), del ? C_DIM : col[c - 1]);
        }
    }
    g_rt->PopAxisAlignedClip();

    // --- Kaydırma çubukları ---
    auto thumbCol = [](Kind k) { return g_press.k == k ? C_ACCENT : g_hover.k == k ? Rgb(0.26f, 0.29f, 0.36f) : Rgb(0.20f, 0.22f, 0.28f); };
    if (L.needV) FillRound(ThumbV(L), 3, thumbCol(K_VTHUMB));
    if (L.needH) FillRound(ThumbH(L), 3, thumbCol(K_HTHUMB));

    // --- Alt durum çubuğu: durum + sayılar | made by Nors ---
    Fill(R(0, L.H - kFooterH, L.W, kFooterH), C_PANEL);
    Fill(R(0, L.H - kFooterH, L.W, 1), C_LINE);
    {
        wchar_t st[200];
        if (ph == 0) swprintf(st, 200, L"Reading BAM...");
        else if (ph == 1) swprintf(st, 200, L"Scanning %d / %d", g_done.load(), g_total.load());
        else swprintf(st, 200, L"Showing %d / %d   |   %d signed   |   %d unsigned   |   %d deleted   |   %d flagged", (int)g_vis.size(), (int)g_rows.size(),
                      g_cSigned, g_cUn, g_cDel, g_cGen);
        Text(st, g_fSmall, R(kPad, L.H - kFooterH, L.W - 260, kFooterH), C_DIM);
    }
    // --- Sağ alt: made by Nors (Nors -> GitHub) ---
    float wb = TextW(g_fTable, L"made by ");
    Text(L"made by ", g_fTable, R(L.nors.left - wb, L.nors.top, wb + 1, L.nors.bottom - L.nors.top), C_DIM);
    Text(L"Nors", g_fTable, R(L.nors.left, L.nors.top, L.nors.right - L.nors.left + 2, L.nors.bottom - L.nors.top), C_ACCENT);
    if (g_hover.k == K_NORS) Fill(R(L.nors.left, L.nors.bottom - 5, L.nors.right - L.nors.left, 1), C_ACCENT);

    // --- Sağ tık menüsü ---
    if (g_menu) {
        FillRound(g_menuRect, 6, C_PANEL);
        StrokeRound(g_menuRect, 6, C_LINE);
        const wchar_t* items[2] = { L"Copy name", L"Copy path" };
        for (int i = 0; i < 2; i++) {
            D2D1_RECT_F ir = R(g_menuRect.left + 4, g_menuRect.top + 4 + i * 26, g_menuRect.right - g_menuRect.left - 8, 26);
            if (g_hover.k == K_MENU && g_hover.i == i) FillRound(ir, 4, Alpha(C_ACCENT, 0.30f));
            Text(items[i], g_fTable, R(ir.left + 10, ir.top, ir.right - ir.left - 20, 26), C_TEXT);
        }
    }

    // --- İpucu ---
    std::wstring tip;
    if (g_hover.k == K_NORS) tip = L"github.com/norsdev1";
    else if (g_tip && g_hover.k == K_PILL) tip = g_pills[g_hover.i].tip;
    else if (g_tip && g_hover.k == K_ROW && g_hover.i < (int)g_vis.size()) {
        float cx = g_mx_ - L.body.left + g_scrollX;
        if (cx >= ColX(5) && cx < ColX(6)) tip = g_rows[g_vis[g_hover.i]].path;
    }
    if (!tip.empty()) {
        IDWriteTextLayout* tl = nullptr;
        if (SUCCEEDED(g_dw->CreateTextLayout(tip.c_str(), (UINT32)tip.size(), g_fTable, 900, 400, &tl))) {
            tl->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            DWRITE_TEXT_METRICS m;
            tl->GetMetrics(&m);
            float tw = m.widthIncludingTrailingWhitespace + 20, th = m.height + 12;
            float tx = std::max(4.f, std::min(g_mx_ + 14, L.W - tw - 4)), ty = g_my_ + 20;
            if (ty + th > L.H - 4) ty = g_my_ - th - 6;
            D2D1_RECT_F box = R(tx, ty, tw, th);
            FillRound(box, 6, C_PANEL);
            StrokeRound(box, 6, C_LINE);
            g_br->SetColor(C_TEXT);
            g_rt->DrawTextLayout({ tx + 10, ty + 6 }, tl, g_br);
            tl->Release();
        }
    }

    if (g_rt->EndDraw() == D2DERR_RECREATE_TARGET) DropDeviceResources();
    if (g_iconsPending) SetTimer(g_hwnd, TIMER_ICONS, 16, nullptr);   // kalan simgeleri sonraki çizimlerde yükle
}

// ---------------- Arama kutusu ----------------
static void PlaceEdit() {
    Layout L = Lay();
    int h = int(std::round(18 * g_scale));
    SetWindowPos(g_edit, nullptr, int((L.search.left + 12) * g_scale), int(((L.search.top + L.search.bottom) / 2) * g_scale) - h / 2,
                 int((L.search.right - L.search.left - 24) * g_scale), h, SWP_NOZORDER | SWP_NOACTIVATE);
}
static void MakeEditFont() {
    if (g_editFont) DeleteObject(g_editFont);
    g_editFont = CreateFontW(-int(std::round(14 * g_scale)), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_editFont, TRUE);
}
static LRESULT CALLBACK EditProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    if (m == WM_KEYDOWN) {
        if (w == VK_ESCAPE) { SetWindowTextW(h, L""); return 0; }
        if (w == VK_DOWN || w == VK_TAB || w == VK_F5) { SetFocus(g_hwnd); if (w != VK_TAB) PostMessageW(g_hwnd, WM_KEYDOWN, w, l); return 0; }
    }
    if (m == WM_CHAR && (w == VK_ESCAPE || w == VK_TAB)) return 0;
    if (m == WM_SETFOCUS || m == WM_KILLFOCUS) InvalidateRect(g_hwnd, nullptr, FALSE);   // kutunun mavi çerçevesi
    return DefSubclassProc(h, m, w, l);
}

// ---------------- Pencere ----------------
static void Redraw() { InvalidateRect(g_hwnd, nullptr, FALSE); }
static void SetHover(HitT h) {
    if (h == g_hover) return;
    g_hover = h;
    g_tip = false;
    KillTimer(g_hwnd, TIMER_TIP);
    if (h.k == K_PILL || h.k == K_ROW) SetTimer(g_hwnd, TIMER_TIP, 450, nullptr);
    Redraw();
}
static void MoveSel(int to) {
    if (g_vis.empty()) return;
    to = std::clamp(to, 0, (int)g_vis.size() - 1);
    g_sel = g_rows[g_vis[to]].key;
    EnsureVisible(to);
    Redraw();
}
static void Mouse(LPARAM l) { g_mx_ = GET_X_LPARAM(l) / g_scale; g_my_ = GET_Y_LPARAM(l) / g_scale; }

// ---------------- BAM Check penceresi: çizim + pencere ----------------
static const float kcP = 10, kcHdr = 26, kcRow = 26, kcStatus = 72, kcCheck = 300;
static bool EnsureTargetC() {
    if (g_rtC) return true;
    if (!g_chkWnd) return false;
    RECT rc; GetClientRect(g_chkWnd, &rc);
    auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(), 96 * g_scale, 96 * g_scale);
    if (FAILED(g_d2d->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(g_chkWnd, D2D1::SizeU(rc.right, rc.bottom)), &g_rtC))) return false;
    g_rtC->CreateSolidColorBrush(C_TEXT, &g_brC);
    return true;
}
static void PaintChk() {
    if (!EnsureTargetC()) return;
    RECT rc; GetClientRect(g_chkWnd, &rc);
    float W = rc.right / g_scale, H = rc.bottom / g_scale;
    auto saveRt = g_rt; auto saveBr = g_br;            // yardımcılar g_rt/g_br kullanıyor; geçici olarak bu pencereninkine çevir
    g_rt = g_rtC; g_br = g_brC;
    g_rt->BeginDraw();
    g_rt->SetTransform(D2D1::Matrix3x2F::Identity());
    g_rt->Clear(C_BG);
    int n = (int)g_chk.size();
    float tblLeft = kcP, tblTop = kcP, tblW = W - 2 * kcP, tblH = kcHdr + n * kcRow + 6;
    Fill(R(tblLeft, tblTop, tblW, tblH), C_PANEL);
    const wchar_t* heads[3] = { L"Status", L"Check", L"Result" };
    float hx[3] = { tblLeft + 10, tblLeft + kcStatus, tblLeft + kcStatus + kcCheck };
    float hw[3] = { kcStatus - 10, kcCheck - 10, tblW - kcStatus - kcCheck - 10 };
    for (int i = 0; i < 3; i++) Text(heads[i], g_fTable, R(hx[i], tblTop, hw[i], kcHdr), C_DIM);
    Fill(R(tblLeft, tblTop + kcHdr, tblW, 1), C_LINE);
    for (int i = 0; i < n; i++) {
        float y = tblTop + kcHdr + i * kcRow;
        if (i == g_chkSel) Fill(R(tblLeft, y, tblW, kcRow), Rgb(1, 1, 1, 0.04f));
        else if (i == g_chkHover) Fill(R(tblLeft, y, tblW, kcRow), Rgb(1, 1, 1, 0.02f));
        ChkRow& r = g_chk[i];
        Text(r.status, g_fTable, R(hx[0], y, hw[0], kcRow), r.col);
        Text(r.name, g_fTable, R(hx[1], y, hw[1], kcRow), r.col);
        Text(r.result, g_fTable, R(hx[2], y, hw[2], kcRow), r.col);
    }
    float dTop = tblTop + tblH + 10, dLeft = tblLeft;
    Fill(R(dLeft, dTop, tblW, std::max(0.f, H - dTop - kcP)), C_PANEL);
    if (g_chkSel >= 0 && g_chkSel < n) {
        const std::wstring& d = g_chk[g_chkSel].detail;
        float ly = dTop + 8;
        size_t p = 0;
        while (p <= d.size()) {
            size_t nl = d.find(L'\n', p);
            std::wstring ln = d.substr(p, (nl == std::wstring::npos ? d.size() : nl) - p);
            while (!ln.empty() && ln.back() == L'\r') ln.pop_back();
            Text(ln, g_fTable, R(dLeft + 12, ly, tblW - 24, 18), ln.find(L'-') == 0 ? C_LINE : C_TEXT);
            ly += 18;
            if (nl == std::wstring::npos) break;
            p = nl + 1;
        }
    }
    if (g_rt->EndDraw() == D2DERR_RECREATE_TARGET) { Release(g_brC); Release(g_rtC); }
    g_rt = saveRt; g_br = saveBr;
}
static int ChkRowAt(float my) {
    int n = (int)g_chk.size();
    float y0 = kcP + kcHdr;
    int i = int((my - y0) / kcRow);
    return (my >= y0 && i >= 0 && i < n) ? i : -1;
}
static LRESULT CALLBACK ChkProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_PAINT: { PAINTSTRUCT ps; BeginPaint(h, &ps); PaintChk(); EndPaint(h, &ps); return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: if (g_rtC) g_rtC->Resize(D2D1::SizeU(LOWORD(l), HIWORD(l))); InvalidateRect(h, nullptr, FALSE); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize = { LONG(520 * g_scale), LONG(280 * g_scale) }; return 0;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t);
        int i = ChkRowAt(GET_Y_LPARAM(l) / g_scale);
        if (i != g_chkHover) { g_chkHover = i; InvalidateRect(h, nullptr, FALSE); }
        return 0;
    }
    case WM_MOUSELEAVE: if (g_chkHover != -1) { g_chkHover = -1; InvalidateRect(h, nullptr, FALSE); } return 0;
    case WM_LBUTTONDOWN: {
        int i = ChkRowAt(GET_Y_LPARAM(l) / g_scale);
        if (i >= 0 && i != g_chkSel) { g_chkSel = i; InvalidateRect(h, nullptr, FALSE); }
        return 0;
    }
    case WM_KEYDOWN:
        if (w == VK_ESCAPE) { DestroyWindow(h); return 0; }
        if ((w == VK_UP || w == VK_DOWN) && !g_chk.empty()) {
            g_chkSel = std::clamp(g_chkSel + (w == VK_DOWN ? 1 : -1), 0, (int)g_chk.size() - 1);
            InvalidateRect(h, nullptr, FALSE);
        }
        return 0;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: Release(g_brC); Release(g_rtC); g_chkWnd = nullptr; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void OpenChkWindow() {
    std::vector<Entry> snap;
    { std::lock_guard<std::mutex> lk(g_mx); snap = g_entries; }
    g_chk.clear();
    for (auto& c : RunBamChecks(snap)) {
        ChkRow r;
        r.status = c.status == 0 ? L"OK" : c.status == 1 ? L"FAIL" : L"WARN";
        r.name = W(c.name); r.result = W(c.result); r.detail = W(c.detail);
        r.col = c.status == 0 ? C_GREEN : c.status == 1 ? C_RED : C_AMBER;
        g_chk.push_back(std::move(r));
    }
    g_chkSel = 0; g_chkHover = -1;
    if (g_chkWnd) { InvalidateRect(g_chkWnd, nullptr, FALSE); SetForegroundWindow(g_chkWnd); return; }
    HINSTANCE inst = (HINSTANCE)GetWindowLongPtrW(g_hwnd, GWLP_HINSTANCE);
    g_chkWnd = CreateWindowExW(0, L"BamChk", L"BAM Bypass Checks", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                               CW_USEDEFAULT, CW_USEDEFAULT, int(700 * g_scale), int(360 * g_scale), g_hwnd, nullptr, inst, nullptr);
    if (!g_chkWnd) return;
    BOOL dark = TRUE; DwmSetWindowAttribute(g_chkWnd, 20, &dark, sizeof(dark));
    ShowWindow(g_chkWnd, SW_SHOW); UpdateWindow(g_chkWnd);
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_PAINT: { PAINTSTRUCT ps; BeginPaint(h, &ps); Paint(); EndPaint(h, &ps); return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_SIZE:
        if (g_rt) g_rt->Resize(D2D1::SizeU(LOWORD(l), HIWORD(l)));
        if (g_edit) PlaceEdit();
        Redraw();
        return 0;
    case WM_DPICHANGED: {
        g_scale = HIWORD(w) / 96.f;
        DropDeviceResources();
        MakeEditFont();
        auto* r = (RECT*)l;
        SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        PlaceEdit();
        return 0;
    }
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize = { LONG(1100 * g_scale), LONG(480 * g_scale) }; return 0;
    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)w, RGB(230, 232, 240));
        SetBkColor((HDC)w, RGB(20, 23, 29));
        return (LRESULT)g_editBrush;
    case WM_COMMAND:
        if ((HWND)l == g_edit && HIWORD(w) == EN_CHANGE) {
            int n = GetWindowTextLengthW(g_edit);
            std::wstring t(n + 1, L'\0');
            GetWindowTextW(g_edit, t.data(), n + 1);
            t.resize(n);
            std::string u(WideCharToMultiByte(CP_UTF8, 0, t.c_str(), n, nullptr, 0, nullptr, nullptr), '\0');
            WideCharToMultiByte(CP_UTF8, 0, t.c_str(), n, u.data(), (int)u.size(), nullptr, nullptr);
            g_query = LowerA(u);
            g_scrollY = 0;
            Refilter();
            Redraw();
        }
        return 0;
    case WM_TIMER:
        if (w == TIMER_SCAN) {
            bool changed = SyncRows();
            if (changed) Refilter();
            if (changed || g_phase == 1) Redraw();            // yeni satır ya da ilerleme sayacı
            if (!g_running && !changed) KillTimer(h, TIMER_SCAN);   // tarama bitti ve son veri alındı
        } else if (w == TIMER_TIP) { KillTimer(h, TIMER_TIP); g_tip = true; Redraw(); }
        else if (w == TIMER_ICONS) { KillTimer(h, TIMER_ICONS); Redraw(); }
        return 0;
    case WM_MOUSEMOVE: {
        Mouse(l);
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 };
        TrackMouseEvent(&t);
        Layout L = Lay();
        if (g_press.k == K_HDIV) { g_colW[g_press.i] = std::max(40.f, g_dragOrig + (g_mx_ - g_dragStart)); Redraw(); return 0; }
        if (g_press.k == K_VTHUMB) {
            float vh = L.body.bottom - L.body.top, th = std::max(24.f, vh * vh / std::max(L.contentH, 1.f));
            g_scrollY = g_dragOrig + (g_my_ - g_dragStart) * (L.contentH - vh) / std::max(1.f, vh - th);
            Redraw(); return 0;
        }
        if (g_press.k == K_HTHUMB) {
            float vw = L.hbar.right - L.hbar.left, tw = std::max(24.f, vw * vw / std::max(L.contentW, 1.f));
            g_scrollX = g_dragOrig + (g_mx_ - g_dragStart) * (L.contentW - vw) / std::max(1.f, vw - tw);
            Redraw(); return 0;
        }
        HitT ht = HitTest(L, g_mx_, g_my_);
        if (ht == g_hover && ht.k == K_ROW && g_tip) Redraw();   // yol ipucu fareyle birlikte hareket eder
        SetHover(ht);
        return 0;
    }
    case WM_MOUSELEAVE: if (!g_press.k) SetHover({}); return 0;
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) {
            Kind k = g_press.k ? g_press.k : g_hover.k;
            SetCursor(LoadCursorW(nullptr, k == K_HDIV ? IDC_SIZEWE : (k == K_NORS || k == K_REFRESH || k == K_BAMCHK || k == K_PILL) ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: {
        Mouse(l);
        Layout L = Lay();
        HitT ht = HitTest(L, g_mx_, g_my_);
        if (g_menu) {
            g_menu = false;
            if (ht.k == K_MENU) CopyText(ht.i == 0 ? g_menuName : g_menuPath);
            SetHover(HitTest(Lay(), g_mx_, g_my_));
            Redraw();
            return 0;
        }
        SetFocus(h);
        g_press = ht;
        SetCapture(h);
        if (ht.k == K_HDIV) { g_dragStart = g_mx_; g_dragOrig = g_colW[ht.i]; }
        else if (ht.k == K_VTHUMB) { g_dragStart = g_my_; g_dragOrig = g_scrollY; }
        else if (ht.k == K_HTHUMB) { g_dragStart = g_mx_; g_dragOrig = g_scrollX; }
        else if (ht.k == K_VTRACK) g_scrollY += (g_my_ < ThumbV(L).top ? -1 : 1) * (L.body.bottom - L.body.top);
        else if (ht.k == K_HTRACK) g_scrollX += (g_mx_ < ThumbH(L).left ? -1 : 1) * (L.body.right - L.body.left);
        else if (ht.k == K_ROW) g_sel = g_rows[g_vis[ht.i]].key;
        Redraw();
        return 0;
    }
    case WM_LBUTTONUP: {
        Mouse(l);
        HitT pressed = g_press;
        g_press = {};
        ReleaseCapture();
        HitT ht = HitTest(Lay(), g_mx_, g_my_);
        if (ht == pressed) {
            if (ht.k == K_REFRESH && !g_running) StartScan();
            else if (ht.k == K_BAMCHK) OpenChkWindow();
            else if (ht.k == K_PILL) { *g_pills[ht.i].on = !*g_pills[ht.i].on; g_scrollY = 0; Refilter(); }
            else if (ht.k == K_HEAD) {   // aynı başlık: ters çevir; yeni başlık: Last run yeniden eskiye, diğerleri A-Z
                if (g_sortCol == ht.i) g_asc = !g_asc;
                else { g_sortCol = ht.i; g_asc = ht.i != 1; }
                SortRows();
            } else if (ht.k == K_NORS) ShellExecuteW(nullptr, L"open", L"https://github.com/norsdev1", nullptr, nullptr, SW_SHOWNORMAL);
        }
        SetHover(ht);
        Redraw();
        return 0;
    }
    case WM_RBUTTONDOWN: {
        Mouse(l);
        g_menu = false;
        Layout L = Lay();
        HitT ht = HitTest(L, g_mx_, g_my_);
        if (ht.k == K_ROW) {
            const Row& r = g_rows[g_vis[ht.i]];
            g_sel = r.key;
            g_menuName = r.name; g_menuPath = r.path;
            float mw = 150, mh = 2 * 26 + 8;
            g_menuRect = R(std::min(g_mx_, L.W - mw - 4), std::min(g_my_, L.H - mh - 4), mw, mh);
            g_menu = true;
        }
        SetHover(HitTest(L, g_mx_, g_my_));
        Redraw();
        return 0;
    }
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {
        float d = GET_WHEEL_DELTA_WPARAM(w) / 120.f;
        bool horiz = m == WM_MOUSEHWHEEL || (GET_KEYSTATE_WPARAM(w) & MK_SHIFT);
        if (horiz) g_scrollX += (m == WM_MOUSEHWHEEL ? d : -d) * 60;
        else g_scrollY -= d * 3 * kRowH;
        g_menu = false;
        g_tip = false;
        Lay();   // kaydırmayı sınırla
        Redraw();
        return 0;
    }
    case WM_KEYDOWN: {
        bool ctrl = GetKeyState(VK_CONTROL) < 0;
        int k = SelIndex();
        Layout L = Lay();
        int page = std::max(1, int((L.body.bottom - L.body.top) / kRowH) - 1);
        switch (w) {
        case VK_ESCAPE: if (g_menu) { g_menu = false; Redraw(); } return 0;
        case VK_F5: if (!g_running) StartScan(); Redraw(); return 0;
        case VK_TAB: SetFocus(g_edit); return 0;
        case 'F': if (ctrl) { SetFocus(g_edit); SendMessageW(g_edit, EM_SETSEL, 0, -1); } return 0;
        case 'C': if (ctrl && k >= 0) CopyText(g_rows[g_vis[k]].path); return 0;
        case VK_UP: MoveSel(k < 0 ? 0 : k - 1); return 0;
        case VK_DOWN: MoveSel(k < 0 ? 0 : k + 1); return 0;
        case VK_PRIOR: MoveSel(k < 0 ? 0 : k - page); return 0;
        case VK_NEXT: MoveSel(k < 0 ? 0 : k + page); return 0;
        case VK_HOME: MoveSel(0); return 0;
        case VK_END: MoveSel((int)g_vis.size() - 1); return 0;
        }
        break;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // boş kart okuyucu vb. için "Disk yok" penceresi açılmasın
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);               // dosya simgeleri ve WIC için
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_d2d);
    DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)&g_dw);
    CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&g_wic));
    if (!g_d2d || !g_dw || !g_wic) { MessageBoxW(nullptr, L"Could not start Direct2D.", L"BamParser", MB_ICONERROR); return 1; }
    // Windows'un kendi yazı tipi; DirectWrite ClearType ile çizer
    g_fBase = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.5f);
    g_fTitle = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 15);
    g_fSmall = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 12.5f);
    g_fTable = MakeFormat(L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, 13.5f);

    WNDCLASSEXW wc{ sizeof(wc), CS_DBLCLKS, WndProc, 0, 0, inst, LoadIconW(inst, MAKEINTRESOURCEW(1)), LoadCursorW(nullptr, IDC_ARROW), nullptr, nullptr, L"BamParser", nullptr };
    RegisterClassExW(&wc);
    WNDCLASSEXW cc{ sizeof(cc), CS_DBLCLKS, ChkProc, 0, 0, inst, LoadIconW(inst, MAKEINTRESOURCEW(1)), LoadCursorW(nullptr, IDC_ARROW), nullptr, nullptr, L"BamChk", nullptr };
    RegisterClassExW(&cc);
    HDC sdc = GetDC(nullptr);
    g_scale = GetDeviceCaps(sdc, LOGPIXELSX) / 96.f;   // ana ekranın ölçeği; pencere açılınca kendi ekranına göre güncellenir
    ReleaseDC(nullptr, sdc);
    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"BamParser", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                             int(1400 * g_scale), int(780 * g_scale), nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) return 1;
    if (UINT dpi = GetDpiForWindow(g_hwnd)) g_scale = dpi / 96.f;
    BOOL dark = TRUE;   // koyu başlık çubuğu (Win10 20H1+ / Win11)
    DwmSetWindowAttribute(g_hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));

    g_editBrush = CreateSolidBrush(RGB(20, 23, 29));
    g_edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 10, 10, g_hwnd, nullptr, inst, nullptr);
    MakeEditFont();
    SendMessageW(g_edit, EM_SETCUEBANNER, TRUE, (LPARAM)L"Search by name, path, signer or rule");
    SetWindowSubclass(g_edit, EditProc, 1, 0);
    PlaceEdit();

    ShowWindow(g_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(g_hwnd);
    StartScan();
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    ExitProcess(0);   // tarama thread'i hâlâ çalışıyor olabilir
}
