/* Saved as UTF-8 with BOM so that every compiler reads the letters correctly. */
#include "lang.h"
#include <commctrl.h>
#include <string.h>
#include <stdlib.h>

/* English (without & and shortcut text) -> Turkish. Format strings must keep
   the same % fields in the same order. */
static const struct { const wchar_t *en, *tr; } g_tr[] = {
    { L"File", L"Dosya" },
    { L"Edit", L"Düzen" },
    { L"View", L"Görünüm" },
    { L"Jail", L"Kısıtlama" },
    { L"Config", L"Ayarlar" },
    { L"Help", L"Yardım" },
    { L"Open Target...", L"Hedef &Aç..." },
    { L"Launch", L"&Başlat" },
    { L"Save Log...", L"Logu &Kaydet..." },
    { L"Save Summary Report...", L"&Özet Raporu Kaydet..." },
    { L"Terminate Target", L"Hedefi &Sonlandır" },
    { L"Exit", L"Çı&kış" },
    { L"Clear Log", L"Logu &Temizle" },
    { L"Find...", L"&Bul..." },
    { L"Suspend Target", L"Hedefi &Duraklat" },
    { L"Resume Target", L"Hedefi &Devam Ettir" },
    { L"Filter", L"&Filtre" },
    { L"Process", L"Process" },
    { L"Memory", L"Bellek" },
    { L"Registry", L"Registry" },
    { L"Network", L"Ağ" },
    { L"Module", L"Modül" },
    { L"Crypto", L"Kripto" },
    { L"General", L"Genel" },
    { L"Memory Viewer", L"&Bellek Görüntüleyici" },
    { L"String Scanner", L"&Metin Tarayıcı" },
    { L"Stack View", L"&Stack Görünümü" },
    { L"Module Map", L"M&odül Haritası" },
    { L"Disassembly", L"&Disassembly" },
    { L"Scan for Hidden Code", L"&Gizli Kod Tara" },
    { L"Sandbox Report", L"&Davranış Raporu" },
    { L"Debug Logging", L"&Hata Ayıklama Logu" },
    { L"Policies...", L"&Politikalar..." },
    { L"Rules...", L"&Kurallar..." },
    { L"Log Font...", L"Log &Yazı Tipi..." },
    { L"Auto Dump...", L"&Otomatik Döküm..." },
    { L"Auto Scroll", L"Otomatik &Kaydırma" },
    { L"Buffer Capture", L"&Veri İçeriğini Yakala" },
    { L"Trim Noise", L"&Tekrarları Azalt" },
    { L"Open disasm on log double-click", L"Logda çift tıklayınca disassembly aç" },
    { L"Break at OEP", L"&Giriş Noktasında (OEP) Dur" },
    { L"Silence Boring APIs (next run)", L"&Sıradan API'leri Sustur (sonraki çalıştırma)" },
    { L"Save Window Position", L"&Pencere Konumunu Kaydet" },
    { L"Save Settings", L"&Ayarları Kaydet" },
    { L"About Remora Hook...", L"&Remora Hook Hakkında..." },
    { L"Condition...", L"Koşul..." },
    { L"Allow", L"İzin Ver" },
    { L"Log", L"Logla" },
    { L"Ask", L"Sor" },
    { L"Block", L"Engelle" },
    { L"Allow All", L"Hep İzin Ver" },
    { L"Stack", L"Stack" },
    { L"Next", L"İleri" },
    { L"Prev", L"Geri" },
    { L"Jail Rules", L"Kısıtlama Kuralları" },
    { L"Add...", L"Ekle..." },
    { L"Edit...", L"Düzenle..." },
    { L"Delete", L"Sil" },
    { L"Move Up", L"Yukarı" },
    { L"Move Down", L"Aşağı" },
    { L"Close", L"Kapat" },
    { L"Edit Rule", L"Kuralı Düzenle" },
    { L"Hook:", L"API:" },
    { L"String Match:", L"Metin:" },
    { L"Numeric:", L"Sayı:" },
    { L"Action:", L"İşlem:" },
    { L"Enabled", L"Etkin" },
    { L"String: path/host/subkey/name. Numeric: flags/port/size. Glob uses * and ?.", L"Metin: yol/sunucu/alt anahtar/ad. Sayı: bayrak/port/boyut. Glob * ve ? kullanır." },
    { L"OK", L"Tamam" },
    { L"Cancel", L"İptal" },
    { L"Clear", L"Temizle" },
    { L"Condition", L"Koşul" },
    { L"Condition - %s", L"Koşul - %s" },
    { L"Glob pattern (e.g. *.exe, 192.168.*, *password*):", L"Glob deseni (örn. *.exe, 192.168.*, *password*):" },
    { L"About Remora Hook", L"Remora Hook Hakkında" },
    { L"Win64 API monitor -- hooks in, rides along.", L"Win64 API izleyici -- takılır, birlikte gider." },
    { L"MIT License", L"MIT Lisansı" },
    { L"This software uses Zydis disassembler library.", L"Zydis disassembler kütüphanesini kullanır." },
    { L"Arguments:", L"Argümanlar:" },
    { L"On", L"Açık" },
    { L"Hook", L"API" },
    { L"String Condition", L"Metin Koşulu" },
    { L"Numeric Condition", L"Sayı Koşulu" },
    { L"Action", L"İşlem" },
    { L"Yes", L"Evet" },
    { L"No", L"Hayır" },
    { L"Maximum 64 rules reached.", L"En fazla 64 kural eklenebilir." },
    { L"Limit", L"Sınır" },
    { L"Jail Policies", L"Kısıtlama Politikaları" },
    { L"All Allow", L"Hep İzin" },
    { L"All Log", L"Hep Log" },
    { L"All Ask", L"Hep Sor" },
    { L"All Block", L"Hep Engel" },
    { L"Apply", L"Uygula" },
    { L"Auto Dump", L"Otomatik Döküm" },
    { L"Enable auto-dump", L"Otomatik döküm" },
    { L"Min size (hex):", L"En az (hex):" },
    { L"Folder:", L"Klasör:" },
    { L"Saves memory to disk when VirtualProtect size >= min and protection flags match.", L"VirtualProtect boyutu >= en az ve koruma bayrakları uyuyorsa belleği diske kaydeder." },
    { L"Open Target", L"Hedef Aç" },
    { L"Loading...", L"Yükleniyor..." },
    { L"Start Execution", L"Çalıştırmayı Başlat" },
    { L"Stack Trace", L"Çağrı Yığını" },
    { L"No stack frames available.", L"Gösterilecek çağrı yığını yok." },
    { L"Copy", L"Kopyala" },
    { L"Copy Rows", L"Satırları Kopyala" },
    { L"Copy Address", L"Adresi Kopyala" },
    { L"Select All", L"Tümünü Seç" },
    { L"Disassemble at cursor", L"İmleçten disassemble et" },
    { L"Dump Region...", L"Bölgeyi Dökümle..." },
    { L"Dump...", L"Döküm..." },
    { L"Copy Row", L"Satırı Kopyala" },
    { L"Copy All", L"Tümünü Kopyala" },
    { L"Refresh", L"Yenile" },
    { L"Goto:", L"Git:" },
    { L"Go", L"Git" },
    { L"Mode:", L"Mod:" },
    { L"Start:", L"Başlangıç:" },
    { L"End:", L"Bitiş:" },
    { L"Dump", L"Döküm" },
    { L"Region too large (max 256 MB).", L"Bölge çok büyük (en fazla 256 MB)." },
    { L"(no target process)", L"(hedef process yok)" },
    { L"(no target thread)", L"(hedef thread yok)" },
    { L"(failed to suspend thread)", L"(thread duraklatılamadı)" },
    { L"(GetThreadContext failed)", L"(GetThreadContext başarısız)" },
    { L"Save...", L"Kaydet..." },
    { L"Auto-refresh", L"Otomatik yenile" },
    { L"Failed to save report.", L"Rapor kaydedilemedi." },
    { L"Error", L"Hata" },
    { L"No target process.", L"Hedef process yok." },
    { L"Cannot determine target image.", L"Hedef program dosyası belirlenemedi." },
    { L"String Scan", L"Metin Tarama" },
    { L"Min len:", L"En az:" },
    { L"Scan", L"Tara" },
    { L"Filter:", L"Filtre:" },
    { L"0 strings", L"0 metin" },
    { L"Scanning...", L"Taranıyor..." },
    { L"Address", L"Adres" },
    { L"Len", L"Boy" },
    { L"Type", L"Tür" },
    { L"String", L"Metin" },
    { L"Copy Line", L"Satırı Kopyala" },
    { L"Copy Lines", L"Satırları Kopyala" },
    { L"Go to Address...", L"Adrese Git..." },
    { L"Disasm from here", L"Buradan disassemble et" },
    { L"Highlight word", L"Kelimeyi vurgula" },
    { L"Rename (n)", L"Yeniden adlandır (n)" },
    { L"Comment (;)", L"Yorum (;)" },
    { L"Go to address / symbol:", L"Adrese / sembole git:" },
    { L"Enter label:", L"Etiket gir:" },
    { L"Enter comment:", L"Yorum gir:" },
    { L"  No data", L"  Veri yok" },
    { L"Language", L"Dil (Language)" },
    { L"The new language is used the next time Remora starts.", L"Yeni dil, Remora bir sonraki açılışında kullanılır." },
    { L"PROGRAM (PE header)", L"PROGRAM (PE başlığı)" },
    { L"code outside any module", L"modül dışı kod" },
    { L", MZ erased", L", MZ silinmiş" },
    { L", unlisted image", L", listede olmayan program belleği" },
    { L"Remora idle -- looking for a shark.\n\n", L"Remora boşta -- bir köpek balığı arıyor.\n\n" },
    { L"  Ctrl+O    Open target executable\n", L"  Ctrl+O    Hedef program aç\n" },
    { L"  Ctrl+F    Find in log\n", L"  Ctrl+F    Logda bul\n" },
    { L"  Ctrl+J    Jail policy editor\n", L"  Ctrl+J    Kısıtlama politikaları\n" },
    { L"  Ctrl+R    Jail rules\n", L"  Ctrl+R    Kısıtlama kuralları\n" },
    { L"  Ctrl+M    Memory viewer\n", L"  Ctrl+M    Bellek görüntüleyici\n" },
    { L"  Ctrl+B    Sandbox report\n", L"  Ctrl+B    Davranış raporu\n" },
    { L"  F12       Suspend / resume target\n\n", L"  F12       Hedefi duraklat / devam ettir\n\n" },
    { L"[*] Target suspended at OEP. Press ", L"[*] Hedef giriş noktasında bekliyor. Çalıştırmak için " },
    { L"Start", L"Başlat" },
    { L" (green circle on toolbar) to run.\n", L" düğmesine bas (araç çubuğundaki yeşil daire).\n" },
    { L"[*] Entry point restored, target running.\n", L"[*] Giriş noktası geri yüklendi, hedef çalışıyor.\n" },
    { L"[*] Jail policies applied\n", L"[*] Kısıtlama politikaları uygulandı\n" },
    { L"[*] Target resumed.\n", L"[*] Hedef devam ediyor.\n" },
    { L"[*] Target suspended.\n", L"[*] Hedef duraklatıldı.\n" },
    { L"[*] Target terminated.\n", L"[*] Hedef sonlandırıldı.\n" },
    { L"[*] Trim Noise disabled\n", L"[*] Tekrarları azaltma kapalı\n" },
    { L"[*] Trim Noise enabled\n", L"[*] Tekrarları azaltma açık\n" },
    { L"[*] hookdll.dll injection queued, target running.\n", L"[*] hookdll.dll yükleme sıraya alındı, hedef çalışıyor.\n" },
    { L"[+] Hook DLL initialized, all hooks active.\n", L"[+] Hook DLL hazır, tüm hook'lar etkin.\n" },
    { L"[SCAN] No target is running.\n", L"[TARAMA] Çalışan hedef yok.\n" },
    { L"[SCAN] PID=%u: %d finding(s)\n", L"[TARAMA] PID=%u: %d bulgu\n" },
    { L"[!] Check: hookdll.dll exists? Defender blocking?\n", L"[!] Kontrol et: hookdll.dll yerinde mi? Defender engelliyor mu?\n" },
    { L"[!] Failed to create IPC server\n", L"[!] IPC sunucusu oluşturulamadı\n" },
    { L"[!] Failed to resume target.\n", L"[!] Hedef devam ettirilemedi.\n" },
    { L"[!] Failed to suspend target.\n", L"[!] Hedef duraklatılamadı.\n" },
    { L"[!] Failed to save summary report\n", L"[!] Özet rapor kaydedilemedi\n" },
    { L"[!] Failed to save log\n", L"[!] Log kaydedilemedi\n" },
    { L"[!] OEP-patch: all retries failed -- target will run without break\n", L"[!] OEP-patch: tüm denemeler başarısız -- hedef durmadan çalışacak\n" },
    { L"[!] Control channel failed (err=%u)\n", L"[!] Denetim kanalı açılamadı (hata=%u)\n" },
    { L"[!] DLL injection failed (err=%u)\n", L"[!] DLL yüklenemedi (hata=%u)\n" },
    { L"[!] Failed to create process (err=%u)\n", L"[!] Process başlatılamadı (hata=%u)\n" },
    { L"[*] JAIL: Blocked (TID:%04X)\n", L"[*] KISITLAMA: Engellendi (TID:%04X)\n" },
    { L"[*] JAIL: Allow All for %s\n", L"[*] KISITLAMA: %s için hep izin verildi\n" },
    { L"[*] JAIL: Allowed (TID:%04X)\n", L"[*] KISITLAMA: İzin verildi (TID:%04X)\n" },
    { L"[?] JAIL ASK [TID:%04X] %s -- waiting for user\n", L"[?] SORU [TID:%04X] %s -- kullanıcı bekleniyor\n" },
    { L"[ADUMP] Failed to create: %s\n", L"[ADUMP] Oluşturulamadı: %s\n" },
    { L"[DUMP] Failed to create file: %s\n", L"[DUMP] Dosya oluşturulamadı: %s\n" },
    { L"[MEM] Write failed at 0x%016llX\n", L"[MEM] Yazılamadı: 0x%016llX\n" },
    { L"[*] Buffer capture %s (max %u bytes)\n", L"[*] Veri yakalama: %s (en fazla %u bayt)\n" },
    { L"[*] Created process: PID=%u\n", L"[*] Process oluşturuldu: PID=%u\n" },
    { L"[*] Entry point @ %016llX (EB FE spin)\n", L"[*] Giriş noktası @ %016llX (EB FE bekletme)\n" },
    { L"[*] Image base: 0x%016llX, OEP will break at 0x%016llX\n", L"[*] Yükleme adresi: 0x%016llX, OEP duruşu: 0x%016llX\n" },
    { L"[*] Log saved to %s (%u total lines)\n", L"[*] Log kaydedildi: %s (toplam %u satır)\n" },
    { L"[*] Settings saved to %s\n", L"[*] Ayarlar kaydedildi: %s\n" },
    { L"[*] Summary report saved to %s\n", L"[*] Özet rapor kaydedildi: %s\n" },
    { L"[*] Window position saved to %s\n", L"[*] Pencere konumu kaydedildi: %s\n" },
    { L"[*] Starting program: %s\n", L"[*] Program başlatılıyor: %s\n" },
    { L"[*] Debug logging OFF\n", L"[*] Hata ayıklama logu KAPALI\n" },
    { L"[*] Debug logging ON -- writing to %s\n", L"[*] Hata ayıklama logu AÇIK -- dosya: %s\n" },
    { L"[*] Control channel open: \\\\.\\pipe\\%s\n", L"[*] Denetim kanalı açık: \\\\.\\pipe\\%s\n" },
    { L"[*] Target exited (code=0x%08X).\n", L"[*] Hedef kapandı (kod=0x%08X).\n" },
    { L"[!] Target wrote into another process (PID=%u) -- use View -> Scan for Hidden Code\n", L"[!] Hedef başka bir process'e yazdı (PID=%u) -- Görünüm -> Gizli Kod Tara\n" },
    { L"=== Sandbox Report ===\n", L"=== Davranış Raporu ===\n" },
    { L"Target:   %s\n", L"Hedef:    %s\n" },
    { L"(unknown)", L"(bilinmiyor)" },
    { L"Duration: %.1fs\n", L"Süre:     %.1f sn\n" },
    { L"Total API calls: %u", L"Toplam API çağrısı: %u" },
    { L" (%u blocked)", L" (%u engellendi)" },
    { L"\n--- Suspicious Indicators ---\n", L"\n--- Şüpheli Belirtiler ---\n" },
    { L"\n--- File Activity (%d calls) ---\n", L"\n--- Dosya İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Registry Activity (%d calls) ---\n", L"\n--- Registry İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Network Activity (%d calls) ---\n", L"\n--- Ağ İşlemleri (%d çağrı) ---\n" },
    { L"\n--- HTTP Activity (%d calls) ---\n", L"\n--- HTTP İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Crypto Activity (%d calls) ---\n", L"\n--- Kripto İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Process Activity (%d calls) ---\n", L"\n--- Process İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Memory Activity (%d calls) ---\n", L"\n--- Bellek İşlemleri (%d çağrı) ---\n" },
    { L"\n--- Blocked Actions (%u total) ---\n", L"\n--- Engellenen İşlemler (toplam %u) ---\n" },
    { L"    opened %u time(s)\n", L"    %u kez açıldı\n" },
    { L"    written %u time(s), %s\n", L"    %u kez yazıldı, %s\n" },
    { L"    read %u time(s)\n", L"    %u kez okundu\n" },
    { L"    deleted %u time(s)\n", L"    %u kez silindi\n" },
    { L"    [BLOCKED]\n", L"    [ENGELLENDİ]\n" },
    { L"    opened %u\n", L"    açıldı: %u\n" },
    { L"    set %u\n", L"    değer yazıldı: %u\n" },
    { L"    created %u\n", L"    oluşturuldu: %u\n" },
    { L"    deleted %u\n", L"    silindi: %u\n" },
    { L"  ... and %d more unique paths\n", L"  ... ve %d farklı yol daha\n" },
    { L"  ... and %d more unique keys\n", L"  ... ve %d farklı anahtar daha\n" },
    { L"  ... and %d more connections\n", L"  ... ve %d bağlantı daha\n" },
    { L"  ... and %d more requests\n", L"  ... ve %d istek daha\n" },
    { L"  Keys generated: %d\n", L"  Üretilen anahtar: %d\n" },
    { L"  Encrypt: %d calls, %s\n", L"  Şifreleme: %d çağrı, %s\n" },
    { L"  Decrypt: %d calls, %s\n", L"  Şifre çözme: %d çağrı, %s\n" },
    { L"  Created: %s\n", L"  Oluşturuldu: %s\n" },
    { L"  Created: %s (x%u)\n", L"  Oluşturuldu: %s (x%u)\n" },
    { L"  Opened: %s\n", L"  Açıldı: %s\n" },
    { L"  Opened: %s (x%u)\n", L"  Açıldı: %s (x%u)\n" },
    { L"  Terminated: %s\n", L"  Sonlandırıldı: %s\n" },
    { L"  Terminated: %s (x%u)\n", L"  Sonlandırıldı: %s (x%u)\n" },
    { L"  VirtualAlloc: %d total", L"  VirtualAlloc: toplam %d" },
    { L", %d with EXECUTE", L", %d tanesi çalıştırılabilir" },
    { L"  VirtualProtect: %d total", L"  VirtualProtect: toplam %d" },
    { L", %d to RX/RWX", L", %d tanesi RX/RWX yapıldı" },
    { L"\n=== End Report ===\n", L"\n=== Rapor Sonu ===\n" },
    { L"Executable memory allocation (VirtualAlloc with X)", L"Çalıştırılabilir bellek ayırma (X ile VirtualAlloc)" },
    { L"Memory protection escalation (VirtualProtect to RX/RWX)", L"Belleği çalıştırılabilir yapma (VirtualProtect ile RX/RWX)" },
    { L"Registry persistence (Run/RunOnce/Services key)", L"Registry ile kalıcılık (Run/RunOnce/Services anahtarı)" },
    { L"Process injection indicators (OpenProcess with write access)", L"Başka process'e yerleşme belirtisi (yazma izinli OpenProcess)" },
    { L"Dropped and executed payload (WriteFile to Temp + CreateProcess)", L"Diske bırakılıp çalıştırılan dosya (Temp'e WriteFile + CreateProcess)" },
    { L"Process termination (TerminateProcess called)", L"Process sonlandırma (TerminateProcess çağrıldı)" },
    { L"Encrypt-then-exfil pattern (high crypto + network activity)", L"Şifreleyip dışarı gönderme örüntüsü (yoğun kripto + ağ)" },
    { L"%d / %d strings", L"%d / %d metin" },
    { L"high", L"yüksek" },
    { L"medium", L"orta" },
    { L"low", L"düşük" },
    { L"Code injection into another process", L"Başka process'e kod enjeksiyonu" },
    { L"Rogue root certificate / HTTPS interception prep", L"Sahte kök sertifika / HTTPS araya girme hazırlığı" },
    { L"Runtime unpacking (allocate-then-execute)", L"Çalışırken açılma (bellek ayır-sonra-çalıştır)" },
    { L"Dropper (writes a file to a temp path and runs it)", L"Dropper (temp'e dosya yazıp çalıştırır)" },
    { L"Autostart persistence (Run/Services key)", L"Otomatik başlatma ile kalıcılık (Run/Services anahtarı)" },
    { L"Ransomware-like file encryption", L"Fidye yazılımı benzeri dosya şifreleme" },
    { L"Encrypt-then-send (possible data exfiltration)", L"Şifreleyip gönderme (olası veri sızdırma)" },
    { L"Terminates other processes", L"Başka process'leri sonlandırır" },
};
#define TR_COUNT (int)(sizeof(g_tr) / sizeof(g_tr[0]))

static BOOL g_turkish = FALSE;
static char *g_en_a[TR_COUNT];
static char *g_tr_a[TR_COUNT];
static HHOOK g_hook;

BOOL LangIsTurkish(void) { return g_turkish; }

static char *to_ansi(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc(n > 0 ? n : 1);
    if (s) {
        s[0] = 0;
        WideCharToMultiByte(CP_ACP, 0, w, -1, s, n, NULL, NULL);
    }
    return s;
}

/* Key of a menu text: no '&', nothing after the tab. */
static void make_key(const wchar_t *in, wchar_t *out, int size) {
    int n = 0;
    for (; *in && *in != L'\t' && n < size - 1; in++)
        if (*in != L'&') out[n++] = *in;
    out[n] = 0;
}

static const wchar_t *find_w(const wchar_t *key) {
    for (int i = 0; i < TR_COUNT; i++)
        if (wcscmp(g_tr[i].en, key) == 0) return g_tr[i].tr;
    return NULL;
}

const char *T(const char *english) {
    if (!g_turkish) return english;
    for (int i = 0; i < TR_COUNT; i++)
        if (g_en_a[i] && g_tr_a[i] && strcmp(g_en_a[i], english) == 0) return g_tr_a[i];
    return english;
}

/* Table texts may mark a menu shortcut with '&'; labels show them without it. */
static void plain(const wchar_t *in, wchar_t *out, int size) {
    make_key(in, out, size);
}

void LangMenu(HMENU menu) {
    if (!g_turkish) return;
    for (int i = 0; i < GetMenuItemCount(menu); i++) {
        wchar_t text[256], key[256], full[320];
        MENUITEMINFOW mi = { sizeof(mi) };
        mi.fMask = MIIM_STRING | MIIM_SUBMENU;
        mi.dwTypeData = text;
        mi.cch = 256;
        text[0] = 0;
        if (!GetMenuItemInfoW(menu, i, TRUE, &mi)) continue;
        HMENU sub = mi.hSubMenu;
        make_key(text, key, 256);
        const wchar_t *tr = key[0] ? find_w(key) : NULL;
        if (tr) {
            const wchar_t *tab = wcschr(text, L'\t');
            lstrcpynW(full, tr, 256);
            if (tab && lstrlenW(tab) < 60) lstrcatW(full, tab);
            MENUITEMINFOW set = { sizeof(set) };
            set.fMask = MIIM_STRING;
            set.dwTypeData = full;
            SetMenuItemInfoW(menu, i, TRUE, &set);
        }
        if (sub) LangMenu(sub);
    }
}

static void translate_text(HWND hwnd) {
    wchar_t text[256], label[256];
    if (!GetWindowTextW(hwnd, text, 256)) return;
    const wchar_t *tr = find_w(text);
    if (!tr) return;
    plain(tr, label, 256);
    SetWindowTextW(hwnd, label);
}

static BOOL CALLBACK translate_child(HWND hwnd, LPARAM lp) {
    wchar_t cls[32];
    (void)lp;
    GetClassNameW(hwnd, cls, 32);
    if (_wcsicmp(cls, L"Button") == 0 || _wcsicmp(cls, L"Static") == 0) {
        translate_text(hwnd);
    } else if (_wcsicmp(cls, WC_LISTVIEWW) == 0) {
        wchar_t text[64], label[256];
        for (int i = 0; i < 16; i++) {
            LVCOLUMNW col = {0};
            col.mask = LVCF_TEXT;
            col.pszText = text;
            col.cchTextMax = 64;
            if (!SendMessageW(hwnd, LVM_GETCOLUMNW, i, (LPARAM)&col)) break;
            const wchar_t *tr = find_w(text);
            if (!tr) continue;
            plain(tr, label, 256);
            col.pszText = label;
            SendMessageW(hwnd, LVM_SETCOLUMNW, i, (LPARAM)&col);
        }
    }
    return TRUE;
}

void LangWindow(HWND hwnd) {
    if (!g_turkish) return;
    translate_text(hwnd);
    EnumChildWindows(hwnd, translate_child, 0);
}

/* Dialogs and tool windows are finished building when first activated, so this
   one place covers all of them. Translating twice is harmless. */
static LRESULT CALLBACK cbt_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HCBT_ACTIVATE) LangWindow((HWND)wp);
    return CallNextHookEx(g_hook, code, wp, lp);
}

void LangInit(const char *ini_path) {
    char lang[8];
    GetPrivateProfileStringA("Config", "Language", "", lang, sizeof(lang), ini_path);
    g_turkish = lang[0] ? _stricmp(lang, "tr") == 0
                        : PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_TURKISH;
    if (!g_turkish) return;
    for (int i = 0; i < TR_COUNT; i++) {
        wchar_t label[512];
        BOOL menu_mark = wcschr(g_tr[i].en, L'%') == NULL && wcschr(g_tr[i].tr, L'&') != NULL;
        if (menu_mark) plain(g_tr[i].tr, label, 512);
        g_en_a[i] = to_ansi(g_tr[i].en);
        g_tr_a[i] = to_ansi(menu_mark ? label : g_tr[i].tr);
    }
    g_hook = SetWindowsHookExA(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());
}

void LangSave(const char *ini_path, BOOL turkish) {
    WritePrivateProfileStringA("Config", "Language", turkish ? "tr" : "en", ini_path);
}
