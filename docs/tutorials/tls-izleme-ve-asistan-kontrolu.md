# TLS izleme ve asistan kontrolü: ne yapıldı, neden

## Sorun
- Gelen soket verisi kaydedilmiyor, yakalanan içeriğin yalnızca 32 baytı görünüyordu.
- `WSARecv`, Schannel (Windows'un TLS katmanı), sertifika ve imza kontrolleri izlenmiyordu.
- Remora yalnızca elle, arayüzden sürülebiliyordu.

## Çözüm ve nedenleri

| Ne | Neden |
|---|---|
| Yeni API'ler `hook_defs.h` listesinin **sonuna** eklendi | Kayıtlı `.ini` politikaları API'yi sıra numarasıyla saklar; araya eklemek eski kuralları kaydırır |
| `IDM_JAIL_COND_BASE` 600 → 700, `C_ASSERT` eklendi | Menü numaraları 75 API'de çakışıyordu; artık taşarsa derleme durur |
| `EncryptMessage` çağrıdan **önce**, `DecryptMessage` **sonra** yakalanır | Schannel veriyi aynı bellekte şifreler/çözer; düz metin yalnızca o anda vardır |
| `InitSecurityInterface` tablosundaki adresler değiştirildi | Programlar fonksiyonları bu tablodan alırsa EAT/IAT hook'u atlanır |
| Soket hook'larında `WSAGetLastError` saklanıp geri yüklenir | Loglama hata kodunu bozarsa hedef farklı davranır |
| Log satırları aynı renkte topluca yazılır | Hex dökümünde satır başına arayüz güncellemesi programı kilitliyordu |
| Mesaj kuyruğu dolunca hedef bekletilir; çıkışta kalan mesajlar okunur | Olay kaybolmasın |
| Denetim kanalı ayrı, `--control` ile açılır | Varsayılan davranış değişmesin; başka program Remora'yı süremesin |

## Doğrulama
Yerel bir düz soket ve bir HTTPS sunucusuna bağlanan deneme programı, Wine altında Remora ile çalıştırıldı. Bilinen metinler `recv`, `WSARecv`, `WSASend`, `sendto`, `recvfrom`, `EncryptMessage`, `DecryptMessage` ve `BCryptHashData` kayıtlarında arandı ve bulundu.

Wine, Remora'nın paylaşımlı bellek iznini (`OW`) kabul etmediği için bu izin yalnızca deneme kopyasında gevşetildi. Visual Studio derlemesi ve gerçek Windows ayrıca denenmelidir.

## Yeni API eklerken
1. `hook_defs.h`: enum'un ve tablonun sonuna, aynı sırayla ekle.
2. `jail_defs.h`: varsayılan politikayı yaz.
3. Handler'ı yaz ve ilgili `Register...Hooks` fonksiyonuna kaydet.
4. DLL yeniyse `dllmain.c` içindeki başlangıç listesine ekle.

# Bellekte gizli kod arama: ne, neden

| Ne | Neden |
|---|---|
| `WriteProcessMemory` satırına hedef PID ve yazılan içerik eklendi | Enjekte edilen kopya doğrudan görülür |
| Hedefin yazdığı process'in handle'ı açık tutulur | PID başka programa geçemez, tarama yanlış yere bakmaz |
| Tarama yalnızca hedefe ve onun yazdığı process'lere izin verir | Asistan ilgisiz programların belleğini okuyamasın |
| Remora kendi hook belleğini DLL'den öğrenip listeden çıkarır | Kendi kodumuz zararlı gibi görünmesin |
| `MZ` silinmiş olsa da `PE` başlığı aranır | Zararlı yükleyiciler `MZ` işaretini sık siler |

Bulgu kanıt değildir: .NET ve tarayıcılar gibi çalışırken kod üreten programlar da benzer bellek oluşturur.

# Olaylarda modül + RVA: ne, neden

| Ne | Neden |
|---|---|
| Her çağrıya `modül + RVA` eklendi | Mutlak adres her çalıştırmada değişir (ASLR), RVA değişmez; x64dbg'de aynı yere gidilebilir |
| Çağıranın modül tabanı, hook'un içinde (`IpcClientSend`) bulunur | Dışarıdan bakmak yarışa açıktı: DLL hemen kapanınca veya program çıkınca bakılacak bellek kalmıyordu. Çağrı anında çağıran kesinlikle bellektedir |
| Modül adı Remora tarafında `VirtualQueryEx` + `GetMappedFileName` ile öğrenilip saklanır | Hedefin içinde ad sormak yükleyici kilidine takılabilir. İlk sürümdeki 200 ms'lik liste yenilemesi yeni modülleri kaçırıyordu |
| Eşlenemeyen çağrı `dynamic` veya `unloaded` diye ayrılır | `dynamic` gerçekten modül dışı koddur; `unloaded` kapatılmış normal bir DLL'dir, enjekte kod sanılmamalı |

# Türkçe arayüz: ne, neden

| Ne | Neden |
|---|---|
| Çeviriler tek tabloda: `host/lang.c`, anahtar İngilizce metnin kendisi | Eksik çeviri İngilizce görünür, program bozulmaz; yeni metin için tek satır yeter |
| Pencereler ilk açıldıkları anda (`WH_CBT`) çevrilir | Her pencerenin koduna ayrı ayrı dokunmak gerekmez |
| `lang.c` UTF-8 BOM ile kayıtlıdır | Visual Studio Türkçe harfleri ancak böyle doğru okur; dosyayı bu biçimde kaydet |
| API adları, argümanlar ve asistan kanalı çevrilmez | Belgelerde aranabilir kalsın, betikler dile göre bozulmasın |

`%s`, `%u` gibi alanların sırası ve türü çeviride aynı kalmalıdır; yoksa program çökebilir.

# Davranış dedektörü + kural motoru: ne, neden

Tek tek alarmlar ("şurada VirtualAlloc X") analiste az şey söyler. Motor bunları birbirini destekleyen sinyaller olarak toplayıp tek bir adlandırılmış bulgu üretir.

| Bulgu | Hangi sinyaller | Güven |
|---|---|---|
| Başka process'e kod enjeksiyonu | (VirtualAllocEx/WriteProcessMemory) + (CreateRemoteThread/QueueUserAPC) | yüksek |
| Sahte kök sertifika / HTTPS araya girme | Trust deposuna sertifika yazma + TLS/ağ | TLS varsa yüksek, yoksa orta |
| Çalışırken açılma (unpack) | çalıştırılabilir VirtualAlloc + VirtualProtect RX/RWX | orta |
| Dropper | Temp/AppData'ya dosya + child process | orta |
| Otomatik başlatma | Run/RunOnce/Services anahtarına yazma | orta |
| Fidye benzeri | çok şifreleme + çok dosya yazma (+ silme) | silme varsa yüksek |
| Şifreleyip gönderme | şifreleme + ağ | orta |

| Tasarım kararı | Neden |
|---|---|
| Rogue-CA yalnızca `...\ROOT\Certificates\<parmak izi>` alt anahtarını yakalar | Normal TLS doğrulaması `...\Root\Certificates` **kapsayıcısını** zaten açar; bunu kurulumdan ayıran şey, altında parmak izi anahtarının oluşturulmasıdır. Yoksa her TLS yapan program yanlış alarm verirdi |
| Enjeksiyon için yazma **ve** çalıştırma birlikte aranır | Yalnız bellek yazma tek başına zararlı değildir |
| Bulgular güvene göre sıralanır, "kanıt değil ipucu"dur | .NET/tarayıcı gibi programlar da benzer API'leri meşru kullanır |

**Kör nokta:** Depoyu handle ile açıp alt anahtarı göreli adla oluşturan program, logda yalnızca `<parmak izi>` bırakır; depo yolu görünmediği için rogue-CA bu durumda yakalanmaz.

Bulgulara menüden **Görünüm → Davranış Raporu**, asistandan `detect` aracıyla ulaşılır.

# Offset / imza tabanlı hook (config ile): ne, neden

Remora şimdiye dek yalnızca API *adıyla* hook koyuyordu. İç (export edilmeyen) bir fonksiyonu, örneğin lisans/imza üreten `sign`'i, adıyla yakalayamazsın. Bu aşama onu adrese veya bayt imzasına göre yakalar.

`remora_hooks.ini` (hookdll.dll yanında veya `REMORA_HOOKS` yolunda) her satırda bir hook:
- `exe+0x1AC30 name=sign args=2` — modül+offset (RVA)
- `exe:sig=48 89 5C 24 ?? 57 name=sign args=2` — bayt imzası, `??` joker

| Tasarım kararı | Neden |
|---|---|
| İç fonksiyona inline hook (mevcut motor + trampoline) | Export yok; giriş baytlarını `jmp` ile üretilen stub'a çeviririz |
| Stub yalnızca 4 register argümanını ve çağıranı yakalar | x64'te ilk 4 argüman register'da; stack argümanı ve dönüş değeri v1'de yok |
| Önce hook kurulur, sonra stub gerçek trampoline ile yazılır | Trampoline adresi ancak kurulumdan sonra bilinir; sabit ofsetle yamalamak kırılgandı |
| İmza modülün yalnızca çalıştırılabilir sayfalarında aranır | Veri bölümlerindeki rастlantısal eşleşmeleri eler |
| Üretilen stub belleği host'a "OwnMemory" diye bildirilir | Gizli kod taraması kendi stub'ımızı zararlı sanmasın |
| Offset olayları `HOOK_COUNT` sentinel id'siyle gönderilir | Yeni enum/jail girdisi gerektirmez; host zaten modül+RVA ve metni gösterir |

**Kısıt:** Fonksiyon paketli ve OEP'den sonra açılıyorsa, init anında modül/bayt bulunamayabilir. Config çözülemezse diag'da "could not resolve" yazar.

Doğrulama: export edilmeyen `check_version(nonce, isim, flag)` fonksiyonu hem offset hem joker imzayla yakalandı; `arg0=0xAABBCCDD, arg2=0x7` doğru çıktı ve hedefin sonucu değişmedi.
