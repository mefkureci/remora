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
