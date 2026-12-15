# IsThereAnyone — Blue Team Anomali Dedektörü

[![CI](https://github.com/NGlory7/IsThereAnyone/actions/workflows/ci.yml/badge.svg)](https://github.com/NGlory7/IsThereAnyone/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue.svg)

Windows için, **ek bağımlılığı olmayan** (yalnızca yerleşik PowerShell + WMI/CIM),
savunma amaçlı bir tespit aracı. Tek bir makinede **dışarı aktif veri aktarımı
(exfiltration)** ve **kripto/kaynak madenciliği** belirtilerini *tespit eder*.

> ⚠️ **Amaç ve kapsam:** Bu araç yalnızca **savunma** içindir — kendi
> sisteminde veya izinli olduğun sistemlerde tehdit avı, olay müdahalesi ve
> öz-denetim. Hiçbir iz silmez, hiçbir şeyi gizlemez, hiçbir saldırı yürütmez.
> Tam tersine, olup biteni **görünür** kılar. İzinsiz sistemlerde kullanma.

---

## Ne yakalar? (14 modül)

| # | Modül | Ne yakalar | Çalışma |
|---|-------|-----------|---------|
| 1 | **Process** | İmzasız/şüpheli konum süreçleri, sistem-ikilisi taklidi (`svchost.exe` yanlış yerden), şüpheli ebeveyn-çocuk (Office → kabuk) | Anlık |
| 2 | **Network** | İnternete açık bağlantı haritası ("dışarı kim konuşuyor"), güvensiz süreç + internet, tüm-arayüz dinleyici, **Tor/bilinen C2 portuna** bağlantı | Anlık |
| 3 | **Beacon** | Düzenli geri-arama (C2/exfil) — zaman serisi + jitter (değişim katsayısı) | Zaman-tabanlı |
| 4 | **Volume** | İnternete bağlı sürecin yüksek veri akışı | Örnekleme |
| 5 | **Signature** | Bilinen miner isimleri, `stratum`/pool portları, exfil kanalları (pastebin, discord webhook, telegram…) | Anlık |
| 6 | **Mining** | Davranışsal: sürekli yüksek CPU, GPU compute, kullanıcı boştayken tam gaz | Örnekleme |
| 7 | **Persistence** | Autostart (Run/RunOnce), görev, servis + yeni dinleyici; **baseline farkı** | Anlık + baseline |
| 8 | **Staging** | Temp/AppData'da yeni+büyük arşiv (exfil öncesi paketleme) | Anlık |
| 9 | **DNS** | DNS tunneling: tek domaine fan-out + alt-alan **Shannon entropisi** | Önbellek |
| 10 | **Report** | Varlık başına **risk skoru** + renk-kodlu HTML & makine-okunur JSON rapor | — |
| 11 | **Monitor** | Sürekli izleme: modülleri periyodik çalıştırır, **sadece yeni/artan bulgu** için alarm verir (konsol + `reports\monitor.log`) | Döngü |
| 12 | **Keylog** | Olası keylogger / **kod enjeksiyonu**: **çapraz-süreç hook-DLL yaygınlığı** (aynı imzasız modül çok sayıda sürece yüklü = global hook), tekil imzasız DLL + bilinen keylogger imzası | Anlık |
| 13 | **Lolbin** | **LOLBin / şüpheli komut satırı**: `certutil -urlcache`, `powershell -enc`, `mshta javascript:`, `regsvr32 scrobj.dll`, IEX/DownloadString… | Anlık |
| 14 | **Driver** | **İmzasız/şüpheli kernel sürücüsü**: geçersiz imzalı `.sys` (kernel keylogger/rootkit), kullanıcı-yazılabilir yoldan yüklü sürücü (BYOVD) | Anlık |

Her bulgu MITRE ATT&CK tekniğiyle etiketlenir ve `Info/Low/Medium/High/Critical`
şiddetine göre puanlanır. Modüllerin analiz mantığı `tests/` altında birim-testlidir.

---

## Örnek çıktı

Gerçek bir tespitte HTML rapor şöyle görünür (aşağıdaki veri **örnektir**;
gerçek tarama temiz bir makinede 0 bulgu verir):

![Örnek rapor](assets/ornek-rapor.svg)

Konsol özeti:

```text
=== IsThereAnyone  Blue Team Dedektoru ===
=== BULGULAR  (toplam 0) ===
=== RISK: 0/100  -  Temiz ===
[+] Rapor yazildi: reports\rapor_20261215_xxxxxx.html
```

---

## Kurulum & Kullanım

Kurulum yok — PowerShell 5.1+ olan her Windows'ta çalışır.

```powershell
# Tüm anlık modüller + rapor
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module All -Report

# Tek modül
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Network

# Beaconing (zaman-tabanlı; C2 aralığının birkaç katı pencere gerekir)
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Beacon -BeaconSamples 20 -BeaconInterval 15

# Kalıcılık referansı: TEMİZ bir anda baseline al, sonra "yeni ne eklendi" diye tara
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Persistence -SaveBaseline
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Persistence

# Sürekli izleme (varsayılan 5 dk arayla; Ctrl+C ile dur)
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Monitor -MonitorInterval 300
```

### Monitor modu (sürekli izleme)

`-Module Monitor` anlık modülleri (Beacon hariç) bir döngüde periyodik çalıştırır
ve **yalnızca yeni ya da şiddeti artan bulgu** için alarm verir — böylece sürekli
spam olmaz:

- İlk döngü bir **baseline** kurar (kalıcılık farkı dahil); alarm 2. döngüden başlar.
- Her bulgu `Modül|Başlık|Varlık` anahtarıyla izlenir; tekrar edenler sessiz kalır.
- Yeni/artan bulgu → kırmızı **ALARM** + konsol zili + `reports\monitor.log` satırı.
- `-MonitorInterval <sn>` (varsayılan 300) ve `-MonitorCycles <n>` (0 = sonsuz) ile ayarlanır.

Alarm/baseline kararı saf fonksiyonlardadır (`Select-NewFindings` / `Update-SeenFindings`)
ve `tests/test-mod11.ps1` ile birim-testlidir.

Rapor çıktıları `detector\reports\` altına zaman damgalı yazılır (git'e dahil değil).

### Güvenli ilan etme (Allowlist)

Her bulgunun yanında kısa bir **ID** (ör. `3503394f`) basılır. "Bunu biliyorum,
benim için normal" dediklerini bir kez güvenli ilan edersin; sonraki taramalarda
o bulgu ayrı bir **yeşil `GÜVENLİ`** bölümünde görünür, **risk skoruna girmez** ve
Monitor'da **alarm vermez**.

```powershell
# Bulguları ID ile listele ve seç (interaktif):
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Allow

# ya da doğrudan ID vererek (interaktif değil):
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Allow -AllowId 3503394f -Reason "kendi IDE'm"

# Allowlist'i göster / bir girdiyi çıkar:
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Allowlist
powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Allowlist -UnAllow 3503394f
```

- Liste `data\allowlist.json`'da tutulur (makineye özel; git'e **dahil değil**).
- Her girdi `id` + okunabilir anahtar + **neden** + zaman taşır → denetlenebilir.
- Bastırılan sayı **her zaman** gösterilir (`BULGULAR (aktif N, güvenli M)`) — sessizce
  yok etmez. Dar eşleştirme (tek bulgu) kullanılır; "tüm imzasızları sustur" gibi
  geniş kural yoktur. ID, `Modül|Başlık|Varlık`'ın SHA1'idir; kararlıdır.

---

## Önemli: Antivirüs (Defender) uyarısı

Bu araç çalışan süreçleri, ağ bağlantılarını ve autostart konumlarını **sayar**.
Bu davranış zararlıların keşif (recon) adımına benzediği için Microsoft Defender
aracı genel bir imzayla (`HackTool:PowerShell/ApexToolkit.A`) **yanlış pozitif**
olarak bloklayabilir — özellikle Modül 7.

Bu beklenen bir sürtünmedir; **araç hiçbir zararlı iş yapmaz.** Çözüm AMSI'yi
*atlatmak değildir* (yapmıyoruz), aracı beyazlistelemektir:

```powershell
# Yönetici PowerShell'de — aracı klonladığın klasörü dışla (yolu kendine göre değiştir)
Add-MpPreference -ExclusionPath "C:\path\to\IsThereAnyone"
```

Alternatifler: betikleri kod imzalama sertifikasıyla imzala, ya da bir lab/VM'de çalıştır.

---

## Dürüst sınırlar

Her modül neyi yakalayamadığını da söyler:

- **Volume** süreç başına *sadece ağ* baytını ve *yönü* (giden/gelen) ayıramaz;
  ölçülen toplam I/O'dur (disk dahil olabilir). Yön-farkındalı ölçüm ETW ister.
- **DNS** feed'i `Get-DnsClientCache`'tir; tarayıcılar **DoH** kullanınca OS
  önbelleği boş kalır. Ama OS DNS API'si kullanan klasik tünel zararlısı yakalanır.
- **Mining**'in GPU katmanı yerelleştirilmiş performans sayacı yüzünden bazı
  dillerde okunamaz; CPU + idle sinyalleri her durumda çalışır.
- **Beacon** gerçek yakalama için beacon aralığının birkaç katı pencere ister.
- **Unknown güven:** admin olmadan bazı SYSTEM süreçlerinin yolu okunamaz;
  bunlar "güvensiz" diye suçlanmaz, "incelenemedi" etiketlenir.
- **Keylog** gerçek global hook (`SetWindowsHookEx`) sayımını *yapamaz* — bu,
  çekirdek/sürücü seviyesi erişim ister. Bunun yerine native olarak görülebilen
  **yüklenebilir göstergeleri** yüzeye çıkarır: aynı **imzasız** modülün çok sayıda
  sürece yüklü olması (global hook kalıbı — en güçlü native sinyal), tekil imzasız
  DLL yüklenmesi (enjeksiyon) ve bilinen keylogger adı. İmzalı DLL'ler suçlanmaz;
  tam kapsam için admin (korumalı süreçlerin modülleri de okunur). Enjeksiyon
  sinyali yalnızca modül, onu yükleyen sürecin **kendi klasörünün dışından** gelen
  bir `.dll` ise sayılır — Electron vb. uygulamaların kendi bileşenleri FP yapmaz.
- **Driver** gerçek kernel görünürlüğü veremez: HVCI/DSE açık x64'te imzasız sürücü
  zaten yüklenemez, gerçek saldırılar çoğu kez **imzalı-ama-zafiyetli** sürücü
  (BYOVD) kullanır — bunu yalnızca olağandışı konum/imza ile kısmen yakalarız.
  Çoğu Windows sürücüsü katalog (`.cat`) imzalıdır ve geçerli sayılır (FP değil).

---

## Yol haritası (planlanan)

- [x] **Sürekli Monitor modu** — arka planda periyodik tarama + anlık alarm.
- [x] **Allowlist / güvenli ilan** — bilinen-iyi bulguları ID ile sustur (şeffaf sayaç).
- [ ] **ETW tabanlı ağ katmanı** — gerçek giden/gelen bayt ve yön (admin).
- [ ] **ETW DNS** — DoH-dışı tüm sorguların tam geçmişi (admin).
- [ ] **GPU sayacı yerelleştirme çözümü** — İngilizce sayaç adını registry'den eşle.
- [ ] **Reverse-DNS / opsiyonel IP itibarı** — bağlantı IP'lerini isimle eşle (online, opt-in).
- [ ] **İmza listesi güncelleme** — `signatures.json` için topluluk katkısı.
- [ ] **Kod imzalama** — AMSI yanlış pozitifini kalıcı çözmek için.
- [ ] **Zamanlanmış görev entegrasyonu** — günlük otomatik tarama + rapor arşivi.

## Potansiyel kullanım alanları

- **Olay müdahalesi (IR) triyajı:** "Bu makinede şu an anormal bir şey var mı?"
  sorusuna hızlı, bağımsız bir ikinci görüş.
- **Periyodik öz-denetim:** Kişisel/iş makinende düzenli tarama + baseline farkı.
- **Lab / CTF blue team:** Kırmızı takımın bıraktığı exfil/mining/persistence izlerini bulma.
- **Eğitim:** Her modülün mantığı ve dürüst sınırları, tespit mühendisliğini öğretir.
- **Hafif EDR tamamlayıcısı:** Ağır ajan kuramadığın yerlerde bağımlılıksız ikinci katman.

---

## Tasarım ilkeleri

- **Dışa bağımlılık yok:** ek kurulum veya online servis gerektirmez.
- **Üç-durumlu güven:** `Trusted` / `Untrusted` / `Unknown` — yetki eksikliği
  suçlama değildir.
- **Saf, test edilebilir analizörler:** her modülün karar mantığı sentetik veriyle
  birim-test edilir; canlı toplama ayrı doğrulanır (`tests/`).
- **Dürüstlük:** her modül yakalayamadığını da söyler; bulgular ipucudur, kesin hüküm değil.

## Yapı

```
detector/
  IsThereAnyone.ps1        # orkestratör (giriş noktası)
  modules/              # Core + 10 modül
  data/signatures.json  # bilinen-kötü listeler (koda gömülü değil)
  tests/                # modül başına birim testler
  reports/              # üretilen raporlar (git'e dahil değil)
```

---

*IsThereAnyone savunma amaçlı bir tespit aracıdır. Sorumluluk kullanıcıya aittir;
yalnızca sahip olduğun veya izinli olduğun sistemlerde kullan.*
