# GSB APEX v10.0.10 — Developed by 9kavn

Windows 10/11 için geliştirilmiş, açık kaynaklı, **sıfır telemetrili**, yerel kriptografili **Evrensel GSB Wi-Fi, 3-Kaynaklı RF Modem Radarı, Oyun & Sinema Bufferbloat Laboratuvarı ve Ağ Hızlandırma Komuta Merkezi**.

> **Sıfır Bulut • Sıfır Telemetri • Yerel Kriptografi**
> T.C. Kimlik ve GSB Wi-Fi şifreleriniz hiçbir uzak sunucuya gönderilmez; yalnızca bilgisayarınızda **Donanım Entropili Windows DPAPI V2 + İsteğe Bağlı NIST AES-256-GCM / scrypt (32 MB) Ana PIN + Kullanıcıya Özel NTFS Kilidi** altında saklanır.

---

## Öne Çıkan Özellikler

### 1. Resmi GSB Wi-Fi Oturumu, 5 Adımlı Turbo Kurtarma, Son İşlemler & Akıllı Kota
* **Resmi Portal (`wifi.gsb.gov.tr`):** Katı TLS doğrulaması (`verify=True`) + **Evil Twin (Sahte GSB Ağı)** engelleme + adaptif çift-katmanlı ayrıştırıcı + CAPTCHA algılama.
* **Doğrudan Tek Tık GSB Bağlan:** Windows ağ menüsüne girmeden doğrudan `GSBWIFI` bağlantısı, DHCP doğrulaması ve portal girişi.
* **⚡ 5 Adımlı Site Açılmıyor / Turbo Kurtar:** SSID yenileme → DNS flush & APIPA IP onarımı → geçici Yurt DNS → Captive Portal uyandırıcı → doğrudan `j_spring_security_check` POST (502/503 jitter backoff).
* **Çift Kota, Wake-from-Sleep, 8 Saat Koruması & Otomatik Kota Devri:** 32 GB Genel + 5 GB Sosyal Medya ayrı kota ömrü tahmini, uykudan uyandığında / 8 saat dolmadan yenileme ve isteğe bağlı yedek hesaba geçiş.

### 2. 3-Kaynaklı Derin RF Modem Radarı & Spektrum Analizörü
* **Maksimum Menzil Tarama:** Windows Native `wlanapi.dll` + `netsh` + WinRT `WiFiAdapter.ScanAsync()` birleşimi ve RF önbelleği.
* **Tam Bant & Cihaz Sınıflandırma:** `GSB Wi-Fi (2.4 & 5 GHz)`, `4.5G/5G Modem`, `Mobil Hotspot` ve ev modemleri için MAC OUI üretici algılama, dBm ölçümü, 2.4/5 GHz kanal analizi ve **BSSID Sabitleme Kilidi**.

### 3. Evrensel Çok-Markalı Ağ Hızlandırma (Paralel Profil Motoru)
Intel, Realtek, MediaTek ve Qualcomm/Killer Wi-Fi kartlarında dinamik NDIS `enum` sürücü anahtarı eşlemesi ile:
* ⚡ **Genel Hızlı (Günlük):** BBR2 + dengeli günlük kullanım optimizasyonu.
* 🎬 **Dizi & Film (Sinema):** Windows 11 **TCP BBR2**, 5 GHz önceliği, %100 yayın gücü ve akış kararlılığı.
* 🎯 **Oyun (FPS / MOBA):** **CUBIC**, düşük gecikme ve **Otomatik Oyun Algılayıcı** (Valorant, CS2, LoL, Fortnite vb.).
* 📱 **Mobil Hotspot:** BBR2 + **1420 MTU** + günlük mobil GB uyarı eşiği.
* 🚀 **Yüksek İndirme** • 🎓 **Ders & Toplantı** • ↺ **Windows Varsayılanı** (tek tık geri alma) • **Çift Motorlu Optimal MTU Bulucu** (ICMP + TCP-MSS).

### 4. Ayrı Oyun & Film Bufferbloat Laboratuvarları
* **🎯 Oyun Bufferbloat Arenası:** Upload yükü altında P95 ping fırlaması, jitter, paket kaybı ve katı Waveform derecelendirmesi.
* **🎬 Film & Dizi Akış Laboratuvarı:** Çoklu akış yükü altında Download Bufferbloat, akış kararlılığı %, önerilen maksimum video kalitesi ve DNS UDP-53 hijacking / transparent proxy tespiti.

### 5. Hesap Kasası, Gizlilik (Anonim Mod) & Otomatik Güncelleme
* **Donanım Entropili DPAPI V2 + NIST AES-256-GCM (AEAD) + scrypt (32 MB RAM) Ana PIN** + diskte kalıcı kaba kuvvet kilidi + `.bak` gölge yedek + taşınabilir `.gsbvault` yedeği.
* **Anonim / Demo Modu (`--demo` veya üst çubuk `Anonim`):** Ekran görüntüsü ve paylaşım için ad-soyad, T.C., BSSID, yerel IP ve dosya yollarını anında maskeler.
* **Python Gerektirmeyen Uygulama İçi Güncelleme:** İsteğe bağlı olarak (Ayarlar'dan kapatılabilir) yalnızca resmi `https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json` dosyasını okur, indirilen `GSB_APEX.exe` dosyasını SHA-256 ile doğrular ve yerleşik Windows PowerShell betiğiyle atomik olarak değiştirir (`%APPDATA%\GSB_APEX` kullanıcı verilerine dokunmaz).

---

## Kurulum & Çalıştırma

> **Code Signing:** Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) *(application in progress — see [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md))*.

### Seçenek A — Python Gerektirmeyen Tek Dosya `.exe` (Önerilen)
> **Gereksinim:** Python kurulumu gerekmez; Windows 10/11'de Edge WebView2 Runtime gerekir (Windows 11'de genelde hazırdır).

1. Bu deponun [Releases](https://github.com/9kavn/GSB_APEX/releases) sayfasından resmi `GSB_APEX.exe` ve `SHA256SUMS.txt` dosyalarını indirin.
2. PowerShell ile SHA-256 bütünlüğünü doğrulayın:
   ```powershell
   Get-FileHash .\GSB_APEX.exe -Algorithm SHA256
   ```
   Çıkan değerin `SHA256SUMS.txt` içindeki değerle birebir aynı olduğunu onaylayın.
3. Çalıştırın (TCP/MTU/Wi-Fi donanım ayarları için Yönetici izni ister).
   > **Windows SmartScreen Notu (İmzasız EXE):** `GSB_APEX.exe` açık kaynaklı ve ücretli kod imzalama (EV) sertifikası olmadan derlendiği için ilk açılışta *"Windows bilgisayarınızı korudu"* uyarısı çıkabilir. Dosyayı yalnızca resmi GitHub Releases sayfasından indirdiyseniz ve `SHA256SUMS.txt` / Build Provenance Attestation doğrulaması eşleşiyorsa **Ek bilgi → Yine de çalıştır** seçeneğini kullanabilirsiniz.

### Seçenek B — Kaynak Koddan Çalıştırma (Python 3.11+)
```powershell
git clone https://github.com/9kavn/GSB_APEX.git
cd GSB_APEX
pip install -r requirements.txt
python launch.py
```

### Otomatik Testleri Çalıştırma
```powershell
python -m unittest discover -s tests -v
```

---

## Klavye Kısayolları
| Kısayol | İşlev |
| :--- | :--- |
| `Ctrl + 1` .. `Ctrl + 9` | Sekmeler arasında anında geçiş |
| `F5` | Aktif sekme / RF Radar yenileme |
| `Enter` | Açık PIN veya Hesap penceresini onayla |
| `Esc` | Açık pencereyi kapat |

## Güvenlik, Gizlilik, Kod İmzalama & Lisans
* Güvenlik mimarisi ve doğrulama adımları için [SECURITY.md](SECURITY.md) dosyasını okuyun.
* Gizlilik ve sıfır telemetri politikası için [PRIVACY.md](PRIVACY.md) dosyasını okuyun.
* Kod imzalama ve şeffaf bulut derleme politikası için [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) dosyasını okuyun.
* MIT Lisansı altında açık kaynak olarak sunulmaktadır ([LICENSE](LICENSE)).
