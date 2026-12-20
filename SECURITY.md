# GSB APEX v10.0.10 — Güvenlik & Bütünlük Politikası (SECURITY.md)

Resmi kaynak deposu: `https://github.com/9kavn/GSB_APEX`

## 1. Veri Gizliliği ve Sıfır Telemetri
* Tüm kullanıcı verileri (`vault.dpapi.json`, `vault.dpapi.json.bak`, `settings.json`, `traffic_stats.json`, `net_backup.json`) yalnızca kullanıcının kendi bilgisayarında `%APPDATA%\GSB_APEX\` klasöründe tutulur.
* Analitik, reklam, bulut yedekleme veya telemetri sunucusuna hiçbir kişisel veri gönderilmez.
* Uygulama içi sürüm kontrolü açıksa (`auto_check_updates=True`, Ayarlar'dan kapatılabilir), yalnızca `https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json` statik dosyasını okur; onaylı güncelleme indirimi yalnızca `https://github.com` ve `https://objects.githubusercontent.com` üzerinden yapılır.
* Canlı günlükler ve hata kayıtları (`crash.log`) 11 haneli T.C. Kimlik numaralarını, kullanıcı profil yollarını (`%USERPROFILE%`) ve dışa aktarımda yerel ağ izlerini otomatik olarak maskeler.

## 2. Kriptografik Hesap Kasası Mimarisi
1. **Donanım Entropili Windows DPAPI (V2):** `CryptProtectData` çağrısına Windows `MachineGuid` + kullanıcı adı + uygulama tuzundan türetilen 32-byte ek entropi verilir.
2. **İsteğe Bağlı NIST AES-256-GCM (AEAD) + scrypt (32 MB RAM) Ana PIN:** Aktif edildiğinde kimlik bilgileri bellek-zorlayıcı `scrypt(N=32768, r=8, p=1)` + `PBKDF2-HMAC-SHA256` anahtar türetmesi ve AES-256-GCM ile şifrelenir (eski PBKDF2 kasaları ilk açılışta otomatik yükseltilir).
3. **RAM Zeroization (En İyi Çaba) & Otomatik Kilit:** Kasa kilitlendiğinde anahtar `bytearray` tamponu bayt-bayt sıfırlanır.
4. **Diskte Kalıcı Kaba Kuvvet Kilidi:** Hatalı PIN sayaçları diske yazılır; uygulamayı yeniden başlatarak sıfırlanamaz.
5. **Kullanıcıya Özel NTFS Klasör Kilidi + Gölge Yedek (`.bak`):** `%APPDATA%\GSB_APEX` klasörü yalnızca aktif Windows kullanıcısına ve `SYSTEM`'a kısıtlanır; bozuk ayar/istatistik dosyaları `.corrupt` olarak ayrılır.
6. **Taşınabilir Şifreli Yedek (`.gsbvault`):** Kullanıcı parolasıyla 600.000 tur PBKDF2-HMAC-SHA256 + şifreli/MAC korumalı tek dosya olarak dışa aktarılır.

## 3. Yerel Kod Bütünlüğü, Ağ & Güncelleme Güvenliği
1. **SHA-256 Kod Bütünlüğü & 30 sn Canlı Watchdog** (`integrity_manifest.json` + frozen `GSB_APEX.exe` canlı hash doğrulaması)
2. **Python AST + İmza Tabanlı Statik Kod Tarayıcı** (CI derleme kapısı dahil — tanımlı riskli kalıpları denetler)
3. **Yetkisiz İkili/Betik Tarayıcı** (`.exe`, `.dll`, `.ps1`, `.bat`, `.vbs`, `.hta`, `.scr`)
4. **Windows `hosts` & Canlı DNS Hijack / UDP-53 Proxy Denetçisi**
5. **Katı TLS Doğrulaması + Evil Twin GSB Sertifika Denetimi** (`SSLError` anında kimlik gönderimini durdurur)
6. **Yurt Wi-Fi ARP Spoofing / MITM Ağ Geçidi MAC İzleyici**
7. **Windows Defender Güvenlik Duvarı & WinINET Proxy/PAC Denetimi**
8. **Canlı Öz-Süreç Soket & Alt Süreç Denetçisi**
9. **Katı WebView Content-Security-Policy (CSP)** (`default-src 'self'; script-src 'self'; connect-src 'none'; object-src 'none'`) + dinamik DOM alanlarında HTML/XSS escaping (`esc()`)
10. **Zero-Shell Komut Güvenliği** (`shell=False`, tam System32 yolları, ortam değişkeniyle argüman aktarımı)
11. **GitHub Actions Şeffaf Bulut Derlemesi + `SHA256SUMS.txt` + `version.json` + Build Provenance Attestation**
12. **Güncelleme Doğrulama Dürüstlük Notu:** İndirilen güncelleme dosyası `version.json` / `SHA256SUMS.txt` SHA-256 özetiyle doğrulanır. Ancak aynı GitHub Release içindeki SHA-256 özeti iletim/MITM bozulmasına karşı korusa da **tek başına ele geçirilmiş bir GitHub hesabına karşı korumaz**; bunun için kod tabanında isteğe bağlı Ed25519 açık anahtar imza doğrulama kancası ve GitHub Build Provenance Attestation desteği bulunur.

## 4. İndirme Doğrulama Adımı
Resmi olmayan kaynaklardan gelen `.exe` dosyalarını **ASLA** çalıştırmayın. Yalnızca `https://github.com/9kavn/GSB_APEX/releases` sayfasından indirin ve PowerShell'de doğrulayın:
```powershell
Get-FileHash .\GSB_APEX.exe -Algorithm SHA256
```
