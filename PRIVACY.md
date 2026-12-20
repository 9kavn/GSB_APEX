# Privacy Policy / Gizlilik Politikası — GSB APEX

**Project:** GSB APEX (`https://github.com/9kavn/GSB_APEX`)  
**Maintainer:** `@9kavn`  
**License:** MIT

---

## English Summary (for Open-Source Verification & Code Signing Review)

GSB APEX is a strictly local Windows desktop utility for managing official Turkish KYK/GSB dormitory Wi-Fi (`wifi.gsb.gov.tr`) sessions, local RF Wi-Fi diagnostics, network optimization, and bufferbloat testing.

1. **Zero Telemetry & Zero Cloud Storage:** GSB APEX does **not** collect, transmit, sell, or store any analytics, crash telemetry, usage statistics, or personal data on any developer-controlled or third-party cloud server.
2. **Local-Only Credential Storage:** User credentials (saved only if the user explicitly adds an account) are stored solely on the user's own computer under `%APPDATA%\GSB_APEX\` using hardware-bound Windows DPAPI V2, optional NIST AES-256-GCM + `scrypt` Master PIN encryption, and user-only NTFS SID permissions.
3. **Explicit & Transparent Network Connections:**
   * `wifi.gsb.gov.tr` (HTTPS, strict TLS verification): Only for official GSB dormitory portal login, quota query, and logout.
   * `1.1.1.1` / `8.8.8.8` / `cloudflare.com`: Live connectivity / ping health probe (zero personal data).
   * `github.com` / `objects.githubusercontent.com` / `release-assets.githubusercontent.com`: Optional update check reading `https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json` (can be disabled in Settings) and user-approved SHA-256 verified binary download.
   * `speed.cloudflare.com` & standard game/video CDN endpoints: Only when the user manually triggers a Bufferbloat or ping test.
4. **Log & Screenshot Redaction:** Local logs and exported diagnostics automatically mask 11-digit national IDs, credentials, user profile paths (`%USERPROFILE%`), and local network identifiers. Built-in Anonymous/Demo mode (`--demo` or topbar toggle) masks on-screen personal fields for safe sharing.

---

## Türkçe Özet

* **Sıfır Telemetri ve Sıfır Bulut:** Uygulama hiçbir geliştirici sunucusuna, analitik servisine veya 3. tarafa kişisel veri göndermez.
* **Yalnızca Yerel Şifreli Depolama:** Hesap kasası ve ayarlar yalnızca kullanıcının bilgisayarında `%APPDATA%\GSB_APEX\` klasöründe Donanım Entropili Windows DPAPI V2 + isteğe bağlı NIST AES-256-GCM / `scrypt` Ana PIN + kullanıcı SID'ine özel NTFS izinleriyle saklanır.
* **Şeffaf Ağ İzinleri:** Yalnızca resmi `wifi.gsb.gov.tr` portalı, canlı ping kontrolleri, Ayarlar'dan kapatılabilen GitHub Releases sürüm kontrolü (`version.json`) ve kullanıcının elle başlattığı hız/Bufferbloat testleri dışında dış bağlantı kurulmaz.
* **Otomatik Maskeleme:** Günlüklerde T.C. Kimlik numaraları, şifreler ve kullanıcı yolları otomatik maskelenir; **Anonim Mod** ile ekran görüntüsü alırken kişisel bilgiler gizlenebilir.
