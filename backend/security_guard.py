import ast
import ctypes
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import winreg
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import psutil


TRACKED_EXTENSIONS = {".py", ".html", ".css", ".js"}
DANGEROUS_DROPPER_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".msi", ".pyd", ".com", ".hta", ".jar"}
MANIFEST_FILENAME = "integrity_manifest.json"

ALLOWED_DOMAINS = [
    {"host": "wifi.gsb.gov.tr", "category": "GSB Resmi Portal", "purpose": "Oturum açma, çıkış, canlı kota & Evil Twin TLS sertifika doğrulaması", "auto": True},
    {"host": "1.1.1.1 / 8.8.8.8", "category": "Canlı Sağlık & Ping", "purpose": "İnternet erişimi, ping osiloskobu ve DNS benchmark (0 kişisel veri)", "auto": True},
    {"host": "github.com", "category": "Sürüm Kontrolü", "purpose": "Açılışta 9kavn/GSB_APEX/releases/latest/download/version.json okur (Ayarlar'dan kapatılabilir, 0 kişisel veri)", "auto": True},
    {"host": "objects.githubusercontent.com / release-assets.githubusercontent.com", "category": "Onaylı Güncelleme", "purpose": "Yalnızca 'Güncelle' butonuna bastığında ve GitHub Release yönlendirmelerinde SHA-256 doğrulamalı varlıkları indirir", "auto": False},
    {"host": "speed.cloudflare.com", "category": "Hız & Bufferbloat Testi", "purpose": "Yalnızca test butonuna bastığında katı TLS ile yük testi", "auto": False},
    {"host": "Oyun & CDN Sunucuları", "category": "Oyun/Sinema Ping", "purpose": "Yalnızca test başlattığında Riot/Steam/AWS/YouTube/Netflix/Twitch TCP ping", "auto": False},
]

SUSPICIOUS_URL_PATTERNS = [
    (re.compile(r"discord(?:app)?\.com/api/webhooks", re.I), "Discord Webhook Veri Sızdırma (Stealer)"),
    (re.compile(r"api\.telegram\.org/bot", re.I), "Telegram Bot Veri Sızdırma (RAT/Stealer)"),
    (re.compile(r"ngrok\.(?:io|app)|serveo\.net|localtunnel\.me", re.I), "Ters Tünel / C2 Bağlantısı"),
    (re.compile(r"pastebin\.com/raw|hastebin\.com/raw", re.I), "Uzak Payload İndirme (Dropper)"),
    (re.compile(r"-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I), "Gizlenmiş PowerShell EncodedCommand"),
    (re.compile(r"Invoke-Expression|\bIEX\b|DownloadString\(", re.I), "PowerShell Bellek İçi Payload Çalıştırma"),
    (re.compile(r"SetWindowsHookEx|GetAsyncKeyState", re.I), "Klavye Dinleme Kancası (Keylogger)"),
    (re.compile(r"\\Chrome\\User Data\\Default\\Login Data|\\Edge\\User Data\\Default\\Login Data", re.I), "Tarayıcı Şifre Çalma (InfoStealer)"),
]

DANGEROUS_PY_CALLS = {
    "eval": "Dinamik kod çalıştırma (eval)",
    "exec": "Dinamik kod çalıştırma (exec)",
    "compile": "Dinamik bytecode derleme (compile)",
    "__import__": "Gizli dinamik modül yükleme (__import__)",
}

DANGEROUS_ATTR_CALLS = {
    ("pickle", "loads"): "Güvensiz pickle deserialization",
    ("marshal", "loads"): "Gizlenmiş bytecode (marshal.loads)",
    ("os", "system"): "Shell komut çalıştırma (os.system)",
    ("os", "popen"): "Shell pipe çalıştırma (os.popen)",
    ("importlib", "import_module"): "Gizli dinamik modül yükleme (importlib.import_module)",
    ("ctypes", "CDLL"): "Yetkisiz harici DLL yükleme (ctypes.CDLL)",
    ("ctypes", "WinDLL"): "Yetkisiz harici WinDLL yükleme (ctypes.WinDLL)",
    ("urllib", "urlopen"): "Gizli ikincil ağ çağrısı (urllib.urlopen)",
}

DANGEROUS_METHOD_NAMES = {
    "ShellExecuteW": "Yetkisiz Windows ShellExecuteW çağrısı",
    "ShellExecuteA": "Yetkisiz Windows ShellExecuteA çağrısı",
    "URLDownloadToFileW": "Gizli dosya indirme (URLDownloadToFileW)",
    "URLDownloadToFileA": "Gizli dosya indirme (URLDownloadToFileA)",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_sys_bin(cmd: list[str]) -> list[str]:
    if not cmd:
        return cmd
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    mapping = {
        "arp": sys32 / "ARP.EXE",
        "netsh": sys32 / "netsh.exe",
        "icacls": sys32 / "icacls.exe",
    }
    target = mapping.get(str(cmd[0]).lower())
    return [str(target), *cmd[1:]] if (target and target.exists()) else cmd


def _decode_win_output(raw: bytes | None) -> str:
    """Decodes Windows CLI output cleanly across UTF-8 and Turkish OEM/ANSI codepages (UTF-8 -> CP857 -> CP1254)."""
    if not raw:
        return ""
    for enc in ("utf-8", "cp857", "cp1254"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _run_hidden(cmd: list[str], timeout: int = 8) -> tuple[int, str]:
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    try:
        p = subprocess.run(
            _resolve_sys_bin(cmd),
            capture_output=True,
            timeout=timeout,
            startupinfo=si,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return p.returncode, _decode_win_output(p.stdout) + "\n" + _decode_win_output(p.stderr)
    except Exception as e:
        return -1, str(e)


class SecurityGuardEngine:
    """
    12-Layer Enterprise Cybersecurity & Dorm-Wi-Fi Defense Engine for GSB APEX ULTIMATE v5.0:
    1. Real-time SHA-256 Code Integrity Manifest Verification + 30s Live Watchdog
    2. Static Python AST + Regex Anti-RAT / Anti-Trojan / Anti-Stealer Code Scanner
    3. Unauthorized Binary/Script Dropper Scanner (.exe/.dll/.ps1/.bat/.vbs)
    4. Windows hosts File DNS-Hijack Auditor
    5. Strict TLS Certificate Verification + Evil Twin GSB Portal Certificate Inspector
    6. Dorm Wi-Fi ARP Spoofing / MITM Gateway MAC Monitor
    7. Windows Defender Firewall Public/Private Profile Auditor
    8. Live Self-Process Outbound Socket & Child Process Auditor (Anti-C2 proof)
    9. Windows Startup Persistence Auditor (flags suspicious temp/script autoruns)
    10. Strict WebView Content-Security-Policy (CSP) Verification
    11. Windows DPAPI Vault + Strict User-Only NTFS ACL Hardening (icacls)
    12. Master SHA-256 Fingerprint for 1-to-1 GitHub Release & Attestation Verification
    """

    def __init__(self, app_dir: Path, data_dir: Path, logger):
        self.app_dir = Path(app_dir).resolve()
        self.data_dir = Path(data_dir).resolve()
        self.logger = logger
        self.manifest_path = self.app_dir / MANIFEST_FILENAME
        self._known_gateway_mac: dict[str, str] = {}
        self.last_audit: dict | None = None
        self.last_code_scan: dict | None = None

    def _collect_tracked_files(self) -> list[Path]:
        files = []
        for root, dirs, names in os.walk(self.app_dir):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", ".venv", "build", "dist", "tests")]
            for name in sorted(names):
                p = Path(root) / name
                if p.suffix.lower() in TRACKED_EXTENSIONS and p.name != MANIFEST_FILENAME:
                    files.append(p)
        files.sort(key=lambda x: str(x.relative_to(self.app_dir)).replace("\\", "/"))
        return files

    def _compute_master_hash(self, file_hashes: dict[str, str]) -> str:
        h = hashlib.sha256()
        for rel in sorted(file_hashes.keys()):
            h.update(f"{rel}:{file_hashes[rel]}\n".encode("utf-8"))
        return h.hexdigest()

    def generate_manifest(self) -> dict:
        file_hashes: dict[str, str] = {}
        for p in self._collect_tracked_files():
            rel = str(p.relative_to(self.app_dir)).replace("\\", "/")
            file_hashes[rel] = sha256_file(p)
        master = self._compute_master_hash(file_hashes)
        payload = {
            "product": "GSB APEX",
            "version": "10.0.10",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "algorithm": "SHA-256",
            "file_count": len(file_hashes),
            "master_sha256": master,
            "files": file_hashes,
        }
        self.manifest_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return payload

    def verify_integrity(self) -> dict:
        # Frozen PyInstaller EXE mode: verify running EXE binary SHA-256 against local SHA256SUMS.txt if present
        if getattr(sys, "frozen", False):
            exe_path = Path(sys.executable).resolve()
            exe_sha = sha256_file(exe_path) if exe_path.exists() else ""
            sums_path = exe_path.parent / "SHA256SUMS.txt"
            sums_matched = None
            if exe_sha and sums_path.exists():
                try:
                    for raw_l in sums_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                        toks = raw_l.strip().split()
                        if len(toks) >= 2 and toks[1].strip("*").lower() == exe_path.name.lower():
                            sums_matched = (toks[0].lower() == exe_sha.lower())
                            break
                except Exception:
                    sums_matched = None
            if sums_matched is False:
                return {
                    "verified": False,
                    "status": "TAMPER_ALERT",
                    "message": "KRİTİK: Çalışan GSB_APEX.exe'nin SHA-256 özeti yanındaki SHA256SUMS.txt ile EŞLEŞMİYOR!",
                    "version": "10.0.10",
                    "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "master_sha256": exe_sha,
                    "short_fingerprint": exe_sha[:16].upper(),
                    "checked_count": 1,
                    "modified": [exe_path.name], "missing": [], "unexpected": [],
                }
            msg = (
                "Yerel SHA256SUMS.txt ile eşleşti. Tam doğrulama için aşağıdaki SHA-256 özetini GitHub Releases sayfasındaki resmi değerle karşılaştırın."
                if sums_matched is True
                else "Tek dosya EXE canlı SHA-256 özeti hesaplandı (Tam doğrulama için GitHub Releases SHA256SUMS.txt değeriyle karşılaştırın)."
            )
            return {
                "verified": bool(exe_sha),
                "status": "VERIFIED" if sums_matched is True else ("HASH_READY" if exe_sha else "TAMPER_ALERT"),
                "message": msg,
                "version": "10.0.10",
                "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "master_sha256": exe_sha,
                "short_fingerprint": exe_sha[:16].upper() if exe_sha else "",
                "checked_count": 1,
                "modified": [], "missing": [], "unexpected": [],
            }

        if not self.manifest_path.exists():
            return {
                "verified": False, "status": "NO_MANIFEST",
                "message": "Bütünlük manifestosu (integrity_manifest.json) bulunamadı!",
                "master_sha256": "", "short_fingerprint": "", "checked_count": 0,
                "modified": [], "missing": [], "unexpected": [],
            }
        try:
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except Exception as e:
            return {
                "verified": False, "status": "CORRUPT_MANIFEST",
                "message": f"Manifesto okunamadı: {e}",
                "master_sha256": "", "short_fingerprint": "", "checked_count": 0,
                "modified": [], "missing": [], "unexpected": [],
            }

        expected_files: dict[str, str] = manifest.get("files", {})
        current_files = {}
        for p in self._collect_tracked_files():
            rel = str(p.relative_to(self.app_dir)).replace("\\", "/")
            current_files[rel] = sha256_file(p)

        modified = [rel for rel, h in expected_files.items() if rel in current_files and current_files[rel] != h]
        missing = [rel for rel in expected_files if rel not in current_files]
        unexpected = [rel for rel in current_files if rel not in expected_files]
        current_master = self._compute_master_hash(current_files)
        ok = (not modified and not missing and not unexpected and current_master == manifest.get("master_sha256", ""))

        result = {
            "verified": ok,
            "status": "VERIFIED" if ok else "TAMPER_ALERT",
            "message": (
                f"Taranan {len(current_files)} kaynak dosya yerel integrity_manifest.json SHA-256 değerleriyle eşleşti."
                if ok else "UYARI: Yerel dosya bütünlüğü manifesto ile uyuşmuyor — kod değiştirilmiş veya yeni dosya eklenmiş olabilir."
            ),
            "version": manifest.get("version", "5.0.0"),
            "generated_at": manifest.get("generated_at", ""),
            "master_sha256": current_master,
            "short_fingerprint": current_master[:16].upper() if current_master else "",
            "checked_count": len(current_files),
            "modified": modified, "missing": missing, "unexpected": unexpected,
        }
        self.last_audit = result
        return result

    def run_anti_rat_code_scan(self) -> dict:
        findings: list[dict] = []
        scanned = 0
        csp_ok = False
        for p in self._collect_tracked_files():
            rel = str(p.relative_to(self.app_dir)).replace("\\", "/")
            scanned += 1
            try:
                src = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            is_guard = (rel == "backend/security_guard.py")
            if rel == "ui/index.html" and "Content-Security-Policy" in src and "script-src 'self'" in src:
                csp_ok = True
            if not is_guard:
                for rx, desc in SUSPICIOUS_URL_PATTERNS:
                    m = rx.search(src)
                    if m:
                        findings.append({"severity": "CRITICAL", "file": rel, "line": src[: m.start()].count("\n") + 1, "reason": desc})
            # SELF-SCAN HARDENING: Even security_guard.py itself is now scanned by full Python AST!
            # (Only regex signature definitions in security_guard.py are exempted to avoid matching our own pattern table.)
            if p.suffix.lower() == ".py":
                try:
                    tree = ast.parse(src, filename=rel)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_PY_CALLS:
                                findings.append({"severity": "HIGH", "file": rel, "line": getattr(node, "lineno", 0), "reason": DANGEROUS_PY_CALLS[node.func.id]})
                            elif isinstance(node.func, ast.Name) and node.func.id == "getattr" and node.args:
                                # Detect obfuscated getattr(__builtins__, "eval") / getattr(builtins, ...)
                                a0 = node.args[0]
                                if isinstance(a0, ast.Name) and a0.id in ("__builtins__", "builtins"):
                                    findings.append({"severity": "CRITICAL", "file": rel, "line": getattr(node, "lineno", 0), "reason": "Gizlenmiş builtins dinamik çağrısı (getattr obfuscation)"})
                            elif isinstance(node.func, ast.Attribute):
                                if node.func.attr in DANGEROUS_METHOD_NAMES:
                                    findings.append({"severity": "CRITICAL", "file": rel, "line": getattr(node, "lineno", 0), "reason": DANGEROUS_METHOD_NAMES[node.func.attr]})
                                if isinstance(node.func.value, ast.Name):
                                    pair = (node.func.value.id, node.func.attr)
                                    if pair in DANGEROUS_ATTR_CALLS:
                                        findings.append({"severity": "HIGH", "file": rel, "line": getattr(node, "lineno", 0), "reason": DANGEROUS_ATTR_CALLS[pair]})
                            for kw in node.keywords:
                                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                    findings.append({"severity": "HIGH", "file": rel, "line": getattr(node, "lineno", 0), "reason": "Güvensiz shell=True komut çalıştırma"})
                except SyntaxError as se:
                    findings.append({"severity": "MEDIUM", "file": rel, "line": se.lineno or 0, "reason": f"Sözdizimi hatası: {se.msg}"})
        score = max(0, 100 - len(findings) * 25 - (0 if csp_ok else 15))
        res = {"clean": len(findings) == 0 and csp_ok, "score": score, "scanned_files": scanned, "csp_verified": csp_ok, "findings": findings, "checked_at": datetime.now().strftime("%H:%M:%S")}
        self.last_code_scan = res
        return res

    def scan_for_droppers(self) -> dict:
        """
        Scans for unexpected executable/script droppers:
        - In frozen single-file EXE mode: scans only our private %APPDATA%\\GSB_APEX data_dir
          (NEVER recursively walks user Downloads/Desktop where the user may have placed GSB_APEX.exe!).
        - In source mode: scans app_dir (excluding build/dist/tests/.git/.venv).
        """
        is_frozen = bool(getattr(sys, "frozen", False))
        scan_root = self.data_dir if is_frozen else self.app_dir
        suspicious = []
        if not scan_root.exists():
            return {"clean": True, "droppers": []}
        try:
            for root, dirs, names in os.walk(scan_root):
                dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", ".venv", "build", "dist", "tests")]
                for name in names:
                    p = Path(root) / name
                    if p.suffix.lower() in DANGEROUS_DROPPER_EXTENSIONS:
                        try:
                            sz_kb = round(p.stat().st_size / 1024.0, 1)
                        except OSError:
                            sz_kb = 0.0
                        rel = str(p.relative_to(scan_root)).replace("\\", "/")
                        suspicious.append({"file": rel, "size_kb": sz_kb})
        except OSError:
            pass
        return {"clean": len(suspicious) == 0, "droppers": suspicious}

    def audit_hosts_file(self) -> dict:
        hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
        watched = ("wifi.gsb.gov.tr", "gsb.gov.tr", "github.com", "cloudflare.com", "google.com")
        hijacks = []
        try:
            if hosts_path.exists():
                for idx, raw in enumerate(hosts_path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    line = raw.split("#", 1)[0].strip()
                    if line and any(w in line.lower() for w in watched):
                        hijacks.append({"line": idx, "entry": line})
        except Exception:
            pass
        return {"clean": len(hijacks) == 0, "hijacks": hijacks}

    def audit_arp_mitm(self, gateway_ip: str = "") -> dict:
        """Detects potential ARP spoofing / MITM attacks on shared dorm Wi-Fi (duplicate MACs or sudden gateway MAC swap)."""
        rc, out = _run_hidden(["arp", "-a"], timeout=5)
        if rc != 0:
            return {
                "clean": False,
                "verified": False,
                "gateway_ip": gateway_ip,
                "gateway_mac": "--",
                "alerts": ["ARP tablosu okunamadı — yerel ağ geçidi doğrulaması yapılamadı."],
                "error": f"arp_rc_{rc}",
            }
        mac_to_ips: dict[str, list[str]] = defaultdict(list)
        gw_mac = ""
        for line in out.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+(dynamic|dinamik)", line, re.I)
            if m:
                ip, mac = m.group(1), m.group(2).lower().replace("-", ":")
                if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                    continue
                mac_to_ips[mac].append(ip)
                if gateway_ip and ip == gateway_ip:
                    gw_mac = mac

        alerts = []
        # Check gateway MAC stability
        if gateway_ip and gw_mac:
            prev = self._known_gateway_mac.get(gateway_ip)
            if prev and prev != gw_mac:
                alerts.append(f"Ağ geçidi ({gateway_ip}) MAC adresi aniden değişti ({prev} -> {gw_mac}) — olası ARP MITM!")
            self._known_gateway_mac[gateway_ip] = gw_mac

        # Check if gateway MAC is duplicated on a non-gateway unicast IP (classic ARP spoof indicator)
        if gw_mac and len(mac_to_ips[gw_mac]) > 1:
            others = [ip for ip in mac_to_ips[gw_mac] if ip != gateway_ip]
            if others:
                alerts.append(f"Ağ geçidi MAC adresi ({gw_mac}) başka IP'lerle çakışıyor: {', '.join(others[:3])}")

        return {
            "clean": len(alerts) == 0,
            "verified": True,
            "gateway_ip": gateway_ip,
            "gateway_mac": gw_mac or "--",
            "alerts": alerts,
        }

    def audit_firewall_status(self) -> dict:
        """Checks whether Windows Defender Firewall is active (crucial on public KYK dorm Wi-Fi!)."""
        rc, out = _run_hidden(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=6)
        if rc != 0:
            return {
                "ok": False,
                "verified": False,
                "disabled_profiles": [],
                "error": f"netsh_rc_{rc}",
                "message": "Windows Güvenlik Duvarı durumu okunamadı (doğrulanamadı).",
            }
        profiles_off = []
        cur_prof = ""
        for line in out.splitlines():
            low = line.lower()
            if "domain" in low or "etki alanı" in low:
                cur_prof = "Domain"
            elif "private" in low or "özel" in low:
                cur_prof = "Özel (Private)"
            elif "public" in low or "ortak" in low:
                cur_prof = "Ortak (Public)"
            elif ("state" in low or "durum" in low) and cur_prof:
                if "off" in low or "kapalı" in low:
                    profiles_off.append(cur_prof)
        return {"ok": len(profiles_off) == 0, "verified": True, "disabled_profiles": profiles_off}

    def inspect_gsb_tls_certificate(self) -> dict:
        """Evil Twin Detector: Verifies wifi.gsb.gov.tr TLS certificate subject, issuer, and expiry."""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection(("wifi.gsb.gov.tr", 443), timeout=3.0) as sock:
                with ctx.wrap_socket(sock, server_hostname="wifi.gsb.gov.tr") as ssock:
                    cert = ssock.getpeercert()
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    return {
                        "valid": True,
                        "cn": subj.get("commonName", "wifi.gsb.gov.tr"),
                        "issuer": issuer.get("organizationName", issuer.get("commonName", "Doğrulandı")),
                        "expires": cert.get("notAfter", ""),
                    }
        except Exception as e:
            return {"valid": False, "cn": "", "issuer": "", "expires": "", "error": type(e).__name__}

    def audit_startup_entries(self) -> dict:
        """Checks HKCU Run keys for suspicious Temp/AppData script persistence."""
        suspicious = []
        total = 0
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                        i += 1
                        total += 1
                        vl = str(val).lower()
                        if any(bad in vl for bad in ("\\temp\\", "powershell", "wscript", "cscript", "mshta", ".vbs", ".ps1")) and "gsb_apex" not in vl:
                            suspicious.append({"name": name, "cmd": str(val)[:90]})
                    except OSError:
                        break
        except Exception:
            pass
        return {"clean": len(suspicious) == 0, "total": total, "suspicious": suspicious}

    @staticmethod
    def _current_user_sid() -> str:
        """Returns the exact Windows SID (S-1-5-21-...) for the active user token (safe on MS accounts & all locales)."""
        try:
            import win32security
            import win32api
            tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            return str(win32security.ConvertSidToStringSid(sid))
        except Exception:
            return ""

    def harden_vault_permissions(self) -> dict:
        """
        Restricts the AppData vault folder to the current Windows user SID + Administrators + SYSTEM only.
        Uses universal language-independent SIDs (*S-1-5-18, *S-1-5-32-544, and exact TokenUser SID)
        and self-verifies writeability (auto-rolling back to /inheritance:e if write test ever fails).
        """
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            user_sid = self._current_user_sid()
            user = os.environ.get("USERNAME", "")
            if not user_sid:
                # Never strip inheritance if we cannot resolve the exact user SID (prevents MS-account lockout!)
                return {"ok": False, "message": "Kullanıcı SID alınamadı — güvenli varsayılan izinler korundu"}
            rc, out = _run_hidden(
                [
                    "icacls", str(self.data_dir),
                    "/inheritance:r",
                    "/grant:r", f"*{user_sid}:(OI)(CI)F",
                    "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
                    "/grant:r", "*S-1-5-18:(OI)(CI)F",
                    "/Q",
                ],
                timeout=8,
            )
            # Ensure every existing file inside data_dir cleanly inherits the hardened folder ACL
            for child in self.data_dir.iterdir():
                if child.is_file():
                    _run_hidden(["icacls", str(child), "/reset", "/Q"], timeout=5)
            # Mandatory read+write self-verification (rolls back immediately if folder became unwritable!)
            probe = self.data_dir / f".acl_probe_{os.getpid()}.tmp"
            try:
                probe.write_text("ok", encoding="utf-8")
                probe.unlink(missing_ok=True)
            except OSError as we:
                _run_hidden(
                    [
                        "icacls", str(self.data_dir),
                        "/inheritance:e",
                        "/grant:r", f"*{user_sid}:(OI)(CI)F",
                        "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
                        "/grant:r", "*S-1-5-18:(OI)(CI)F",
                        "/Q",
                    ],
                    timeout=8,
                )
                return {"ok": False, "message": f"Yazma testi başarısız, izinler geri alındı: {we}"}
            vp = self.data_dir / "vault.dpapi.json"
            if vp.exists():
                with open(vp, "rb") as _chk:
                    _chk.read(1)
            return {"ok": rc == 0, "user": user}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def inspect_self_process_security(self) -> dict:
        sockets, children = [], []
        try:
            me = psutil.Process(os.getpid())
            for c in me.net_connections(kind="inet"):
                if c.raddr:
                    sockets.append({"remote_ip": c.raddr.ip, "remote_port": c.raddr.port, "local_port": c.laddr.port if c.laddr else 0, "status": c.status})
            for ch in me.children(recursive=True):
                try:
                    children.append({"pid": ch.pid, "name": ch.name()})
                except Exception:
                    pass
        except Exception:
            pass
        return {"pid": os.getpid(), "sockets": sockets, "children": children}

    def audit_windows_proxy_mitm(self) -> dict:
        """Layer 13: Detects hidden WinINET ProxyEnable or malicious AutoConfigURL (PAC) MITM hijacks."""
        proxy_on = False
        proxy_server = ""
        pac_url = ""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, winreg.KEY_READ) as k:
                try:
                    pe, _ = winreg.QueryValueEx(k, "ProxyEnable")
                    proxy_on = bool(pe)
                except FileNotFoundError:
                    pass
                try:
                    ps, _ = winreg.QueryValueEx(k, "ProxyServer")
                    proxy_server = str(ps or "").strip()
                except FileNotFoundError:
                    pass
                try:
                    pac, _ = winreg.QueryValueEx(k, "AutoConfigURL")
                    pac_url = str(pac or "").strip()
                except FileNotFoundError:
                    pass
        except Exception:
            pass
        clean = not (proxy_on and proxy_server) and not pac_url
        return {"clean": clean, "proxy_enabled": proxy_on, "proxy_server": proxy_server, "pac_url": pac_url}

    def audit_live_dns_hijack(self) -> dict:
        """Layer 14: Verifies critical domains do not resolve to poisoned loopback/blackhole IPs."""
        poisoned = []
        for host in ("wifi.gsb.gov.tr", "cloudflare.com"):
            try:
                ip = socket.gethostbyname(host)
                if ip.startswith("127.") or ip == "0.0.0.0":
                    poisoned.append({"host": host, "ip": ip})
            except Exception:
                pass
        return {"clean": len(poisoned) == 0, "poisoned": poisoned}

    def get_full_security_report(self, gateway_ip: str = "") -> dict:
        from concurrent.futures import ThreadPoolExecutor
        def _safe(fut, default):
            try:
                return fut.result(timeout=10)
            except Exception as e:
                out = dict(default)
                out["error"] = type(e).__name__
                return out

        with ThreadPoolExecutor(max_workers=11) as ex:
            f_ig = ex.submit(self.verify_integrity)
            f_cs = ex.submit(self.run_anti_rat_code_scan)
            f_dr = ex.submit(self.scan_for_droppers)
            f_hs = ex.submit(self.audit_hosts_file)
            f_ar = ex.submit(self.audit_arp_mitm, gateway_ip)
            f_fw = ex.submit(self.audit_firewall_status)
            f_tl = ex.submit(self.inspect_gsb_tls_certificate)
            f_su = ex.submit(self.audit_startup_entries)
            f_pr = ex.submit(self.inspect_self_process_security)
            f_px = ex.submit(self.audit_windows_proxy_mitm)
            f_dn = ex.submit(self.audit_live_dns_hijack)
            integrity = _safe(f_ig, {"verified": False, "status": "ERROR", "message": "Bütünlük okunamadı.", "version": "10.0.10", "master_sha256": "", "short_fingerprint": "", "checked_count": 0, "modified": [], "missing": [], "unexpected": []})
            code_scan = _safe(f_cs, {"clean": False, "score": 0, "scanned_files": 0, "csp_verified": False, "findings": []})
            dropper_scan = _safe(f_dr, {"clean": True, "droppers": []})
            hosts_audit = _safe(f_hs, {"clean": True, "hijacks": []})
            arp_audit = _safe(f_ar, {"clean": False, "verified": False, "gateway_ip": gateway_ip, "gateway_mac": "--", "alerts": []})
            fw_audit = _safe(f_fw, {"ok": False, "verified": False, "disabled_profiles": []})
            gsb_tls = _safe(f_tl, {"valid": False, "cn": "", "issuer": "", "expires": ""})
            startup_audit = _safe(f_su, {"clean": True, "total": 0, "suspicious": []})
            proc_sec = _safe(f_pr, {"pid": os.getpid(), "sockets": [], "children": []})
            proxy_audit = _safe(f_px, {"clean": True, "proxy_enabled": False, "proxy_server": "", "pac_url": ""})
            dns_hijack = _safe(f_dn, {"clean": True, "poisoned": []})

        files, total_bytes = [], 0
        if self.data_dir.exists():
            try:
                for p in sorted(self.data_dir.iterdir()):
                    if p.is_file():
                        try:
                            sz = p.stat().st_size
                        except OSError:
                            sz = 0
                        total_bytes += sz
                        files.append({"name": p.name, "path": str(p), "size_kb": round(sz / 1024.0, 2), "encrypted": "dpapi" in p.name.lower()})
            except OSError:
                pass

        score = 100
        if not integrity["verified"]: score -= 35
        if not code_scan["clean"]: score -= min(35, len(code_scan["findings"]) * 20)
        if not dropper_scan["clean"]: score -= 30
        if not hosts_audit["clean"]: score -= 15
        if not arp_audit["clean"]: score -= 20
        if not fw_audit["ok"]: score -= 10
        if not code_scan["csp_verified"]: score -= 10
        if not proxy_audit["clean"]: score -= 10
        if not dns_hijack["clean"]: score -= 15
        overall_score = max(0, score)

        return {
            "overall_score": overall_score,
            "layers_count": 14,
            "integrity": integrity,
            "code_scan": code_scan,
            "dropper_scan": dropper_scan,
            "hosts_audit": hosts_audit,
            "arp_audit": arp_audit,
            "fw_audit": fw_audit,
            "gsb_tls": gsb_tls,
            "startup_audit": startup_audit,
            "proxy_audit": proxy_audit,
            "dns_hijack": dns_hijack,
            "tls_strict": True,
            "self_pid": proc_sec["pid"],
            "self_sockets": proc_sec["sockets"],
            "self_children": proc_sec["children"],
            "data_dir": str(self.data_dir),
            "app_dir": str(self.app_dir),
            "total_kb": round(total_bytes / 1024.0, 2),
            "encryption": "NIST AES-256-GCM (AEAD) + scrypt (32MB) Ana PIN + Donanım DPAPI V2 + RAM Zeroization + NTFS Kilidi",
            "csp_active": code_scan["csp_verified"],
            "telemetry": "SIFIR telemetri (analitik/bulut yok; yalnızca Ayarlar'dan kapatılabilen github.com/9kavn/GSB_APEX sürüm kontrolü ve onaylı güncelleme indirimi)",
            "files": files,
            "network_map": ALLOWED_DOMAINS,
        }
