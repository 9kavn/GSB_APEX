import base64
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse, urlsplit

import requests


APP_VERSION = "10.0.10"
GITHUB_REPO = "9kavn/GSB_APEX"
VERSION_JSON_URL = "https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json"
RELEASES_PAGE_URL = "https://github.com/9kavn/GSB_APEX/releases"
ALLOWED_UPDATE_HOSTS = frozenset({
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})
MAX_UPDATE_BYTES = 200 * 1024 * 1024  # 200 MB hard ceiling

# Optional Ed25519 raw 32-byte public key (base64). Leave empty if not signing releases with Ed25519 yet.
ED25519_PUBLIC_KEY_B64 = ""

SHA256_SECURITY_NOTE = (
    "Aynı GitHub Release içindeki SHA-256 özeti indirme/iletim bozulmasına ve MITM müdahalesine karşı korur; "
    "ancak tek başına ele geçirilmiş bir GitHub hesabına karşı koruma sağlamaz. "
    "Ek doğrulama için isteğe bağlı Ed25519 imza kancası ve GitHub Build Provenance Attestation desteklenir."
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
_QUERY_SECRET_RE = re.compile(r"\?[^\s\"'<>|]+")
_TOKEN_KV_RE = re.compile(r"\b(jwt|sig|signature|token|se|sp|sv|sr|skoid|sktid)=[^\s&\"'<>]+", re.I)


def _sanitize_url_for_log(url: str) -> str:
    """Strips query strings, fragments, and credentials so signed SAS/JWT tokens are never logged."""
    try:
        sp = urlsplit(str(url or "").strip())
        if sp.scheme and sp.hostname:
            return f"{sp.scheme}://{sp.hostname}{sp.path}"
    except Exception:
        pass
    return _QUERY_SECRET_RE.sub("", str(url or "").strip())[:140]


def _sanitize_error_for_log(err) -> str:
    txt = str(err or "").strip()
    txt = _QUERY_SECRET_RE.sub("", txt)
    txt = _TOKEN_KV_RE.sub(r"\1=***", txt)
    return txt[:160]


def parse_semver(ver: str) -> tuple[int, int, int]:
    """Parses 'v10.1.0', '10.1.0-rc1', or '10.1' into a 3-tuple (major, minor, patch)."""
    raw = str(ver or "").strip().lstrip("vV")
    core = raw.split("-", 1)[0].split("+", 1)[0]
    parts = []
    for tok in core.split("."):
        m = re.match(r"^\d+", tok.strip())
        if m:
            parts.append(int(m.group(0)))
        else:
            break
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def is_newer_version(remote_ver: str, current_ver: str = APP_VERSION) -> bool:
    """Returns True strictly when remote_ver > current_ver by semantic version."""
    r = parse_semver(remote_ver)
    c = parse_semver(current_ver)
    if r == (0, 0, 0):
        return False
    return r > c


def is_allowed_update_url(url: str) -> bool:
    """Strictly permits HTTPS URLs only on github.com or objects.githubusercontent.com (no credentials, no HTTP)."""
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_UPDATE_HOSTS


def verify_ed25519_signature(payload_bytes: bytes, signature_b64: str, public_key_b64: str = ED25519_PUBLIC_KEY_B64) -> tuple[bool, str]:
    """
    Optional Ed25519 signature verification hook.
    - When public_key_b64 is empty, returns (True, 'optional_unconfigured') so SHA-256 verification proceeds.
    - When public_key_b64 is configured, requires a valid base64 Ed25519 signature over payload_bytes.
    """
    pk_b64 = (public_key_b64 or "").strip()
    if not pk_b64:
        return True, "optional_unconfigured"
    sig_b64 = (signature_b64 or "").strip()
    if not sig_b64:
        return False, "Ed25519 açık anahtarı tanımlı ancak sürüm imzası (ed25519_sig) eksik."
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pk_b64))
        pub.verify(base64.b64decode(sig_b64), payload_bytes)
        return True, "ed25519_verified"
    except Exception as e:
        return False, f"Ed25519 imza doğrulaması başarısız: {type(e).__name__}"


def cleanup_old_update_artifacts(exe_path: Path | None = None) -> int:
    """
    Removes leftover '<exe>.old' and stale download temp files next to the running EXE after a successful swap.
    Never touches %APPDATA%\\GSB_APEX\\ user files.
    """
    if exe_path is None:
        if not getattr(sys, "frozen", False):
            return 0
        exe_path = Path(os.path.abspath(sys.executable))
    exe_path = Path(exe_path).resolve()
    parent = exe_path.parent
    removed = 0
    candidates = [
        parent / f"{exe_path.name}.old",
    ]
    try:
        for p in parent.glob(f"{exe_path.name}.download.*.tmp"):
            candidates.append(p)
    except Exception:
        pass
    for c in candidates:
        try:
            if c.exists() and c.is_file():
                c.unlink()
                removed += 1
        except Exception:
            pass
    return removed


def build_swap_ps1_script() -> str:
    """
    Returns a pure Windows PowerShell (.ps1) atomic EXE swap + rollback script.
    Requires ZERO Python installation; receives all paths & PIDs exclusively via environment variables
    to protect against spaces, Turkish characters, parentheses, and command injection.
    Waits for both Python child PID and PyInstaller --onefile bootloader parent PPID before swapping.
    """
    return (
        "$ErrorActionPreference = 'Stop'\r\n"
        "$pidRaw = $env:GSB_UPD_PID\r\n"
        "$ppidRaw = $env:GSB_UPD_PPID\r\n"
        "$target = $env:GSB_UPD_TARGET\r\n"
        "$newExe = $env:GSB_UPD_NEW\r\n"
        "$oldExe = $env:GSB_UPD_OLD\r\n"
        "$logFile = $env:GSB_UPD_LOG\r\n"
        "$waitSec = 25\r\n"
        "if ($env:GSB_UPD_WAIT_SEC -match '^\\d+$') { $waitSec = [int]$env:GSB_UPD_WAIT_SEC }\r\n"
        "$relaunch = ($env:GSB_UPD_RELAUNCH -eq '1')\r\n"
        "$simFail = ($env:GSB_UPD_SIMULATE_FAIL -eq '1')\r\n"
        "$selfScript = $MyInvocation.MyCommand.Path\r\n"
        "function Write-SwapLog([string]$msg) {\r\n"
        "    if (-not $logFile) { return }\r\n"
        "    try { Add-Content -LiteralPath $logFile -Value (\"[\" + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + \"] \" + $msg) -Encoding utf8 } catch {}\r\n"
        "}\r\n"
        "function Wait-PidExit([string]$rawId, [int]$sec) {\r\n"
        "    if ($rawId -notmatch '^\\d+$' -or [int]$rawId -le 0) { return $true }\r\n"
        "    $idInt = [int]$rawId\r\n"
        "    $deadline = (Get-Date).AddSeconds($sec)\r\n"
        "    while ((Get-Date) -lt $deadline) {\r\n"
        "        $proc = Get-Process -Id $idInt -ErrorAction SilentlyContinue\r\n"
        "        if (-not $proc) { return $true }\r\n"
        "        Start-Sleep -Milliseconds 200\r\n"
        "    }\r\n"
        "    return (-not (Get-Process -Id $idInt -ErrorAction SilentlyContinue))\r\n"
        "}\r\n"
        "try {\r\n"
        "    Write-SwapLog 'swap_started'\r\n"
        "    if (-not $target -or -not $newExe -or -not $oldExe) { Write-SwapLog 'err_missing_env'; exit 2 }\r\n"
        "    if (-not (Test-Path -LiteralPath $newExe)) { Write-SwapLog 'err_missing_new'; exit 3 }\r\n"
        "    if (-not (Wait-PidExit $pidRaw $waitSec)) { Write-SwapLog 'err_pid_timeout'; exit 4 }\r\n"
        "    if (-not (Wait-PidExit $ppidRaw $waitSec)) { Write-SwapLog 'err_ppid_timeout'; exit 4 }\r\n"
        "    Start-Sleep -Milliseconds 300\r\n"
        "    if (Test-Path -LiteralPath $oldExe) {\r\n"
        "        Remove-Item -LiteralPath $oldExe -Force -ErrorAction SilentlyContinue\r\n"
        "    }\r\n"
        "    $movedOld = $false\r\n"
        "    for ($i = 0; $i -lt 15; $i++) {\r\n"
        "        try {\r\n"
        "            if (Test-Path -LiteralPath $target) {\r\n"
        "                Move-Item -LiteralPath $target -Destination $oldExe -Force\r\n"
        "                $movedOld = $true\r\n"
        "            }\r\n"
        "            break\r\n"
        "        } catch {\r\n"
        "            Start-Sleep -Milliseconds 300\r\n"
        "        }\r\n"
        "    }\r\n"
        "    if ((Test-Path -LiteralPath $target) -and -not $movedOld) { Write-SwapLog 'err_target_locked'; exit 5 }\r\n"
        "    try {\r\n"
        "        if ($simFail) { throw 'Simulated swap failure for rollback verification' }\r\n"
        "        Move-Item -LiteralPath $newExe -Destination $target -Force\r\n"
        "    } catch {\r\n"
        "        Write-SwapLog ('err_swap_rollback: ' + $_.Exception.GetType().Name)\r\n"
        "        if ($movedOld -and (Test-Path -LiteralPath $oldExe)) {\r\n"
        "            try { Move-Item -LiteralPath $oldExe -Destination $target -Force } catch {}\r\n"
        "        }\r\n"
        "        exit 6\r\n"
        "    }\r\n"
        "    Write-SwapLog 'swap_ok'\r\n"
        "    if ($relaunch -and (Test-Path -LiteralPath $target)) {\r\n"
        "        Get-ChildItem Env: | Where-Object { $_.Name -match '^(_PYI_|_MEIPASS|PYINSTALLER_)' } | ForEach-Object { Remove-Item ('Env:' + $_.Name) -ErrorAction SilentlyContinue }\r\n"
        "        Start-Sleep -Milliseconds 350\r\n"
        "        $workDir = Split-Path -Parent $target\r\n"
        "        Start-Process -FilePath $target -WorkingDirectory $workDir\r\n"
        "        Write-SwapLog 'relaunch_ok'\r\n"
        "    }\r\n"
        "    exit 0\r\n"
        "} finally {\r\n"
        "    if ($selfScript -and (Test-Path -LiteralPath $selfScript)) {\r\n"
        "        Remove-Item -LiteralPath $selfScript -Force -ErrorAction SilentlyContinue\r\n"
        "    }\r\n"
        "}\r\n"
    )


def _detect_bootloader_ppid(target_exe: Path) -> int:
    """For PyInstaller --onefile builds, returns the parent bootloader PID if it owns the same EXE binary."""
    try:
        import psutil
        parent = psutil.Process(os.getpid()).parent()
        if not parent or parent.pid <= 4:
            return 0
        p_exe = ""
        try:
            p_exe = str(Path(parent.exe()).resolve()).lower()
        except Exception:
            pass
        if p_exe and p_exe == str(target_exe.resolve()).lower():
            return int(parent.pid)
        if parent.name().lower() == target_exe.name.lower():
            return int(parent.pid)
    except Exception:
        pass
    return 0


def _resolve_powershell_exe() -> str:
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    ps = sys_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(ps) if ps.exists() else "powershell.exe"


class AppUpdater:
    """
    Zero-API-limit, Python-free self-updater for GSB APEX:
    - Reads static version.json directly from github.com/9kavn/GSB_APEX/releases/latest/download/version.json
    - Enforces HTTPS + host allowlist on every request and redirect hop
    - Verifies SHA-256 (plus optional Ed25519 hook) before atomic swap
    - Uses a built-in Windows PowerShell (.ps1) helper with env-var argument passing and automatic .old rollback
    - Never touches %APPDATA%\\GSB_APEX\\ user data files
    """

    def __init__(
        self,
        logger,
        current_version: str = APP_VERSION,
        version_url: str = VERSION_JSON_URL,
        public_key_b64: str = ED25519_PUBLIC_KEY_B64,
    ):
        self.logger = logger
        self.current_version = current_version
        self.version_url = version_url
        self.public_key_b64 = public_key_b64
        self._lock = threading.Lock()
        self._progress_lock = threading.Lock()
        self._progress: dict = {
            "active": False,
            "stage": "idle",
            "downloaded_mb": 0.0,
            "total_mb": 0.0,
            "pct": 0,
            "message": "",
        }
        self.last_check: dict | None = None
        self._busy = False

    def _set_progress(self, *, active: bool, stage: str, downloaded_bytes: int = 0, total_bytes: int = 0, pct: int | None = None, message: str = "") -> None:
        dl_mb = round(max(0, downloaded_bytes) / (1024 * 1024), 2)
        tot_mb = round(max(0, total_bytes) / (1024 * 1024), 2)
        if pct is None:
            pct = int(min(94, round((downloaded_bytes / total_bytes) * 94))) if total_bytes > 0 else 0
        with self._progress_lock:
            self._progress = {
                "active": bool(active),
                "stage": stage,
                "downloaded_mb": dl_mb,
                "total_mb": tot_mb,
                "pct": max(0, min(100, int(pct))),
                "message": message,
            }

    def get_progress(self) -> dict:
        with self._progress_lock:
            return dict(self._progress)

    def _safe_get(self, url: str, timeout: float = 4.0, stream: bool = False, max_redirects: int = 5) -> requests.Response:
        if not is_allowed_update_url(url):
            raise ValueError(f"İzin verilmeyen güncelleme adresi reddedildi: {_sanitize_url_for_log(url)}")
        sess = requests.Session()
        sess.headers.update({
            "User-Agent": f"GSB-APEX/{self.current_version} (Windows)",
            "Accept": "application/json, application/octet-stream, */*",
        })
        cur = url
        try:
            for _ in range(max_redirects + 1):
                resp = sess.get(cur, timeout=timeout, verify=True, allow_redirects=False, stream=stream)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("Location", "").strip()
                    resp.close()
                    if not loc:
                        raise ValueError("Boş yönlendirme (redirect) başlığı.")
                    nxt = urljoin(cur, loc)
                    if not is_allowed_update_url(nxt):
                        raise ValueError(f"İzin verilmeyen yönlendirme hedefi reddedildi: {_sanitize_url_for_log(nxt)}")
                    cur = nxt
                    continue
                resp._gsb_session = sess  # keep session alive until caller closes resp
                return resp
            raise ValueError("Çok fazla yönlendirme (redirect) tespit edildi.")
        except Exception:
            try:
                sess.close()
            except Exception:
                pass
            raise

    @staticmethod
    def _close_resp(resp: requests.Response | None) -> None:
        if resp is None:
            return
        try:
            resp.close()
        except Exception:
            pass
        sess = getattr(resp, "_gsb_session", None)
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass

    def check_for_updates(self, timeout: float = 4.0) -> dict:
        """Quietly checks static version.json; never raises on network or captive-portal errors."""
        now_s = datetime.now().strftime("%H:%M:%S")
        base = {
            "ok": False,
            "update_available": False,
            "current_version": self.current_version,
            "latest_version": self.current_version,
            "asset_name": "GSB_APEX.exe",
            "sha256": "",
            "size_bytes": 0,
            "size_mb": 0.0,
            "release_url": RELEASES_PAGE_URL,
            "download_url": "",
            "notes": "",
            "security_note": SHA256_SECURITY_NOTE,
            "can_auto_swap": bool(getattr(sys, "frozen", False)),
            "checked_at": now_s,
            "error": "",
        }
        resp = None
        try:
            resp = self._safe_get(self.version_url, timeout=timeout, stream=False)
            if resp.status_code != 200:
                base["error"] = f"HTTP {resp.status_code}"
                if self.logger:
                    self.logger.warn(f"Güncelleme kontrolü başarısız: HTTP {resp.status_code}")
                self.last_check = base
                return base
            data = resp.json()
            if not isinstance(data, dict):
                base["error"] = "Geçersiz version.json biçimi."
                if self.logger:
                    self.logger.warn("Güncelleme kontrolü başarısız: Geçersiz version.json biçimi.")
                self.last_check = base
                return base

            latest = str(data.get("version") or "").strip()
            asset_name = str(data.get("asset_name") or "GSB_APEX.exe").strip()
            sha256 = str(data.get("sha256") or "").strip().lower()
            release_url = str(data.get("release_url") or RELEASES_PAGE_URL).strip()
            download_url = str(data.get("download_url") or "").strip()
            if not download_url and latest:
                tag = latest if latest.startswith("v") else f"v{latest}"
                download_url = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/{asset_name}"
            notes = str(data.get("notes") or "").strip()[:300]
            try:
                size_bytes = max(0, int(data.get("size_bytes") or 0))
            except Exception:
                size_bytes = 0

            if not is_allowed_update_url(release_url):
                release_url = RELEASES_PAGE_URL
            if download_url and not is_allowed_update_url(download_url):
                base["error"] = f"İzin verilmeyen indirme adresi reddedildi: {_sanitize_url_for_log(download_url)}"
                if self.logger:
                    self.logger.warn(f"Güncelleme kontrolü engellendi: {base['error']}")
                self.last_check = base
                return base

            newer = is_newer_version(latest, self.current_version)
            res = dict(base)
            res.update({
                "ok": True,
                "update_available": newer,
                "latest_version": latest or self.current_version,
                "asset_name": asset_name,
                "sha256": sha256,
                "size_bytes": size_bytes,
                "size_mb": round(size_bytes / (1024 * 1024), 1) if size_bytes else 0.0,
                "release_url": release_url,
                "download_url": download_url,
                "sha256sums_url": str(data.get("sha256sums_url") or "").strip(),
                "ed25519_sig": str(data.get("ed25519_sig") or "").strip(),
                "notes": notes,
            })
            self.last_check = res
            if newer and self.logger:
                self.logger.info(f"Yeni GSB APEX sürümü mevcut: {res['latest_version']} (mevcut: v{self.current_version})")
            return res
        except Exception as e:
            clean_err = _sanitize_error_for_log(e) or type(e).__name__
            base["error"] = clean_err
            if self.logger:
                self.logger.warn(f"Güncelleme kontrolü alınamadı ({type(e).__name__}): {clean_err}")
            self.last_check = base
            return base
        finally:
            self._close_resp(resp)

    def _fetch_expected_sha_from_sums(self, sums_url: str, asset_name: str, timeout: float = 5.0) -> str:
        if not sums_url or not is_allowed_update_url(sums_url):
            return ""
        resp = None
        try:
            resp = self._safe_get(sums_url, timeout=timeout, stream=False)
            if resp.status_code != 200:
                return ""
            for line in resp.text.splitlines():
                toks = line.strip().split()
                if len(toks) >= 2 and toks[1].strip("*").lower() == asset_name.lower() and _SHA256_RE.match(toks[0]):
                    return toks[0].lower()
        except Exception:
            pass
        finally:
            self._close_resp(resp)
        return ""

    def download_and_verify(self, meta: dict | None = None, target_exe: Path | None = None, timeout: float = 30.0) -> dict:
        """
        Downloads the verified update into the same folder as the running EXE under a temporary filename,
        validates SHA-256 (and optional Ed25519 hook), and stages '<exe>.new'.
        Deletes temp files immediately on any verification mismatch.
        """
        info = meta or self.last_check
        if not info or not info.get("update_available"):
            return {"ok": False, "error": "no_update", "message": "İndirilecek yeni sürüm bulunamadı."}

        is_frozen = bool(getattr(sys, "frozen", False))
        if target_exe is None:
            if not is_frozen:
                return {
                    "ok": False,
                    "source_mode": True,
                    "error": "source_mode",
                    "message": "Kaynak koddan (Python) çalışırken otomatik EXE değiştirme kapalıdır. Güncellemeyi GitHub Releases üzerinden veya git pull ile alabilirsiniz.",
                }
            target_exe = Path(os.path.abspath(sys.executable))
        target_exe = Path(target_exe).resolve()

        download_url = str(info.get("download_url") or "").strip()
        if not is_allowed_update_url(download_url):
            return {"ok": False, "error": "disallowed_domain", "message": "İzin verilmeyen güncelleme indirme domaini reddedildi."}

        expected_sha = str(info.get("sha256") or "").strip().lower()
        sums_url = str(info.get("sha256sums_url") or "").strip()
        asset_name = str(info.get("asset_name") or "GSB_APEX.exe").strip()
        if not expected_sha and sums_url:
            expected_sha = self._fetch_expected_sha_from_sums(sums_url, asset_name)
        elif expected_sha and sums_url:
            sums_sha = self._fetch_expected_sha_from_sums(sums_url, asset_name)
            if sums_sha and sums_sha != expected_sha:
                return {"ok": False, "error": "sha256_conflict", "message": "version.json ve SHA256SUMS.txt özetleri uyuşmuyor — güncelleme iptal edildi."}

        if not _SHA256_RE.match(expected_sha):
            return {"ok": False, "error": "missing_sha256", "message": "Geçerli SHA-256 özeti bulunamadığı için güncelleme iptal edildi."}

        tmp_path = target_exe.parent / f"{target_exe.name}.download.{os.getpid()}.tmp"
        staged_path = target_exe.parent / f"{target_exe.name}.new"
        resp = None
        expected_total = 0
        try:
            expected_total = max(0, int(info.get("size_bytes") or 0))
        except Exception:
            expected_total = 0
        self._set_progress(active=True, stage="downloading", downloaded_bytes=0, total_bytes=expected_total, pct=2, message="Güncelleme sunucusuna bağlanılıyor...")
        try:
            target_exe.parent.mkdir(parents=True, exist_ok=True)
            resp = self._safe_get(download_url, timeout=timeout, stream=True)
            if resp.status_code != 200:
                self._set_progress(active=False, stage="error", message=f"HTTP {resp.status_code}")
                return {"ok": False, "error": f"http_{resp.status_code}", "message": f"Güncelleme indirilemedi (HTTP {resp.status_code})."}

            try:
                cl = int(resp.headers.get("Content-Length") or 0)
                if cl > 0:
                    expected_total = cl
            except Exception:
                pass

            hasher = hashlib.sha256()
            total = 0
            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_UPDATE_BYTES:
                        raise ValueError("Dosya boyutu güvenlik sınırını (200 MB) aştı.")
                    hasher.update(chunk)
                    fh.write(chunk)
                    dl_mb = total / (1024 * 1024)
                    if expected_total > 0:
                        tot_mb = expected_total / (1024 * 1024)
                        pct_dl = min(94, int(round((total / expected_total) * 94)))
                        self._set_progress(
                            active=True,
                            stage="downloading",
                            downloaded_bytes=total,
                            total_bytes=expected_total,
                            pct=pct_dl,
                            message=f"İndiriliyor: {dl_mb:.1f} / {tot_mb:.1f} MB (%{min(99, int(round((total / expected_total) * 100)))})",
                        )
                    else:
                        self._set_progress(
                            active=True,
                            stage="downloading",
                            downloaded_bytes=total,
                            total_bytes=0,
                            pct=35,
                            message=f"İndiriliyor: {dl_mb:.1f} MB",
                        )

            self._set_progress(active=True, stage="verifying", downloaded_bytes=total, total_bytes=max(total, expected_total), pct=96, message="SHA-256 bütünlüğü doğrulanıyor...")
            actual_sha = hasher.hexdigest().lower()
            if actual_sha != expected_sha:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                self._set_progress(active=False, stage="error", message="SHA-256 doğrulaması başarısız!")
                if self.logger:
                    self.logger.error(f"Güncelleme SHA-256 uyuşmazlığı! Beklenen={expected_sha[:16]}.. Alınan={actual_sha[:16]}..")
                return {
                    "ok": False,
                    "error": "sha256_mismatch",
                    "message": "SHA-256 doğrulaması başarısız! Geçici dosya silindi ve güncelleme iptal edildi.",
                }

            sig_ok, sig_msg = verify_ed25519_signature(actual_sha.encode("ascii"), str(info.get("ed25519_sig") or ""), self.public_key_b64)
            if not sig_ok:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                self._set_progress(active=False, stage="error", message=sig_msg)
                return {"ok": False, "error": "ed25519_failed", "message": sig_msg}

            if staged_path.exists():
                staged_path.unlink(missing_ok=True)
            os.replace(str(tmp_path), str(staged_path))
            self._set_progress(active=True, stage="swapping", downloaded_bytes=total, total_bytes=total, pct=99, message="Doğrulandı — kapatılıp yeni sürüm başlatılıyor...")
            if self.logger:
                self.logger.success(f"Güncelleme indirildi ve SHA-256 doğrulandı ({round(total / (1024 * 1024), 2)} MB).")
            return {
                "ok": True,
                "staged_path": str(staged_path),
                "target_path": str(target_exe),
                "sha256": actual_sha,
                "size_bytes": total,
                "ed25519_status": sig_msg,
            }
        except Exception as e:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
            clean_err = _sanitize_error_for_log(e) or type(e).__name__
            self._set_progress(active=False, stage="error", message=clean_err)
            if self.logger:
                self.logger.warn(f"Güncelleme indirme hatası ({type(e).__name__}): {clean_err}")
            return {"ok": False, "error": "download_failed", "message": f"Güncelleme indirme hatası: {clean_err}"}
        finally:
            self._close_resp(resp)

    def launch_atomic_swap(
        self,
        target_exe: Path,
        staged_exe: Path,
        wait_pid: int | None = None,
        wait_timeout_sec: int = 25,
        relaunch: bool = True,
        simulate_fail: bool = False,
        wait_for_helper: bool = False,
    ) -> dict:
        """
        Writes a temporary PowerShell (.ps1) helper in %TEMP% and launches it with shell=False,
        passing all file paths and PID strictly through environment variables (zero Python needed).
        """
        target = Path(target_exe).resolve()
        staged = Path(staged_exe).resolve()
        old_backup = target.parent / f"{target.name}.old"
        if not staged.exists():
            return {"ok": False, "message": "Doğrulanmış yeni sürüm dosyası bulunamadı."}

        script_path = Path(tempfile.gettempdir()) / f"gsb_apex_swap_{os.getpid()}_{int(datetime.now().timestamp())}.ps1"
        script_path.write_text(build_swap_ps1_script(), encoding="utf-8-sig")

        # CRITICAL: Strip PyInstaller 6.x internal env vars (_PYI_PARENT_PROCESS_LEVEL, _PYI_APPLICATION_HOME_DIR, _MEIPASS2)
        # so the relaunched new --onefile EXE boots cleanly as a fresh top-level process instead of failing parent-PID validation!
        swap_env = {
            k: v for k, v in os.environ.items()
            if not k.upper().startswith(("_PYI_", "_MEIPASS", "PYINSTALLER_"))
        }
        eff_pid = os.getpid() if wait_pid is None else int(wait_pid)
        eff_ppid = _detect_bootloader_ppid(target) if eff_pid > 0 and wait_pid is None else 0
        swap_log = Path(tempfile.gettempdir()) / "gsb_apex_swap.log"
        swap_env["GSB_UPD_PID"] = str(eff_pid)
        swap_env["GSB_UPD_PPID"] = str(eff_ppid)
        swap_env["GSB_UPD_TARGET"] = str(target)
        swap_env["GSB_UPD_NEW"] = str(staged)
        swap_env["GSB_UPD_OLD"] = str(old_backup)
        swap_env["GSB_UPD_LOG"] = str(swap_log)
        swap_env["GSB_UPD_WAIT_SEC"] = str(max(2, int(wait_timeout_sec)))
        swap_env["GSB_UPD_RELAUNCH"] = "1" if relaunch else "0"
        swap_env["GSB_UPD_SIMULATE_FAIL"] = "1" if simulate_fail else "0"

        cmd = [
            _resolve_powershell_exe(),
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(script_path),
        ]
        # Never combine CREATE_NO_WINDOW with DETACHED_PROCESS (mutually exclusive on Win32 CreateProcess!)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if not wait_for_helper:
            flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

        try:
            proc = subprocess.Popen(cmd, env=swap_env, creationflags=flags, close_fds=True)
            if wait_for_helper:
                rc = proc.wait(timeout=max(10, wait_timeout_sec + 10))
                return {"ok": rc == 0, "returncode": rc, "script": str(script_path), "old_path": str(old_backup)}
            return {"ok": True, "helper_pid": proc.pid, "script": str(script_path), "old_path": str(old_backup)}
        except Exception as e:
            try:
                script_path.unlink(missing_ok=True)
            except Exception:
                pass
            return {"ok": False, "message": f"Güncelleme değiştirme betiği başlatılamadı: {e}"}

    def apply_update(self, on_ready_to_exit=None) -> dict:
        """Full user-approved update pipeline: download -> SHA-256 verify -> launch PowerShell swap -> exit."""
        with self._lock:
            if self._busy:
                return {"ok": False, "message": "Güncelleme işlemi zaten devam ediyor."}
            self._busy = True
        try:
            dl = self.download_and_verify()
            if not dl.get("ok"):
                return dl
            sw = self.launch_atomic_swap(
                target_exe=Path(dl["target_path"]),
                staged_exe=Path(dl["staged_path"]),
                wait_pid=None,
                wait_timeout_sec=25,
                relaunch=True,
            )
            if not sw.get("ok"):
                return sw
            if on_ready_to_exit:
                threading.Timer(0.4, on_ready_to_exit).start()
            return {
                "ok": True,
                "restarting": True,
                "message": "Güncelleme doğrulandı! Uygulama kapatılıp yeni sürüm otomatik başlatılıyor...",
            }
        finally:
            with self._lock:
                self._busy = False
