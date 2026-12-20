import base64
import configparser
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import os
import threading
import uuid
import winreg
from datetime import datetime
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    _AESGCM = None


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32
_APP_STATIC_SALT = b"GSB_APEX_FORTRESS_V6_ENTROPY_SALT_2026"
_PBKDF2_ITERS = 600_000
_SCRYPT_N = 1 << 15  # 32,768 (~32 MB RAM per guess — defeats offline GPU brute-force!)
_SCRYPT_R = 8
_SCRYPT_P = 1


def _derive_pin_key(pin: str, salt: bytes, kdf: str = "scrypt+pbkdf2") -> bytes:
    """
    Derives a 32-byte vault key from user PIN/passphrase:
    - 'scrypt+pbkdf2' (default for new PINs): memory-hard scrypt (32 MB RAM) chained with 200K PBKDF2-HMAC-SHA256
    - 'pbkdf2' (legacy v6-v9 compatibility): 600K PBKDF2-HMAC-SHA256
    """
    raw_pin = (pin or "").strip().encode("utf-8")
    full_salt = salt + _HW_ENTROPY
    if kdf == "scrypt+pbkdf2" and hasattr(hashlib, "scrypt"):
        stage1 = hashlib.scrypt(raw_pin, salt=full_salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
        return hashlib.pbkdf2_hmac("sha256", stage1, full_salt + b":v9", 200_000)
    return hashlib.pbkdf2_hmac("sha256", raw_pin, full_salt, _PBKDF2_ITERS)


def _get_hardware_entropy() -> bytes:
    """
    Derives a 32-byte machine-bound entropy key from Windows MachineGuid + User SID/Name + App Salt.
    Generic DPAPI stealers (which pass pOptionalEntropy=None) CANNOT decrypt blobs protected with this entropy!
    """
    parts = [_APP_STATIC_SALT, os.environ.get("USERNAME", "").encode("utf-8", errors="ignore")]
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ) as k:
            mguid, _ = winreg.QueryValueEx(k, "MachineGuid")
            parts.append(str(mguid).encode("utf-8"))
    except Exception:
        pass
    try:
        parts.append(os.environ.get("COMPUTERNAME", "").encode("utf-8", errors="ignore"))
    except Exception:
        pass
    return hashlib.sha256(b"|".join(parts)).digest()


_HW_ENTROPY = _get_hardware_entropy()


def _dpapi_raw_encrypt(raw: bytes, entropy: bytes | None = _HW_ENTROPY) -> bytes:
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    ent_blob_ptr = None
    ent_buf = None
    if entropy:
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
        ent_blob_ptr = ctypes.byref(ent_blob)
    if not _crypt32.CryptProtectData(
        ctypes.byref(in_blob), "GSB_APEX_VAULT", ent_blob_ptr, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_raw_decrypt(raw: bytes, entropy: bytes | None = _HW_ENTROPY) -> bytes:
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    ent_blob_ptr = None
    ent_buf = None
    if entropy:
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
        ent_blob_ptr = ctypes.byref(ent_blob)
    if not _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, ent_blob_ptr, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _keystream_xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """CTR-style SHA-256 keystream XOR paired with Encrypt-then-MAC HMAC-SHA256."""
    out = bytearray(len(data))
    counter = 0
    pos = 0
    while pos < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        chunk = data[pos : pos + 32]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ block[i]
        pos += 32
        counter += 1
    return bytes(out)


_GCM_AAD = b"GSB_APEX_VAULT_GCM2"


def _pin_wrap(plaintext: bytes, pin_key: bytes) -> bytes:
    """Encrypts with standard NIST AES-256-GCM (AEAD) when cryptography is available, with legacy HMAC fallback."""
    enc_key = hashlib.sha256(pin_key + b":gcm2").digest()
    if _AESGCM is not None:
        nonce = os.urandom(12)
        ct_tag = _AESGCM(enc_key).encrypt(nonce, plaintext, _GCM_AAD)
        return b"GCM2" + nonce + ct_tag
    nonce = os.urandom(16)
    legacy_enc = hashlib.sha256(pin_key + b":enc").digest()
    mac_key = hashlib.sha256(pin_key + b":mac").digest()
    ct = _keystream_xor(plaintext, legacy_enc, nonce)
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return b"PIN1" + nonce + tag + ct


def _pin_unwrap(blob: bytes, pin_key: bytes) -> bytes:
    """Decrypts both NIST AES-256-GCM ('GCM2') and legacy v6-v9 ('PIN1') blobs transparently."""
    if blob.startswith(b"GCM2"):
        if len(blob) < 32 or _AESGCM is None:
            raise ValueError("AES-256-GCM şifre çözme ortamı hazır değil veya veri bozuk!")
        nonce = blob[4:16]
        ct_tag = blob[16:]
        enc_key = hashlib.sha256(pin_key + b":gcm2").digest()
        try:
            return _AESGCM(enc_key).decrypt(nonce, ct_tag, _GCM_AAD)
        except Exception:
            raise ValueError("Kasa Ana Şifresi (PIN) hatalı veya veri bozulmuş!")
    if len(blob) < 52 or not blob.startswith(b"PIN1"):
        raise ValueError("Invalid PIN-wrapped blob")
    nonce = blob[4:20]
    tag = blob[20:52]
    ct = blob[52:]
    enc_key = hashlib.sha256(pin_key + b":enc").digest()
    mac_key = hashlib.sha256(pin_key + b":mac").digest()
    expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Kasa Ana Şifresi (PIN) hatalı veya veri bozulmuş!")
    return _keystream_xor(ct, enc_key, nonce)


def dpapi_encrypt(plaintext: str, pin_key: bytes | None = None) -> str:
    """
    Encrypts UTF-8 text with:
    - Layer 1 (if Master PIN active): NIST AES-256-GCM (AEAD) with scrypt (32 MB) + 200K PBKDF2 key
    - Layer 2: Windows DPAPI with Hardware-Bound Machine Entropy (defeats generic DPAPI stealers)
    """
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    if pin_key:
        raw = _pin_wrap(raw, pin_key)
    protected = _dpapi_raw_encrypt(raw, _HW_ENTROPY)
    return "V2:" + base64.b64encode(protected).decode("ascii")


def dpapi_decrypt(token: str, pin_key: bytes | None = None) -> str:
    """Decrypts V2 (Hardware-Entropy DPAPI + optional AES-256-GCM/PIN1) or legacy V1 DPAPI blobs transparently."""
    if not token:
        return ""
    if token.startswith("V2:"):
        raw = base64.b64decode(token[3:].encode("ascii"))
        unprotected = _dpapi_raw_decrypt(raw, _HW_ENTROPY)
        if unprotected.startswith((b"GCM2", b"PIN1")):
            if not pin_key:
                raise PermissionError("Kasa kilitli — lütfen Kasa Ana Şifresini (PIN) girin.")
            unprotected = _pin_unwrap(unprotected, pin_key)
        return unprotected.decode("utf-8")
    # Backward compatibility for v1 DPAPI blobs (auto-migrated on next save)
    raw = base64.b64decode(token.encode("ascii"))
    return _dpapi_raw_decrypt(raw, None).decode("utf-8")


def mask_tc(tc: str) -> str:
    tc = (tc or "").strip()
    if len(tc) >= 6:
        return f"{tc[:3]}{'*' * (len(tc) - 5)}{tc[-2:]}"
    return "***"


DEFAULT_SETTINGS = {
    "theme": "komuta",
    "view_mode": "advanced",
    "other_device_policy": "ask",
    "auto_pilot": True,
    "auto_pilot_interval": 25,
    "auto_switch_gsb_ssid": False,
    "target_ssid": "GSBWIFI",
    "peak_hour_mode": True,
    "aggressive_retries": 6,
    "low_quota_warn_gb": 2.0,
    "start_with_windows": False,
    "minimize_to_tray": True,
    "desktop_notifications": True,
    "auto_logout_minutes": 0,
    "auto_best_ap": False,
    "auto_best_ap_min_signal": 45,
    "pinned_bssid": "",
    "smart_portal_dns": True,
    "active_boost_profile": "balanced",
    "selected_adapter": "",
    "auto_game_mode": False,
    "mobile_daily_warn_gb": 1.0,
    "wake_auto_renew": True,
    "proactive_8h_renew": True,
    "auto_quota_failover": False,
    "failover_threshold_gb": 0.25,
    "vault_autolock_minutes": 5,
    "privacy_demo_mode": False,
    "auto_check_updates": True,
    "_last_session_ts": 0,
}


class VaultStorage:
    """Fortress local store: Hardware-Entropy DPAPI + 600k PBKDF2 Master PIN (Zeroized RAM + Persistent Lockout) + Shadow Backup."""

    def __init__(self, data_dir: Path | None = None):
        if data_dir is None:
            appdata = os.environ.get("APPDATA") or str(Path.home())
            data_dir = Path(appdata) / "GSB_APEX"
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.settings_path = self.data_dir / "settings.json"
        self.vault_path = self.data_dir / "vault.dpapi.json"
        self.vault_backup_path = self.data_dir / "vault.dpapi.json.bak"
        self.stats_path = self.data_dir / "traffic_stats.json"
        self.backup_path = self.data_dir / "net_backup.json"
        self._lock = threading.RLock()
        self._pin_key_buf: bytearray | None = None  # Mutable buffer so lock_vault() can zeroize RAM bytes!
        self._pin_unlocked_at: float = 0.0
        self._vault_read_error: str = ""
        self._settings = self._load_settings()
        self._vault = self._load_vault()
        self._pin_fail_count: int = int(self._vault.get("pin_fail_count", 0) or 0)
        self._pin_lockout_until: float = float(self._vault.get("pin_lockout_until", 0.0) or 0.0)
        self._stats = self._load_stats()
        self._migrate_v1_blobs_if_needed()

    @property
    def _pin_key(self) -> bytes | None:
        return bytes(self._pin_key_buf) if self._pin_key_buf is not None else None

    @_pin_key.setter
    def _pin_key(self, val: bytes | bytearray | None) -> None:
        if self._pin_key_buf is not None:
            n = len(self._pin_key_buf)
            if n > 0:
                try:
                    c_buf = (ctypes.c_char * n).from_buffer(self._pin_key_buf)
                    ctypes.memset(ctypes.addressof(c_buf), 0, n)
                except Exception:
                    for i in range(n):
                        self._pin_key_buf[i] = 0
            self._pin_key_buf = None
        if val is not None:
            self._pin_key_buf = bytearray(val)

    @staticmethod
    def _current_user_sid() -> str:
        """Returns the exact Windows SID (S-1-5-21-...) of the current process user, immune to locale/MS-account name mismatches."""
        try:
            import win32security
            import win32api
            tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
            sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            return str(win32security.ConvertSidToStringSid(sid))
        except Exception:
            return ""

    def _repair_file_acl(self, path: Path) -> None:
        """Self-heals NTFS ACL on BOTH the parent data_dir and target/tmp files using universal Windows SIDs."""
        import stat
        import subprocess
        try:
            icacls_bin = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            sid = self._current_user_sid()
            parent = path.parent
            parent.mkdir(parents=True, exist_ok=True)
            # 1. Restore inheritance + grant Full Control to current user SID, Administrators, and SYSTEM on folder
            dir_cmd = [icacls_bin, str(parent), "/inheritance:e", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F"]
            if sid:
                dir_cmd.extend(["/grant:r", f"*{sid}:(OI)(CI)F"])
            else:
                user = os.environ.get("USERNAME", "")
                if user:
                    dir_cmd.extend(["/grant:r", f"{user}:(OI)(CI)F"])
            dir_cmd.append("/Q")
            subprocess.run(dir_cmd, capture_output=True, timeout=6, creationflags=flags)
            # 2. Reset ACL & remove read-only bit on target file and any .tmp sibling
            for cand in (path, path.with_suffix(path.suffix + ".tmp")):
                if cand.exists():
                    subprocess.run([icacls_bin, str(cand), "/reset", "/Q"], capture_output=True, timeout=5, creationflags=flags)
                    try:
                        os.chmod(cand, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
        except Exception:
            pass

    def _load_json(self, path: Path, default, *, is_vault: bool = False, allow_bak_recovery: bool = False):
        if not path.exists():
            if allow_bak_recovery:
                bak_path = path.with_suffix(path.suffix + ".bak")
                if bak_path.exists():
                    try:
                        parsed_bak = json.loads(bak_path.read_text(encoding="utf-8"))
                        if isinstance(parsed_bak, type(default)):
                            return parsed_bak
                    except Exception:
                        pass
            return default
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if default is not None and not isinstance(parsed, type(default)):
                raise ValueError(f"Beklenmeyen JSON tipi: {type(parsed).__name__}")
            return parsed
        except PermissionError:
            # Attempt automatic ACL recovery before ever giving up
            self._repair_file_acl(path)
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
                if default is not None and not isinstance(parsed, type(default)):
                    raise ValueError(f"Beklenmeyen JSON tipi: {type(parsed).__name__}")
                return parsed
            except Exception as e:
                if is_vault:
                    self._vault_read_error = f"Kasa dosyasına erişim izni hatası: {e}"
                return default
        except Exception as e:
            if is_vault:
                self._vault_read_error = f"Kasa dosyası okunamadı: {e}"
                return default
            # Preserve corrupt settings/stats file as <name>.corrupt without ever overwriting a good .bak!
            try:
                corrupt_path = path.with_suffix(path.suffix + ".corrupt")
                path.replace(corrupt_path)
            except Exception:
                pass
            if allow_bak_recovery:
                bak_path = path.with_suffix(path.suffix + ".bak")
                if bak_path.exists():
                    try:
                        parsed_bak = json.loads(bak_path.read_text(encoding="utf-8"))
                        if default is None or isinstance(parsed_bak, type(default)):
                            return parsed_bak
                    except Exception:
                        pass
            return default

    def _save_json(self, path: Path, payload) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        # Validate JSON roundtrip before ever touching primary or .bak!
        json.loads(text)
        try:
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(path)
        except PermissionError:
            self._repair_file_acl(path)
            alt_tmp = path.parent / f"{path.name}.{os.getpid()}.tmp"
            try:
                alt_tmp.write_text(text, encoding="utf-8")
                alt_tmp.replace(path)
            except PermissionError:
                # Final fallback: write directly if replace is blocked by AV/Controlled Folder Access
                path.write_text(text, encoding="utf-8")
            finally:
                try:
                    if alt_tmp.exists():
                        alt_tmp.unlink()
                except OSError:
                    pass
        # Keep atomic verified shadow backups for vault, settings, and traffic stats
        if path in (self.vault_path, self.settings_path, self.stats_path):
            bak_path = self.vault_backup_path if path == self.vault_path else path.with_suffix(path.suffix + ".bak")
            try:
                bak_tmp = bak_path.with_suffix(".bak.tmp")
                bak_tmp.write_text(text, encoding="utf-8")
                bak_tmp.replace(bak_path)
            except Exception:
                pass

    def _load_settings(self) -> dict:
        raw = self._load_json(self.settings_path, {}, allow_bak_recovery=True)
        merged = dict(DEFAULT_SETTINGS)
        if isinstance(raw, dict):
            merged.update(raw)
        return merged

    def _load_vault(self) -> dict:
        default_v = {"active_id": None, "pin_enabled": False, "pin_salt": "", "pin_check": "", "pin_fail_count": 0, "pin_lockout_until": 0.0, "accounts": []}
        raw = self._load_json(self.vault_path, None, is_vault=True)
        # Auto-recover from shadow backup if primary vault was corrupted on disk (e.g., sudden power loss)
        if not isinstance(raw, dict) and self.vault_backup_path.exists():
            bak = self._load_json(self.vault_backup_path, None, is_vault=False)
            if isinstance(bak, dict) and isinstance(bak.get("accounts"), list):
                raw = bak
                self._vault_read_error = ""
                try:
                    self._save_json(self.vault_path, raw)
                except Exception:
                    pass
        if not isinstance(raw, dict):
            raw = dict(default_v)
        raw.setdefault("active_id", None)
        raw.setdefault("pin_enabled", False)
        raw.setdefault("pin_salt", "")
        raw.setdefault("pin_check", "")
        raw.setdefault("pin_kdf", "pbkdf2")  # Backward-compatible default for pre-v9 vaults
        raw.setdefault("pin_fail_count", 0)
        raw.setdefault("pin_lockout_until", 0.0)
        raw.setdefault("accounts", [])
        # Clean legacy bogus full_name captured from portal UI header ("Internet Servisi:")
        cleaned = False
        for acc in raw["accounts"]:
            fn = (acc.get("full_name") or "").strip().lower()
            if fn and any(bad in fn for bad in ("servis", "service", "internet", "intern", "işlem", "action")):
                acc["full_name"] = ""
                cleaned = True
        if cleaned and not self._vault_read_error:
            try:
                self._save_json(self.vault_path, raw)
            except Exception:
                pass
        return raw

    def _load_stats(self) -> dict:
        raw = self._load_json(self.stats_path, {"days": {}, "test_history": []}, allow_bak_recovery=True)
        if not isinstance(raw, dict):
            return {"days": {}, "test_history": []}
        raw.setdefault("days", {})
        raw.setdefault("test_history", [])
        return raw

    def _migrate_v1_blobs_if_needed(self) -> None:
        """Auto-upgrades any legacy v1 DPAPI account blobs to V2 Hardware-Entropy DPAPI."""
        if self._vault.get("pin_enabled"):
            return
        changed = False
        for acc in self._vault["accounts"]:
            for field in ("tc_enc", "pw_enc"):
                tok = acc.get(field, "")
                if tok and not tok.startswith("V2:"):
                    try:
                        plain = dpapi_decrypt(tok, None)
                        acc[field] = dpapi_encrypt(plain, None)
                        changed = True
                    except Exception:
                        pass
        if changed:
            self._save_json(self.vault_path, self._vault)

    def _check_autolock(self) -> None:
        """Auto-locks Master PIN vault after configured inactivity window (default 5 min) and zeroizes RAM key."""
        import time as _t
        if self._vault.get("pin_enabled") and self._pin_key_buf is not None:
            mins = max(1, min(60, int(self._settings.get("vault_autolock_minutes", 5) or 5)))
            if self._pin_unlocked_at and (_t.time() - self._pin_unlocked_at) > (mins * 60):
                self._pin_key = None  # Setter zeroizes bytearray bytes in RAM!
                self._pin_unlocked_at = 0.0

    # --- Master PIN Lock (Memory-Hard scrypt + PBKDF2-HMAC-SHA256) ---
    def get_vault_lock_status(self) -> dict:
        with self._lock:
            self._check_autolock()
            pin_enabled = bool(self._vault.get("pin_enabled"))
            kdf = self._vault.get("pin_kdf", "pbkdf2")
            cipher_lbl = "AES-256-GCM" if _AESGCM is not None else "HMAC-CTR"
            kdf_lbl = f"{cipher_lbl} + scrypt (32MB) + PBKDF2" if kdf == "scrypt+pbkdf2" else f"{cipher_lbl} + 600K PBKDF2"
            return {
                "pin_enabled": pin_enabled,
                "locked": pin_enabled and (self._pin_key_buf is None),
                "pin_kdf": kdf,
                "cipher": cipher_lbl,
                "autolock_minutes": int(self._settings.get("vault_autolock_minutes", 5) or 5),
                "protection_level": f"DPAPI V2 + {kdf_lbl}" if pin_enabled else "DPAPI + Donanım Entropisi (V2)",
            }

    def set_master_pin(self, new_pin: str, current_pin: str = "") -> dict:
        import time as _t
        new_pin = (new_pin or "").strip()
        if len(new_pin) < 4:
            raise ValueError("Kasa Ana Şifresi (PIN) en az 4 karakter olmalıdır.")
        with self._lock:
            if self._vault.get("pin_enabled") and self._pin_key is None:
                if not current_pin or not self._verify_pin_unlocked(current_pin):
                    raise ValueError("Mevcut Kasa PIN hatalı.")
            decrypted = []
            for acc in self._vault["accounts"]:
                tc = dpapi_decrypt(acc["tc_enc"], self._pin_key)
                pw = dpapi_decrypt(acc["pw_enc"], self._pin_key)
                decrypted.append((acc, tc, pw))
            salt = os.urandom(16)
            kdf_mode = "scrypt+pbkdf2" if hasattr(hashlib, "scrypt") else "pbkdf2"
            new_key = _derive_pin_key(new_pin, salt, kdf_mode)
            check = hmac.new(new_key, b"GSB_APEX_PIN_VERIFIER_V6", hashlib.sha256).hexdigest()
            for acc, tc, pw in decrypted:
                acc["tc_enc"] = dpapi_encrypt(tc, new_key)
                acc["pw_enc"] = dpapi_encrypt(pw, new_key)
            self._vault["pin_enabled"] = True
            self._vault["pin_kdf"] = kdf_mode
            self._vault["pin_salt"] = base64.b64encode(salt).decode("ascii")
            self._vault["pin_check"] = check
            self._pin_key = new_key
            self._pin_unlocked_at = _t.time()
            self._save_json(self.vault_path, self._vault)
            return self.get_vault_lock_status()

    def _verify_pin_unlocked(self, pin: str) -> bool:
        import time as _t
        salt_b64 = self._vault.get("pin_salt", "")
        check = self._vault.get("pin_check", "")
        if not salt_b64 or not check:
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        kdf_mode = self._vault.get("pin_kdf", "pbkdf2")
        cand = _derive_pin_key(pin, salt, kdf_mode)
        cand_check = hmac.new(cand, b"GSB_APEX_PIN_VERIFIER_V6", hashlib.sha256).hexdigest()
        if hmac.compare_digest(cand_check, check):
            self._pin_key = cand
            self._pin_unlocked_at = _t.time()
            return True
        return False

    def reset_empty_vault_pin(self) -> dict:
        """Allows resetting a forgotten PIN ONLY when the vault contains 0 accounts (zero security bypass)."""
        with self._lock:
            if self._vault["accounts"]:
                return {"ok": False, "message": "Kasada kayıtlı hesap varken PIN doğrudan sıfırlanamaz."}
            self._vault["pin_enabled"] = False
            self._vault["pin_salt"] = ""
            self._vault["pin_check"] = ""
            self._pin_key = None
            self._pin_unlocked_at = 0.0
            self._save_json(self.vault_path, self._vault)
            return {"ok": True, **self.get_vault_lock_status()}

    def unlock_vault(self, pin: str) -> dict:
        import time as _t
        with self._lock:
            if not self._vault.get("pin_enabled"):
                return {"ok": True, **self.get_vault_lock_status()}
            now = _t.time()
            if self._pin_lockout_until > now:
                wait_s = int(self._pin_lockout_until - now) + 1
                return {"ok": False, "message": f"Çok fazla hatalı PIN denemesi! {wait_s} saniye bekleyin."}
            if self._verify_pin_unlocked(pin):
                self._pin_fail_count = 0
                self._pin_lockout_until = 0.0
                self._vault["pin_fail_count"] = 0
                self._vault["pin_lockout_until"] = 0.0
                # Auto-migrate legacy PBKDF2 / PIN1 vaults transparently to scrypt (32 MB) + NIST AES-256-GCM!
                need_upgrade = (
                    hasattr(hashlib, "scrypt")
                    and self._vault.get("pin_kdf", "pbkdf2") != "scrypt+pbkdf2"
                )
                if not need_upgrade and _AESGCM is not None:
                    for acc in self._vault.get("accounts", []):
                        for fld in ("tc_enc", "pw_enc"):
                            tok = acc.get(fld, "")
                            if tok.startswith("V2:"):
                                try:
                                    unp = _dpapi_raw_decrypt(base64.b64decode(tok[3:].encode("ascii")), _HW_ENTROPY)
                                    if unp.startswith(b"PIN1"):
                                        need_upgrade = True
                                        break
                                except Exception:
                                    pass
                        if need_upgrade:
                            break
                if need_upgrade:
                    try:
                        decrypted = [
                            (acc, dpapi_decrypt(acc["tc_enc"], self._pin_key), dpapi_decrypt(acc["pw_enc"], self._pin_key))
                            for acc in self._vault["accounts"]
                        ]
                        new_salt = os.urandom(16)
                        kdf_mode = "scrypt+pbkdf2" if hasattr(hashlib, "scrypt") else "pbkdf2"
                        new_key = _derive_pin_key(pin, new_salt, kdf_mode)
                        new_check = hmac.new(new_key, b"GSB_APEX_PIN_VERIFIER_V6", hashlib.sha256).hexdigest()
                        for acc, tc_p, pw_p in decrypted:
                            acc["tc_enc"] = dpapi_encrypt(tc_p, new_key)
                            acc["pw_enc"] = dpapi_encrypt(pw_p, new_key)
                        self._vault["pin_kdf"] = kdf_mode
                        self._vault["pin_salt"] = base64.b64encode(new_salt).decode("ascii")
                        self._vault["pin_check"] = new_check
                        self._pin_key = new_key
                    except Exception:
                        pass
                self._save_json(self.vault_path, self._vault)
                return {"ok": True, **self.get_vault_lock_status()}
            self._pin_fail_count += 1
            if self._pin_fail_count >= 8:
                self._pin_lockout_until = now + 60.0
                msg = "8 hatalı PIN denemesi! Kalıcı güvenlik kilidi: 60 sn bekleyin."
            elif self._pin_fail_count >= 5:
                self._pin_lockout_until = now + 15.0
                msg = "5 hatalı PIN denemesi! Kalıcı güvenlik kilidi: 15 sn bekleyin."
            else:
                msg = f"Kasa Ana Şifresi (PIN) hatalı! ({self._pin_fail_count}/5)"
            self._vault["pin_fail_count"] = self._pin_fail_count
            self._vault["pin_lockout_until"] = self._pin_lockout_until
            self._save_json(self.vault_path, self._vault)
            return {"ok": False, "message": msg}

    def export_encrypted_backup(self, out_path: str | Path, export_passphrase: str) -> dict:
        """
        Exports all vault accounts into a portable, machine-independent encrypted .gsbvault file.
        Protected with 600,000-round PBKDF2-HMAC-SHA256 + Encrypt-then-MAC HMAC-SHA256.
        """
        pw = (export_passphrase or "").strip()
        if len(pw) < 6:
            raise ValueError("Yedekleme parolası en az 6 karakter olmalıdır.")
        with self._lock:
            if self._vault.get("pin_enabled") and self._pin_key is None:
                raise PermissionError("Kasa kilitli! Yedek almak için önce Kasa Ana PIN'ini açın.")
            items = []
            for acc in self._vault["accounts"]:
                items.append({
                    "label": acc.get("label", "Hesap"),
                    "tc": dpapi_decrypt(acc["tc_enc"], self._pin_key),
                    "password": dpapi_decrypt(acc["pw_enc"], self._pin_key),
                    "full_name": acc.get("full_name", ""),
                })
            if not items:
                raise ValueError("Yedeklenecek kayıtlı hesap bulunamadı.")
            salt = os.urandom(16)
            kdf_mode = "scrypt+pbkdf2" if hasattr(hashlib, "scrypt") else "pbkdf2"
            if kdf_mode == "scrypt+pbkdf2":
                s1 = hashlib.scrypt(pw.encode("utf-8"), salt=salt + b"GSB_APEX_PORTABLE_BACKUP_V7", n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
                key = hashlib.pbkdf2_hmac("sha256", s1, salt + b"GSB_APEX_PORTABLE_BACKUP_V7", 200_000)
            else:
                key = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt + b"GSB_APEX_PORTABLE_BACKUP_V7", _PBKDF2_ITERS)
            plain_bytes = json.dumps({"version": "9.0", "exported_at": datetime.now().isoformat(), "accounts": items}, ensure_ascii=False).encode("utf-8")
            wrapped = _pin_wrap(plain_bytes, key)
            envelope = {
                "format": "GSB_APEX_ENCRYPTED_VAULT_V1",
                "cipher": "AES-256-GCM" if _AESGCM is not None else "SHA256-CTR-HMAC",
                "kdf": "scrypt+PBKDF2-HMAC-SHA256" if kdf_mode == "scrypt+pbkdf2" else "PBKDF2-HMAC-SHA256",
                "iterations": 200_000 if kdf_mode == "scrypt+pbkdf2" else _PBKDF2_ITERS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "payload": base64.b64encode(wrapped).decode("ascii"),
            }
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
            return {"ok": True, "count": len(items), "path": str(p)}

    def import_encrypted_backup(self, in_path: str | Path, export_passphrase: str) -> dict:
        """Imports accounts from an encrypted .gsbvault backup and re-encrypts them under local DPAPI V2 (+ Master PIN)."""
        pw = (export_passphrase or "").strip()
        if len(pw) < 6:
            raise ValueError("Yedekleme parolası en az 6 karakter olmalıdır.")
        p = Path(in_path)
        if not p.exists():
            raise FileNotFoundError("Seçilen .gsbvault yedek dosyası bulunamadı.")
        env = json.loads(p.read_text(encoding="utf-8"))
        if env.get("format") != "GSB_APEX_ENCRYPTED_VAULT_V1":
            raise ValueError("Geçersiz .gsbvault yedek dosyası formatı.")
        salt = base64.b64decode(env["salt"].encode("ascii"))
        iters = max(100_000, int(env.get("iterations", _PBKDF2_ITERS)))
        wrapped = base64.b64decode(env["payload"].encode("ascii"))
        if str(env.get("kdf", "")).lower().startswith("scrypt") and hasattr(hashlib, "scrypt"):
            s1 = hashlib.scrypt(pw.encode("utf-8"), salt=salt + b"GSB_APEX_PORTABLE_BACKUP_V7", n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32)
            key = hashlib.pbkdf2_hmac("sha256", s1, salt + b"GSB_APEX_PORTABLE_BACKUP_V7", iters)
        else:
            key = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt + b"GSB_APEX_PORTABLE_BACKUP_V7", iters)
        try:
            raw = _pin_unwrap(wrapped, key)
        except ValueError:
            raise ValueError("Yedek parolası hatalı veya dosya bozulmuş!")
        data = json.loads(raw.decode("utf-8"))
        imported = 0
        for item in data.get("accounts", []):
            tc = (item.get("tc") or "").strip()
            pwd = item.get("password") or ""
            if tc and pwd:
                self.upsert_account(item.get("label") or "Yedek Hesap", tc, pwd, set_active=(imported == 0 and not self._vault.get("active_id")))
                imported += 1
        return {"ok": True, "imported": imported, **self.list_accounts_public()}

    def lock_vault(self) -> dict:
        with self._lock:
            self._pin_key = None
            return self.get_vault_lock_status()

    def remove_master_pin(self, current_pin: str) -> dict:
        with self._lock:
            if not self._vault.get("pin_enabled"):
                return {"ok": True, **self.get_vault_lock_status()}
            if self._pin_key is None and not self._verify_pin_unlocked(current_pin):
                return {"ok": False, "message": "Mevcut Kasa PIN hatalı!"}
            for acc in self._vault["accounts"]:
                tc = dpapi_decrypt(acc["tc_enc"], self._pin_key)
                pw = dpapi_decrypt(acc["pw_enc"], self._pin_key)
                acc["tc_enc"] = dpapi_encrypt(tc, None)
                acc["pw_enc"] = dpapi_encrypt(pw, None)
            self._vault["pin_enabled"] = False
            self._vault["pin_salt"] = ""
            self._vault["pin_check"] = ""
            self._pin_key = None
            self._save_json(self.vault_path, self._vault)
            return {"ok": True, **self.get_vault_lock_status()}

    # --- Settings ---
    def get_settings(self) -> dict:
        with self._lock:
            return dict(self._settings)

    def update_settings(self, patch: dict) -> dict:
        with self._lock:
            for k, v in patch.items():
                if k in DEFAULT_SETTINGS:
                    self._settings[k] = v
            self._save_json(self.settings_path, self._settings)
            return dict(self._settings)

    # --- Accounts ---
    def list_accounts_public(self) -> dict:
        with self._lock:
            self._check_autolock()
            out = []
            for acc in self._vault["accounts"]:
                out.append({
                    "id": acc["id"],
                    "label": acc.get("label", "Hesap"),
                    "masked_tc": acc.get("masked_tc", "***"),
                    "full_name": acc.get("full_name", ""),
                    "last_remaining_gb": acc.get("last_remaining_gb"),
                    "last_total_gb": acc.get("last_total_gb"),
                    "last_social_gb": acc.get("last_social_gb"),
                    "last_sync": acc.get("last_sync", ""),
                    "is_active": acc["id"] == self._vault.get("active_id"),
                })
            lock_st = self.get_vault_lock_status()
            return {
                "active_id": self._vault.get("active_id"),
                "pin_enabled": lock_st["pin_enabled"],
                "locked": lock_st["locked"],
                "pin_kdf": lock_st["pin_kdf"],
                "autolock_minutes": lock_st["autolock_minutes"],
                "protection_level": lock_st["protection_level"],
                "accounts": out,
            }

    def get_account_credentials(self, account_id: str | None = None) -> dict | None:
        with self._lock:
            self._check_autolock()
            if self._vault.get("pin_enabled") and self._pin_key is None:
                return None
            aid = account_id or self._vault.get("active_id")
            if not aid and self._vault["accounts"]:
                aid = self._vault["accounts"][0]["id"]
            for acc in self._vault["accounts"]:
                if acc["id"] == aid:
                    try:
                        tc = dpapi_decrypt(acc["tc_enc"], self._pin_key)
                        pw = dpapi_decrypt(acc["pw_enc"], self._pin_key)
                    except Exception:
                        return None
                    return {
                        "id": acc["id"],
                        "label": acc.get("label", "Hesap"),
                        "tc": tc,
                        "password": pw,
                        "masked_tc": acc.get("masked_tc", mask_tc(tc)),
                        "full_name": acc.get("full_name", ""),
                    }
            return None

    def upsert_account(self, label: str, tc: str, password: str, account_id: str | None = None, set_active: bool = False) -> dict:
        tc_clean = (tc or "").strip()
        pw_clean = password or ""
        label_clean = (label or "").strip() or "GSB Hesabı"
        with self._lock:
            if self._vault_read_error:
                raise PermissionError(f"Mevcut kasa dosyası korunuyor ({self._vault_read_error}). Üzerine yazma engellendi.")
            if self._vault.get("pin_enabled") and self._pin_key is None:
                raise PermissionError("Kasa kilitli! Önce Kasa Ana Şifresini (PIN) açın.")
            existing = next((a for a in self._vault["accounts"] if a["id"] == account_id), None) if account_id else None
            if existing is not None:
                existing["label"] = label_clean
                if tc_clean and "*" not in tc_clean:
                    existing["tc_enc"] = dpapi_encrypt(tc_clean, self._pin_key)
                    existing["masked_tc"] = mask_tc(tc_clean)
                if pw_clean:
                    existing["pw_enc"] = dpapi_encrypt(pw_clean, self._pin_key)
                aid = existing["id"]
            else:
                if not tc_clean or not pw_clean:
                    raise ValueError("T.C. Kimlik No ve şifre zorunludur.")
                # Prevent duplicate cards for the exact same TC number (updates existing entry cleanly instead!)
                dup = None
                for a in self._vault["accounts"]:
                    try:
                        if dpapi_decrypt(a["tc_enc"], self._pin_key) == tc_clean:
                            dup = a
                            break
                    except Exception:
                        if a.get("masked_tc") == mask_tc(tc_clean):
                            dup = a
                            break
                if dup is not None:
                    dup["label"] = label_clean
                    dup["tc_enc"] = dpapi_encrypt(tc_clean, self._pin_key)
                    dup["pw_enc"] = dpapi_encrypt(pw_clean, self._pin_key)
                    dup["masked_tc"] = mask_tc(tc_clean)
                    aid = dup["id"]
                else:
                    aid = uuid.uuid4().hex[:10]
                    self._vault["accounts"].append({
                        "id": aid,
                        "label": label_clean,
                        "tc_enc": dpapi_encrypt(tc_clean, self._pin_key),
                        "pw_enc": dpapi_encrypt(pw_clean, self._pin_key),
                        "masked_tc": mask_tc(tc_clean),
                        "full_name": "",
                        "last_remaining_gb": None,
                        "last_total_gb": None,
                        "last_social_gb": None,
                        "last_sync": "",
                    })
            if set_active or not self._vault.get("active_id"):
                self._vault["active_id"] = aid
            self._save_json(self.vault_path, self._vault)
        return self.list_accounts_public()

    def set_active_account(self, account_id: str) -> dict:
        with self._lock:
            if self._vault.get("pin_enabled") and self._pin_key is None:
                return self.list_accounts_public()
            if any(a["id"] == account_id for a in self._vault["accounts"]):
                self._vault["active_id"] = account_id
                self._save_json(self.vault_path, self._vault)
        return self.list_accounts_public()

    def delete_account(self, account_id: str) -> dict:
        with self._lock:
            if self._vault.get("pin_enabled") and self._pin_key is None:
                raise PermissionError("Kasa kilitli! Hesap silmek için önce Ana PIN'i açın.")
            self._vault["accounts"] = [a for a in self._vault["accounts"] if a["id"] != account_id]
            if self._vault.get("active_id") == account_id:
                self._vault["active_id"] = self._vault["accounts"][0]["id"] if self._vault["accounts"] else None
            self._save_json(self.vault_path, self._vault)
        return self.list_accounts_public()

    def update_account_quota_cache(self, account_id: str, full_name: str = "", remaining_gb: float | None = None, total_gb: float | None = None, social_gb: float | None = None) -> None:
        with self._lock:
            for acc in self._vault["accounts"]:
                if acc["id"] == account_id:
                    if full_name: acc["full_name"] = full_name
                    if remaining_gb is not None: acc["last_remaining_gb"] = round(remaining_gb, 2)
                    if total_gb is not None: acc["last_total_gb"] = round(total_gb, 2)
                    if social_gb is not None: acc["last_social_gb"] = round(social_gb, 2)
                    acc["last_sync"] = datetime.now().strftime("%d.%m.%Y %H:%M")
                    self._save_json(self.vault_path, self._vault)
                    break

    def import_config_ini(self, ini_path: str) -> dict:
        p = Path(ini_path)
        if not p.exists():
            raise FileNotFoundError("Seçilen config.ini dosyası bulunamadı.")
        cp = configparser.ConfigParser()
        cp.read(p, encoding="utf-8-sig")
        imported = 0
        for sec in cp.sections():
            tc = (cp.get(sec, "tc", fallback="") or cp.get(sec, "username", fallback="") or cp.get(sec, "j_username", fallback="") or cp.get(sec, "tckn", fallback="")).strip()
            pw = (cp.get(sec, "password", fallback="") or cp.get(sec, "sifre", fallback="") or cp.get(sec, "j_password", fallback="")).strip()
            if tc and pw:
                lbl = cp.get(sec, "name", fallback=sec) or sec
                self.upsert_account(lbl, tc, pw, set_active=(imported == 0))
                imported += 1
        if imported == 0:
            raise ValueError("config.ini içinde geçerli tc/password bölümü bulunamadı.")
        return {"imported": imported, **self.list_accounts_public()}

    # --- Traffic Stats & Test History ---
    def record_traffic_bytes(self, rx_delta: int, tx_delta: int) -> dict:
        today = datetime.now().strftime("%Y-%m-%d")
        with self._lock:
            days = self._stats["days"]
            day = days.setdefault(today, {"rx": 0, "tx": 0})
            day["rx"] += max(0, int(rx_delta))
            day["tx"] += max(0, int(tx_delta))
            if len(days) > 30:
                for k in sorted(days.keys())[:-30]:
                    del days[k]
            return {"today_bytes": day["rx"] + day["tx"], "today_rx": day["rx"], "today_tx": day["tx"]}

    def flush_traffic_stats(self) -> None:
        with self._lock:
            self._save_json(self.stats_path, self._stats)

    def get_today_usage_gb(self) -> float:
        today = datetime.now().strftime("%Y-%m-%d")
        with self._lock:
            day = self._stats["days"].get(today, {"rx": 0, "tx": 0})
            return round((day["rx"] + day["tx"]) / (1024 ** 3), 2)

    def get_daily_usage_series(self, days_count: int = 7) -> list[dict]:
        with self._lock:
            keys = sorted(self._stats["days"].keys())[-days_count:]
            return [
                {"date": k, "label": f"{k[8:10]}.{k[5:7]}", "gb": round((self._stats["days"][k]["rx"] + self._stats["days"][k]["tx"]) / (1024 ** 3), 2)}
                for k in keys
            ]

    def record_test_result(self, kind: str, entry: dict) -> list[dict]:
        with self._lock:
            hist = self._stats.setdefault("test_history", [])
            item = {"kind": kind, "time": datetime.now().strftime("%d.%m %H:%M"), **entry}
            hist.insert(0, item)
            if len(hist) > 20:
                del hist[20:]
            self._save_json(self.stats_path, self._stats)
            return [x for x in hist if x.get("kind") == kind][:6]

    def get_test_history(self, kind: str) -> list[dict]:
        with self._lock:
            return [x for x in self._stats.get("test_history", []) if x.get("kind") == kind][:6]

    def save_net_backup_once(self, snapshot: dict) -> None:
        with self._lock:
            if not self.backup_path.exists():
                self._save_json(self.backup_path, snapshot)

    def load_net_backup(self) -> dict | None:
        with self._lock:
            return self._load_json(self.backup_path, None)

    def save_portal_snapshot(self, portal_status: dict) -> None:
        """Persists lightweight non-sensitive quota/name snapshot for zero-flicker instant app startup."""
        with self._lock:
            self._stats["last_portal_snapshot"] = {
                "user_name": portal_status.get("user_name", ""),
                "general_quota": portal_status.get("general_quota"),
                "social_quota": portal_status.get("social_quota"),
                "login_time": portal_status.get("login_time", "--"),
                "last_sync": portal_status.get("last_sync"),
            }

    def get_portal_snapshot(self) -> dict | None:
        with self._lock:
            snap = self._stats.get("last_portal_snapshot")
            return dict(snap) if isinstance(snap, dict) else None
