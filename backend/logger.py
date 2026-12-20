import re
import threading
from collections import deque
from datetime import datetime
from pathlib import Path


class MaskedLogger:
    """Thread-safe ring-buffer logger that automatically redacts TC numbers, Windows user paths, and secrets."""

    _TC_RE = re.compile(r"\b[1-9]\d{10}\b")
    _USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"'<>|,]+", re.I)
    _PRIV_IP_RE = re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
    )
    _MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}\b")
    _HOTSPOT_LABEL_RE = re.compile(r"\[(Mobil Hotspot|Wi-Fi|4\.5G/5G Modem)\s*\([^)]+\)\]")

    def __init__(self, max_entries: int = 800):
        self._lock = threading.Lock()
        self._entries = deque(maxlen=max_entries)
        self._secrets: set[str] = set()
        self._seq = 0

    def register_secret(self, secret: str) -> None:
        if secret and len(secret) >= 3:
            with self._lock:
                self._secrets.add(secret)

    def clear_secrets(self) -> None:
        with self._lock:
            self._secrets.clear()

    def _sanitize(self, text: str) -> str:
        if not text:
            return ""
        out = str(text)
        for s in list(self._secrets):
            if s in out:
                out = out.replace(s, "***")
        out = self._TC_RE.sub(lambda m: f"{m.group(0)[:3]}******{m.group(0)[-2:]}", out)
        out = self._USER_PATH_RE.sub("%USERPROFILE%", out)
        return out

    @classmethod
    def redact_for_export(cls, text: str) -> str:
        """Extra privacy redaction for exported log files: masks RFC1918 local/gateway IPs, AP BSSIDs, and personal SSIDs."""
        out = cls._USER_PATH_RE.sub("%USERPROFILE%", str(text or ""))
        out = cls._TC_RE.sub(lambda m: f"{m.group(0)[:3]}******{m.group(0)[-2:]}", out)
        out = cls._PRIV_IP_RE.sub("<YEREL-IP>", out)
        out = cls._MAC_RE.sub(r"\1:**:**:**", out)
        out = cls._HOTSPOT_LABEL_RE.sub(r"[\1 (Gizli)]", out)
        return out

    def log(self, level: str, message: str) -> dict:
        lvl = level.upper()
        if lvl not in ("INFO", "SUCCESS", "WARN", "ERROR", "BOOST"):
            lvl = "INFO"
        with self._lock:
            self._seq += 1
            entry = {
                "id": self._seq,
                "time": datetime.now().strftime("%H:%M:%S"),
                "date": datetime.now().strftime("%Y-%m-%d"),
                "level": lvl,
                "message": self._sanitize(message),
            }
            self._entries.append(entry)
            return entry

    def info(self, msg: str) -> dict:
        return self.log("INFO", msg)

    def success(self, msg: str) -> dict:
        return self.log("SUCCESS", msg)

    def warn(self, msg: str) -> dict:
        return self.log("WARN", msg)

    def error(self, msg: str) -> dict:
        return self.log("ERROR", msg)

    def boost(self, msg: str) -> dict:
        return self.log("BOOST", msg)

    def get_logs(self, after_id: int = 0, limit: int = 300) -> list[dict]:
        with self._lock:
            items = [e for e in self._entries if e["id"] > after_id]
            return items[-limit:]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def export_text(self, redact_network: bool = True) -> str:
        with self._lock:
            lines = []
            for e in self._entries:
                msg = self.redact_for_export(e["message"]) if redact_network else e["message"]
                lines.append(f"[{e['date']} {e['time']}] [{e['level']:7s}] {msg}")
            return "\n".join(lines)

    def save_to_file(self, path: Path) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.export_text(redact_network=True), encoding="utf-8")
        return str(path)
