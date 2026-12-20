import random
import re
import socket
import threading
import time
import urllib3
from datetime import datetime
from urllib.parse import urlparse
from lxml import html as lhtml
import requests
from requests.adapters import HTTPAdapter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


PORTAL_BASE = "https://wifi.gsb.gov.tr"
LOGIN_URL = f"{PORTAL_BASE}/login.html"
AUTH_URL = f"{PORTAL_BASE}/j_spring_security_check"
INDEX_URL = f"{PORTAL_BASE}/index.html"
LOGOUT_URL = f"{PORTAL_BASE}/logout"


class GsbPortalClient:
    """Official wifi.gsb.gov.tr session manager, quota parser, and peak-hour resilient authenticator."""

    def __init__(self, logger):
        self.logger = logger
        self._session_lock = threading.RLock()
        self.session = self._new_session()
        self._last_fetch_ts: float = 0.0
        self.last_status: dict = {
            "connected": False,
            "internet_ok": False,
            "portal_reachable": False,
            "portal_ip": "",
            "user_name": "",
            "session_time": "--:--:--",
            "session_started_ts": None,
            "login_time": "--",
            "general_quota": None,
            "social_quota": None,
            "last_sync": None,
            "other_device_detected": False,
            "latency_ms": None,
        }

    def _new_session(self, keep_alive: bool = False) -> requests.Session:
        s = requests.Session()
        s.verify = True  # Strict TLS certificate verification by default (prevents MITM on dorm Wi-Fi!)
        adapter = HTTPAdapter(pool_connections=2, pool_maxsize=2)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Connection": "keep-alive" if keep_alive else "close",
        })
        return s

    def _reset_session(self, keep_alive: bool = False) -> requests.Session:
        """Thread-safely closes previous urllib3 connection pool before opening a fresh Session (prevents CLOSE_WAIT leaks)."""
        with self._session_lock:
            old = getattr(self, "session", None)
            if old is not None:
                try:
                    old.close()
                except Exception:
                    pass
            sess = self._new_session()
            if hasattr(sess, "headers"):
                sess.headers["Connection"] = "keep-alive" if keep_alive else "close"
            self.session = sess
            return self.session

    def _close_session(self) -> None:
        with self._session_lock:
            old = getattr(self, "session", None)
            if old is not None:
                try:
                    old.close()
                except Exception:
                    pass

    def probe_portal_tcp(self, timeout: float = 2.0) -> bool:
        """Fast TCP-443 reachability check for official wifi.gsb.gov.tr."""
        try:
            with socket.create_connection(("wifi.gsb.gov.tr", 443), timeout=timeout):
                return True
        except Exception:
            return False

    def trigger_captive_portal_wakeup(self) -> dict:
        """
        Sends a standard HTTP 204 captive-portal probe (same mechanism Windows/Android use)
        to wake up a dormant KYK captive portal when browsers fail to redirect to wifi.gsb.gov.tr.
        Never sends credentials and validates any redirected host strictly against wifi.gsb.gov.tr.
        """
        try:
            with requests.get(
                "http://connectivitycheck.gstatic.com/generate_204",
                headers={"Connection": "close"},
                timeout=3.0,
                allow_redirects=False,
            ) as r:
                loc = r.headers.get("Location", "")
                if loc:
                    host = (urlparse(loc).hostname or "").lower()
                    trusted = host == "wifi.gsb.gov.tr" or host.endswith(".gsb.gov.tr")
                    return {"woke": True, "redirect_host": host, "trusted": trusted, "status_code": r.status_code}
                return {"woke": r.status_code == 204, "already_online": r.status_code == 204, "trusted": True, "status_code": r.status_code}
        except Exception as e:
            return {"woke": False, "error": type(e).__name__}

    def resolve_portal_ip(self) -> str:
        try:
            ip = socket.gethostbyname("wifi.gsb.gov.tr")
            self.last_status["portal_ip"] = ip
            return ip
        except Exception:
            self.last_status["portal_ip"] = ""
            return ""

    def check_internet_connectivity(self) -> tuple[bool, int | None]:
        """Checks real outbound connectivity and returns (ok, latency_ms)."""
        targets = [
            ("1.1.1.1", 443),
            ("8.8.8.8", 443),
            ("connectivitycheck.gstatic.com", 80),
        ]
        for host, port in targets:
            t0 = time.perf_counter()
            try:
                with socket.create_connection((host, port), timeout=2.5):
                    ms = int((time.perf_counter() - t0) * 1000)
                    return True, ms
            except Exception:
                continue
        return False, None

    def _parse_float(self, text: str) -> float | None:
        if not text:
            return None
        m = re.search(r"(\d+(?:[.,]\d+)?)", text.replace(" ", ""))
        if not m:
            return None
        try:
            return float(m.group(1).replace(",", "."))
        except ValueError:
            return None

    def _parse_remaining_days(self, text: str) -> float:
        if not text:
            return 1.0
        days = 0.0
        m_d = re.search(r"(\d+)\s*(?:gün|gun|gn|day)", text, re.I)
        m_h = re.search(r"(\d+)\s*(?:saat|sa|h\b)", text, re.I)
        if m_d:
            days += int(m_d.group(1))
        if m_h:
            days += int(m_h.group(1)) / 24.0
        return max(days, 0.25)

    def _format_remaining_tr(self, text: str) -> str:
        if not text:
            return "--"
        out = text.strip()
        out = re.sub(r"\bDay[s]?\b", "gn", out, flags=re.I)
        out = re.sub(r"\bGün\b", "gn", out, flags=re.I)
        out = re.sub(r"\bh\b", "sa", out)
        out = re.sub(r"\bm\b", "dk", out)
        out = re.sub(r"\bs\b", "sn", out)
        return out

    def _parse_duration_seconds(self, text: str) -> int:
        """Parses strings like '1 Day 2 h 15 m 30 s' or '0 gn 0 sa 5 dk 10 sn' into total seconds."""
        if not text:
            return 0
        total = 0
        m_d = re.search(r"(\d+)\s*(?:day[s]?|gün|gun|gn)\b", text, re.I)
        m_h = re.search(r"(\d+)\s*(?:saat|sa|hour[s]?|h)\b", text, re.I)
        m_m = re.search(r"(\d+)\s*(?:dakika|dk|min(?:ute)?s?|m)\b", text, re.I)
        m_s = re.search(r"(\d+)\s*(?:saniye|sn|sec(?:ond)?s?|s)\b", text, re.I)
        if m_d:
            total += int(m_d.group(1)) * 86400
        if m_h:
            total += int(m_h.group(1)) * 3600
        if m_m:
            total += int(m_m.group(1)) * 60
        if m_s:
            total += int(m_s.group(1))
        return total

    def _parse_login_timestamp(self, login_str: str) -> float | None:
        """Parses GSB portal Login Time ('20/12/2026 00:10:23' or '20.12.2026 00:10:23') to Unix timestamp."""
        s = (login_str or "").strip()
        if not s or s == "--":
            return None
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d.%m.%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M", "%d.%m.%Y %H:%M"):
            try:
                return datetime.strptime(s, fmt).timestamp()
            except ValueError:
                continue
        return None

    @staticmethod
    def format_elapsed_tr(elapsed_sec: int) -> str:
        sec = max(0, int(elapsed_sec))
        d, rem = divmod(sec, 86400)
        h, rem = divmod(rem, 3600)
        m, s = divmod(rem, 60)
        if d > 0:
            return f"{d} gn {h:02d} sa {m:02d} dk {s:02d} sn"
        return f"{h:02d}:{m:02d}:{s:02d}"

    def parse_index_html(self, content: bytes) -> dict:
        """Parses wifi.gsb.gov.tr/index.html in both Turkish and English locales."""
        doc = lhtml.fromstring(content)
        result = {
            "logged_in": False,
            "user_name": "",
            "session_time": "--:--:--",
            "login_time": "--",
            "general_quota": None,
            "social_quota": None,
            "logout_button_id": None,
            "last_actions_button_id": None,
            "view_state": None,
            "other_device_detected": False,
            "captcha_required": False,
        }

        page_text = doc.text_content() or ""
        low_page = page_text.lower()
        if "j_spring_security_check" in page_text or doc.xpath("//input[@name='j_username']"):
            result["logged_in"] = False
            if any(k in low_page for k in ["maksimum", "maximum", "başka bir cihaz", "another device", "aktif oturum", "active session", "cihaz limiti"]):
                result["other_device_detected"] = True
            if any(k in low_page for k in ["g-recaptcha", "h-captcha", "turnstile", "güvenlik kodu"]) or doc.xpath("//*[contains(@class,'captcha')]"):
                result["captcha_required"] = True
            return result

        # Layer 1: Official JSF form IDs; Layer 2 (Adaptive Fallback): structural keyword discovery
        kota_form = doc.xpath("//form[@id='mainPanel:kota']")
        servis_form = doc.xpath("//form[@id='servisUpdateForm']")
        has_quota_keywords = any(k in low_page for k in ("toplam kota", "total quota", "kalan kota", "remaining quota"))
        if not kota_form and not servis_form and not has_quota_keywords:
            return result
        if not kota_form and has_quota_keywords:
            kota_form = [doc]

        result["logged_in"] = True

        # ViewState
        vs = doc.xpath("//input[@name='javax.faces.ViewState']/@value")
        if vs:
            result["view_state"] = vs[0]

        # User name — primary source is <span class="myinfo"> (exact official GSB full name, e.g. 'ORNEK KULLANICI')
        _BAD_NAME_TOKENS = (
            "şifre", "password", "oturum", "session", "işlem", "action",
            "servis", "service", "internet", "son giriş", "last login",
            "konum", "location", "kota", "quota", "paket", "package",
            "please do not", "lütfen", "4.0.",
        )
        name_candidates = (
            doc.xpath("//span[@class='myinfo']")
            + doc.xpath("//form[@id='servisUpdateForm']//label[contains(@class,'ui-outputlabel')]")
        )
        for node in name_candidates:
            t = " ".join((node.text_content() or "").split())
            if t and not t.endswith(":") and not any(x in t.lower() for x in _BAD_NAME_TOKENS):
                t = re.sub(r"^(?:Sayın|Hoş\s*geldiniz|Welcome)\s*[,:]?\s*", "", t, flags=re.I)
                result["user_name"] = t.strip()
                break

        # Logout & Last Actions button IDs (adaptive across form ID changes)
        btn_scope = doc.xpath("//form[@id='servisUpdateForm']//button") or doc.xpath("//button")
        for btn in btn_scope:
            bt = (btn.text_content() or "").lower()
            bid = btn.get("id") or btn.get("name")
            if not result["logout_button_id"] and any(k in bt for k in ["oturumu sonlandır", "end session", "çıkış", "logout"]):
                result["logout_button_id"] = bid
            elif not result["last_actions_button_id"] and any(k in bt for k in ["son işlem", "son hareket", "last action"]):
                result["last_actions_button_id"] = bid

        # Parse quota form labels sequentially (resilient to JSF j_idt numbering shifts)
        if kota_form:
            kf = kota_form[0]
            labels = []
            for el in kf.xpath(".//label | .//span"):
                txt = " ".join((el.text or "").split())
                if txt:
                    labels.append((el.get("id") or "", txt))

            # Direct ID lookups first for Session Time & Login Time
            for idx, (eid, txt) in enumerate(labels):
                low = txt.lower()
                if ("oturum süresi" in low or "session time" in low) and idx + 1 < len(labels):
                    result["session_time"] = self._format_remaining_tr(labels[idx + 1][1])
                elif ("giriş zamanı" in low or "login zamanı" in low or "login time" in low) and idx + 1 < len(labels):
                    result["login_time"] = labels[idx + 1][1]

            # Parse package blocks
            packages = []
            current_pkg = None
            for idx, (eid, txt) in enumerate(labels):
                low = txt.lower()
                if any(k in low for k in ("paket tipi", "paket türü", "package type")):
                    if current_pkg:
                        packages.append(current_pkg)
                    pkg_name = labels[idx + 1][1] if idx + 1 < len(labels) else "Genel"
                    current_pkg = {
                        "name": pkg_name,
                        "total_mb": None,
                        "remaining_mb": None,
                        "start_date": "",
                        "end_date": "",
                        "remaining_time": "",
                    }
                elif current_pkg is not None:
                    if ("toplam kota" in low or "total quota" in low) and idx + 1 < len(labels):
                        current_pkg["total_mb"] = self._parse_float(labels[idx + 1][1])
                    elif ("kalan kota (mb)" in low or "remaining quota (mb)" in low) and idx + 1 < len(labels):
                        current_pkg["remaining_mb"] = self._parse_float(labels[idx + 1][1])
                    elif ("başlangıç tarihi" in low or "start date" in low) and idx + 1 < len(labels):
                        current_pkg["start_date"] = labels[idx + 1][1]
                    elif any(k in low for k in ("sona erme tarihi", "bitiş tarihi", "expiration date")) and idx + 1 < len(labels):
                        current_pkg["end_date"] = labels[idx + 1][1]
                    elif ("kalan kota zaman" in low or "remaining quota time" in low) and idx + 1 < len(labels):
                        current_pkg["remaining_time"] = self._format_remaining_tr(labels[idx + 1][1])
            if current_pkg:
                packages.append(current_pkg)

            for pkg in packages:
                total_mb = pkg["total_mb"] or 0.0
                rem_mb = pkg["remaining_mb"] if pkg["remaining_mb"] is not None else 0.0
                used_mb = max(0.0, total_mb - rem_mb)
                pct = round((rem_mb / total_mb) * 100.0, 1) if total_mb > 0 else 0.0
                rem_days = self._parse_remaining_days(pkg["remaining_time"])
                daily_budget_mb = round(rem_mb / rem_days, 0) if rem_days > 0 else 0.0
                parsed_pkg = {
                    "name": pkg["name"],
                    "total_mb": round(total_mb, 2),
                    "remaining_mb": round(rem_mb, 2),
                    "used_mb": round(used_mb, 2),
                    "total_gb": round(total_mb / 1024.0, 2),
                    "remaining_gb": round(rem_mb / 1024.0, 2),
                    "used_gb": round(used_mb / 1024.0, 2),
                    "percent_remaining": pct,
                    "start_date": pkg["start_date"],
                    "end_date": pkg["end_date"],
                    "remaining_time": pkg["remaining_time"],
                    "daily_budget_mb": int(daily_budget_mb),
                }
                pname = pkg["name"].lower()
                if "sosyal" in pname or "social" in pname:
                    result["social_quota"] = parsed_pkg
                else:
                    result["general_quota"] = parsed_pkg

        return result

    def fetch_ip_level_status(self) -> dict | None:
        """
        Zero-cookie fresh GET to wifi.gsb.gov.tr/index.html.
        Reveals the TRUE IP/RADIUS-level active session on GSB servers (immune to stale JSESSIONID cookies!).
        """
        try:
            with self._new_session(keep_alive=False) as fresh:
                r = fresh.get(INDEX_URL, timeout=5, allow_redirects=True)
                if self._is_login_page(r.content, r.url):
                    return {"logged_in": False, "user_name": "", "general_quota": None, "social_quota": None}
                return self.parse_index_html(r.content)
        except Exception:
            return None

    def fetch_status(self, force: bool = False) -> dict:
        """Fetches live GSB portal status and quota information using a fresh zero-cookie probe
        with a 3-second anti-spam debounce so rapid clicks never hammer wifi.gsb.gov.tr."""
        now_m = time.monotonic()
        if not force and self._last_fetch_ts and (now_m - self._last_fetch_ts) < 3.0:
            return dict(self.last_status)
        self._last_fetch_ts = now_m
        portal_ip = self.resolve_portal_ip()
        net_ok, ping_ms = self.check_internet_connectivity()
        self.last_status["internet_ok"] = net_ok
        self.last_status["latency_ms"] = ping_ms
        self.last_status["portal_ip"] = portal_ip

        if not portal_ip:
            self.last_status["portal_reachable"] = False
            self.last_status["connected"] = False
            return dict(self.last_status)

        try:
            # Always query with a fresh zero-cookie short-lived session and close pool immediately (zero CLOSE_WAIT!)
            with self._new_session(keep_alive=False) as fresh:
                r = fresh.get(INDEX_URL, timeout=6, allow_redirects=True)
                content_bytes = r.content
        except requests.exceptions.SSLError:
            self.logger.warn("GSB portal TLS sertifikası doğrulanamadı (captive portal yönlendirmesi olabilir).")
            return dict(self.last_status)
        except Exception as e:
            self.last_status["portal_reachable"] = False
            self.logger.warn(f"GSB portal durum sorgusu başarısız: {type(e).__name__}")
            return dict(self.last_status)

        try:
            self.last_status["portal_reachable"] = True
            parsed = self.parse_index_html(content_bytes)
            self.last_status["connected"] = parsed["logged_in"]
            self.last_status["other_device_detected"] = parsed["other_device_detected"]
            if parsed["logged_in"]:
                was_connected = bool(self.last_status.get("connected"))
                prev_start = self.last_status.get("session_started_ts")
                self.last_status["user_name"] = parsed["user_name"] or ""
                # Compute real live session start timestamp.
                # NOTE: wifi.gsb.gov.tr resets 'Session Time' to '0 Day 0 h 0 m 0 s' and stamps
                # 'Login Time' with current server time on every stateless GET of index.html.
                # Therefore, once connected, preserve the original session_started_ts & login_time
                # unless the portal reports an explicit non-zero server duration!
                now_ts = time.time()
                srv_secs = self._parse_duration_seconds(parsed["session_time"])
                login_ts = self._parse_login_timestamp(parsed["login_time"])
                if srv_secs > 0:
                    start_ts = now_ts - srv_secs
                    self.last_status["login_time"] = parsed["login_time"]
                elif was_connected and prev_start:
                    start_ts = float(prev_start)
                    if not self.last_status.get("login_time") or self.last_status["login_time"] == "--":
                        self.last_status["login_time"] = parsed["login_time"]
                elif login_ts is not None:
                    start_ts = min(login_ts, now_ts)
                    self.last_status["login_time"] = parsed["login_time"]
                else:
                    start_ts = prev_start or now_ts
                    self.last_status["login_time"] = parsed["login_time"]
                self.last_status["session_started_ts"] = start_ts
                self.last_status["session_time"] = self.format_elapsed_tr(int(max(0, now_ts - start_ts)))
                self.last_status["general_quota"] = parsed["general_quota"]
                self.last_status["social_quota"] = parsed["social_quota"]
                self.last_status["last_sync"] = datetime.now().strftime("%H:%M:%S")
                self._last_logout_id = parsed["logout_button_id"]
                self._last_view_state = parsed["view_state"]
            else:
                self.last_status["session_started_ts"] = None
                self.last_status["session_time"] = "--:--:--"
        except Exception as e:
            self.last_status["portal_reachable"] = False
            self.logger.warn(f"GSB portal yanıt ayrıştırma hatası: {type(e).__name__}")

        return dict(self.last_status)

    def _apply_parsed_status(self, parsed: dict, *, reset_timer: bool = False) -> dict:
        """Applies an already-parsed index.html dict directly to last_status (zero extra HTTP roundtrip!)."""
        now_ts = time.time()
        was_connected = False if reset_timer else bool(self.last_status.get("connected"))
        prev_start = None if reset_timer else self.last_status.get("session_started_ts")
        self.last_status["portal_reachable"] = True
        self.last_status["connected"] = True
        self.last_status["internet_ok"] = True
        self.last_status["other_device_detected"] = False
        self.last_status["user_name"] = parsed.get("user_name") or ""
        srv_secs = self._parse_duration_seconds(parsed.get("session_time", ""))
        login_ts = self._parse_login_timestamp(parsed.get("login_time", ""))
        if srv_secs > 0:
            start_ts = now_ts - srv_secs
            self.last_status["login_time"] = parsed.get("login_time") or "--"
        elif was_connected and prev_start:
            start_ts = float(prev_start)
            if not self.last_status.get("login_time") or self.last_status["login_time"] == "--":
                self.last_status["login_time"] = parsed.get("login_time") or "--"
        elif login_ts is not None:
            start_ts = min(login_ts, now_ts)
            self.last_status["login_time"] = parsed.get("login_time") or "--"
        else:
            start_ts = prev_start or now_ts
            self.last_status["login_time"] = parsed.get("login_time") or "--"
        self.last_status["session_started_ts"] = start_ts
        self.last_status["session_time"] = self.format_elapsed_tr(int(max(0, now_ts - start_ts)))
        self.last_status["general_quota"] = parsed.get("general_quota")
        self.last_status["social_quota"] = parsed.get("social_quota")
        self.last_status["last_sync"] = datetime.now().strftime("%H:%M:%S")
        self._last_logout_id = parsed.get("logout_button_id")
        self._last_view_state = parsed.get("view_state")
        return dict(self.last_status)

    def login(
        self,
        tc: str,
        password: str,
        retries: int = 6,
        peak_hour_mode: bool = True,
        kick_other_device: bool = False,
        force_reauth: bool = False,
        prev_user: str = "",
    ) -> dict:
        """Authenticates with official wifi.gsb.gov.tr using user's own credentials.
        When force_reauth=True (e.g., switching between accounts), guarantees the previous
        IP-bound GSB session is cleanly terminated and verifies the logged-in identity actually changed!
        """
        # TC is auto-masked by MaskedLogger regex; never persist plaintext passwords in logger._secrets RAM set!
        attempts = max(1, min(int(retries), 15))
        prev_user_norm = (prev_user or self.last_status.get("user_name") or "").strip().lower()

        if force_reauth:
            self.logger.info("Hesap değişimi: Önce mevcut GSB oturumu hızlıca sonlandırılıyor...")
            lo = self.logout()
            if not lo.get("verified_logged_out"):
                self.logger.error("Mevcut GSB oturumu sonlandırılamadı; eski hesapla devam edilmedi.")
                return {
                    "ok": False,
                    "message": "Mevcut GSB oturumu sunucu tarafından kapatılamadı. Lütfen 'GSB Portal Sayfası'ndan çıkış yapıp tekrar deneyin.",
                    "status": dict(self.last_status),
                }
            time.sleep(0.35)

        with self._session_lock:
            self._reset_session(keep_alive=True)
            try:
                return self._login_loop(
                    tc=tc,
                    password=password,
                    attempts=attempts,
                    peak_hour_mode=peak_hour_mode,
                    kick_other_device=kick_other_device,
                    force_reauth=force_reauth,
                    prev_user_norm=prev_user_norm,
                )
            finally:
                self._close_session()

    @staticmethod
    def _mask_user_for_log(name: str) -> str:
        """Masks personal full names before logging (e.g. 'ORNEK KULLANICI' -> 'O*** K***') to prevent PII in exported logs."""
        parts = [p for p in (name or "").strip().split() if p]
        if not parts:
            return "Bağlı"
        return " ".join(f"{p[0]}***" for p in parts[:3])

    def _login_loop(
        self,
        tc: str,
        password: str,
        attempts: int,
        peak_hour_mode: bool,
        kick_other_device: bool,
        force_reauth: bool,
        prev_user_norm: str,
    ) -> dict:
        for attempt in range(1, attempts + 1):
            timeout = 7.5 + (attempt * 1.5 if peak_hour_mode else 2.5)
            try:
                # Obtain fresh JSESSIONID from login.html (Spring Security requires valid session on some nodes).
                # On peak-hour retry attempts where we already have a JSESSIONID, we can POST directly.
                has_jsess = bool(self.session.cookies.get("JSESSIONID"))
                use_direct = peak_hour_mode and (attempt >= 2) and not force_reauth and has_jsess
                if not use_direct:
                    self.logger.info(f"GSB portal kapısı açılıyor (Deneme {attempt}/{attempts})...")
                    try:
                        r0 = self.session.get(LOGIN_URL, timeout=5.5 if peak_hour_mode else timeout, allow_redirects=True)
                        if "index.html" in r0.url:
                            parsed = self.parse_index_html(r0.content)
                            if parsed["logged_in"]:
                                cur_u = (parsed.get("user_name") or "").strip()
                                cur_u_norm = cur_u.lower()
                                # CRITICAL FIX: If a previous attempt's POST succeeded after a client timeout,
                                # the portal is ALREADY on the NEW user! Never log out the newly switched account!
                                if force_reauth and prev_user_norm and cur_u_norm and cur_u_norm != prev_user_norm:
                                    self.logger.success(f"GSB Wi-Fi yeni hesaba geçiş doğrulandı! ({self._mask_user_for_log(cur_u)})")
                                    st_now = self._apply_parsed_status(parsed, reset_timer=True)
                                    return {"ok": True, "status": st_now}
                                if force_reauth:
                                    self.logger.warn(f"Portal hâlâ önceki oturumu ({self._mask_user_for_log(cur_u) if cur_u else 'eski'}) gösteriyor — tekrar çıkış yapılıyor...")
                                    self.logout()
                                    time.sleep(0.8)
                                    self._reset_session(keep_alive=True)
                                    continue
                                self.logger.success("GSB Wi-Fi oturumu zaten aktif, bilgiler eşitlendi.")
                                st_now = self._apply_parsed_status(parsed, reset_timer=False)
                                return {"ok": True, "already_connected": True, "status": st_now}
                    except requests.Timeout:
                        if peak_hour_mode:
                            self.logger.info("Yoğunluk algılandı: login.html atlanıp doğrudan kimlik doğrulama gönderiliyor...")
                        else:
                            raise
                else:
                    self.logger.info(f"⚡ Yoğun saat doğrudan doğrulama (Deneme {attempt}/{attempts})...")

                self.logger.info(f"Kimlik doğrulama gönderiliyor (Deneme {attempt}/{attempts})...")
                payload = {
                    "j_username": tc.strip(),
                    "j_password": password,
                    "submit": "Login",
                }
                r = self.session.post(
                    AUTH_URL,
                    data=payload,
                    headers={"Referer": LOGIN_URL, "Origin": PORTAL_BASE},
                    timeout=timeout,
                    allow_redirects=True,
                )
                if r.status_code in (500, 502, 503, 504):
                    self.logger.warn(f"GSB portal sunucusu yoğun (HTTP {r.status_code}) — akıllı tekrar deneniyor...")
                else:
                    parsed = self.parse_index_html(r.content)
                    if parsed["logged_in"]:
                        # Verify with ZERO-COOKIE probe that the TRUE IP/RADIUS session switched.
                        # Allow brief 0.7s RADIUS propagation retry before ever assuming stale session!
                        ip_chk = self.fetch_ip_level_status()
                        if (
                            force_reauth
                            and prev_user_norm
                            and ip_chk
                            and (ip_chk.get("user_name") or "").strip().lower() == prev_user_norm
                        ):
                            time.sleep(0.75)
                            ip_chk = self.fetch_ip_level_status()

                        effective_parsed = ip_chk if (ip_chk and ip_chk.get("logged_in")) else parsed
                        effective_user = (effective_parsed.get("user_name") or "").strip()
                        new_user_norm = effective_user.lower()

                        if force_reauth and prev_user_norm and new_user_norm and new_user_norm == prev_user_norm:
                            self.logger.warn(f"GSB IP/RADIUS oturumu hâlâ önceki hesapta ({self._mask_user_for_log(effective_user)}) — zorunlu IP çıkışı yenileniyor...")
                            self.logout()
                            time.sleep(0.8)
                            self._reset_session(keep_alive=True)
                            continue

                        self.logger.success(f"GSB Wi-Fi IP & Portal oturumu doğrulandı! ({self._mask_user_for_log(effective_user)})")
                        st_now = self._apply_parsed_status(effective_parsed, reset_timer=True)
                        return {"ok": True, "status": st_now}

                    body_low = (r.text or "").lower()
                    if any(k in body_low for k in ["maksimum", "maximum", "başka", "another device", "cihaz", "oturum sayısı"]):
                        self.logger.warn("Hesapta başka bir aktif cihaz tespit edildi.")
                        if kick_other_device:
                            self.logger.info("Diğer cihazın oturumu sonlandırılıp yeniden bağlanılıyor...")
                            self._try_kick_other_sessions(r.content)
                            time.sleep(0.8)
                            continue
                        return {
                            "ok": False,
                            "other_device": True,
                            "message": "Bu GSB hesabında başka bir cihaz bağlı görünüyor.",
                            "status": dict(self.last_status),
                        }

                    if parsed.get("captcha_required"):
                        self.logger.warn("GSB portalı güvenlik doğrulaması (CAPTCHA) istiyor — lütfen resmi tarayıcı sayfasından tamamlayın.")
                        return {
                            "ok": False,
                            "captcha_required": True,
                            "message": "GSB portalı insan doğrulaması (CAPTCHA) istedi. Güvenlik gereği otomatik geçilmez — 'GSB Portal Sayfası' butonundan tarayıcıda tamamlayın.",
                            "status": dict(self.last_status),
                        }

                    if any(k in body_low for k in ["hatalı", "yanlış", "invalid", "incorrect", "kullanıcı adı veya şifre"]):
                        self.logger.error("T.C. Kimlik No veya GSB şifresi hatalı görünüyor.")
                        return {
                            "ok": False,
                            "auth_failed": True,
                            "message": "T.C. Kimlik No veya şifre hatalı.",
                            "status": dict(self.last_status),
                        }

                    self.logger.warn(f"Deneme {attempt}/{attempts}: Portal henüz onay vermedi.")
            except requests.exceptions.SSLError:
                self.logger.error("GÜVENLİK ALARMI: wifi.gsb.gov.tr TLS sertifikası doğrulanamadı! Sahte GSB (Evil Twin) ağı olabilir — kimlik bilgisi GÖNDERİLMEDİ.")
                return {
                    "ok": False,
                    "ssl_blocked": True,
                    "message": "🚨 GÜVENLİK: wifi.gsb.gov.tr TLS sertifikası geçersiz! Sahte GSB ağı (Evil Twin) riski nedeniyle şifreniz gönderilmedi.",
                    "status": dict(self.last_status),
                }
            except requests.Timeout:
                self.logger.warn(f"Deneme {attempt}/{attempts}: Portal sunucusu yoğun (zaman aşımı). Oturum açıldı mı doğrulanıyor...")
                # Under heavy load, GSB often authenticates the IP before the HTTP response completes!
                ip_chk = self.fetch_ip_level_status()
                if ip_chk and ip_chk.get("logged_in"):
                    cur_u = (ip_chk.get("user_name") or "").strip()
                    if not force_reauth or not prev_user_norm or cur_u.lower() != prev_user_norm:
                        self.logger.success(f"Yoğun saat yanıtı gecikse de GSB oturumu doğrulandı! ({self._mask_user_for_log(cur_u)})")
                        st_now = self._apply_parsed_status(ip_chk, reset_timer=True)
                        return {"ok": True, "status": st_now}
            except requests.RequestException as e:
                self.logger.warn(f"Deneme {attempt}/{attempts}: Ağ hatası ({type(e).__name__}).")

            if attempt < attempts:
                # Jittered backoff prevents synchronized retry storms during dorm peak hours
                base_wait = (0.45 + 0.15 * attempt) if peak_hour_mode else 1.1
                time.sleep(min(2.2, base_wait + random.uniform(0.05, 0.28)))

        self.logger.error(f"{attempts} denemede GSB portalından giriş onayı alınamadı.")
        return {
            "ok": False,
            "message": f"{attempts} denemede portal yanıt vermedi. Wi-Fi bağlantınızı veya DNS ayarınızı kontrol edin.",
            "status": dict(self.last_status),
        }

    @staticmethod
    def is_trusted_gsb_url(url: str) -> bool:
        """Strict HTTPS + *.gsb.gov.tr host allowlist — blocks SSRF / cookie leak to untrusted redirects."""
        try:
            u = urlparse((url or "").strip())
            host = (u.hostname or "").lower()
            return u.scheme == "https" and (host == "wifi.gsb.gov.tr" or host.endswith(".gsb.gov.tr"))
        except Exception:
            return False

    def _try_kick_other_sessions(self, html_bytes: bytes) -> None:
        """Submits the official portal's 'end other session / confirm' form if presented (strictly *.gsb.gov.tr HTTPS)."""
        try:
            doc = lhtml.fromstring(html_bytes)
            for form in doc.xpath("//form"):
                action = form.get("action") or "/login.html"
                vs = form.xpath(".//input[@name='javax.faces.ViewState']/@value")
                btns = form.xpath(".//button[@type='submit'] | .//input[@type='submit']")
                for b in btns:
                    txt = (b.text_content() or b.get("value") or "").lower()
                    if any(w in txt for w in ["sonlandır", "kapat", "devam", "evet", "yes", "end", "confirm"]):
                        data = {}
                        for h in form.xpath(".//input[@type='hidden']"):
                            if h.get("name"):
                                data[h.get("name")] = h.get("value") or ""
                        if b.get("name"):
                            data[b.get("name")] = b.get("value") or ""
                        if vs:
                            data["javax.faces.ViewState"] = vs[0]
                        url = action if action.startswith("http") else f"{PORTAL_BASE}{action if action.startswith('/') else '/' + action}"
                        if not self.is_trusted_gsb_url(url):
                            self.logger.error(f"GÜVENLİK: Güvenilmeyen form yönlendirmesi engellendi ({url}).")
                            return
                        self.session.post(url, data=data, timeout=6)
                        return
        except Exception:
            pass

    def _is_login_page(self, content: bytes, url: str = "") -> bool:
        try:
            doc = lhtml.fromstring(content)
            if doc.xpath("//input[@name='j_username']"):
                return True
            if "login.html" in (url or "").lower() and not doc.xpath("//form[@id='mainPanel:kota']"):
                return True
        except Exception:
            pass
        return False

    def fetch_last_actions(self) -> dict:
        """
        Fetches official GSB Wi-Fi 'Last Actions List' (/sonHareketler.html) for the currently
        logged-in account: check-in time, dormitory name, download MB, upload MB, and session duration.
        """
        try:
            with self._new_session(keep_alive=True) as sess:
                r = sess.get(INDEX_URL, timeout=6, allow_redirects=True)
                parsed = self.parse_index_html(r.content)
                if not parsed["logged_in"]:
                    return {"ok": False, "message": "Son işlemler için önce aktif bir GSB Wi-Fi oturumu gereklidir.", "rows": []}
                btn_id = parsed.get("last_actions_button_id")
                vs = parsed.get("view_state")
                if not btn_id or not vs:
                    return {"ok": False, "message": "Portalda 'Son İşlemler' düğmesi bulunamadı.", "rows": []}
                r2 = sess.post(
                    INDEX_URL,
                    data={
                        "javax.faces.partial.ajax": "true",
                        "javax.faces.source": btn_id,
                        "javax.faces.partial.execute": "@all",
                        btn_id: btn_id,
                        "servisUpdateForm": "servisUpdateForm",
                        "javax.faces.ViewState": vs,
                    },
                    headers={
                        "Faces-Request": "partial/ajax",
                        "X-Requested-With": "XMLHttpRequest",
                        "Referer": INDEX_URL,
                        "Origin": PORTAL_BASE,
                    },
                    timeout=7,
                )
                r2_text = r2.text or ""
            m = re.search(r"<!\[CDATA\[(.*)\]\]>", r2_text, re.S)
            html_body = m.group(1) if m else r2_text
            doc2 = lhtml.fromstring(html_body.encode("utf-8", errors="ignore"))
            rows = []
            for tbl in doc2.xpath("//table"):
                for tr in tbl.xpath(".//tbody/tr"):
                    cells = [" ".join(td.text_content().split()) for td in tr.xpath("./td")]
                    if len(cells) >= 4 and re.search(r"\d{2}\.\d{2}\.\d{4}", cells[0]):
                        dl_mb = int(self._parse_float(cells[2]) or 0)
                        ul_mb = int(self._parse_float(cells[3]) or 0)
                        dur_s = int(self._parse_float(cells[4]) or 0) if len(cells) >= 5 else 0
                        rows.append({
                            "check_in": cells[0],
                            "dormitory": cells[1],
                            "download_mb": dl_mb,
                            "upload_mb": ul_mb,
                            "total_gb": round((dl_mb + ul_mb) / 1024.0, 2),
                            "duration_sec": dur_s,
                            "duration_str": self.format_elapsed_tr(dur_s) if dur_s > 0 else "Aktif / <1 dk",
                        })
                if rows:
                    break
            return {"ok": True, "rows": rows[:25], "count": len(rows)}
        except requests.exceptions.SSLError:
            return {"ok": False, "message": "TLS sertifikası doğrulanamadı (Evil Twin koruması).", "rows": []}
        except Exception as e:
            return {"ok": False, "message": f"Son işlemler alınamadı: {type(e).__name__}", "rows": []}

    def _follow_primefaces_response(self, resp_text: str) -> None:
        """Follows any PrimeFaces <redirect url='...'/> strictly restricted to official https://*.gsb.gov.tr."""
        if not resp_text:
            return
        m_red = re.search(r'<redirect\s+url="([^"]+)"', resp_text, re.I)
        if m_red:
            redir = m_red.group(1).replace("&amp;", "&")
            full_url = redir if redir.startswith("http") else f"{PORTAL_BASE}{redir if redir.startswith('/') else '/' + redir}"
            if not self.is_trusted_gsb_url(full_url):
                self.logger.error(f"GÜVENLİK: Güvenilmeyen çıkış yönlendirmesi engellendi ({full_url}).")
                return
            self.logger.info(f"GSB çıkış yönlendirmesi takip ediliyor: {redir}")
            try:
                self.session.get(full_url, timeout=6, allow_redirects=True)
            except Exception:
                pass
            return
        # If PrimeFaces returned an inline confirmation dialog/form inside CDATA, submit it
        m_cd = re.search(r"<!\[CDATA\[(.*)\]\]>", resp_text, re.S)
        if m_cd:
            self._try_kick_other_sessions(m_cd.group(1).encode("utf-8", errors="ignore"))

    def logout(self) -> dict:
        """
        Cleanly ends the TRUE IP/RADIUS-level active GSB Wi-Fi session (serialized with _session_lock).
        """
        with self._session_lock:
            return self._logout_locked()

    def _logout_locked(self) -> dict:
        verified_out = False
        try:
            for attempt in range(1, 4):
                # CRITICAL: Use a fresh zero-cookie session so we ALWAYS target the real IP-level session,
                # never a stale JSESSIONID belonging to a different account!
                self._reset_session(keep_alive=True)
                r = self.session.get(INDEX_URL, timeout=6, allow_redirects=True)
                if self._is_login_page(r.content, r.url):
                    verified_out = True
                    break
                parsed = self.parse_index_html(r.content)
                btn_id = parsed.get("logout_button_id") or getattr(self, "_last_logout_id", None)
                vs = parsed.get("view_state") or getattr(self, "_last_view_state", None)
                if btn_id and vs:
                    # 1) PrimeFaces AJAX End Session POST + follow <redirect url="..."/>
                    ajax_data = {
                        "javax.faces.partial.ajax": "true",
                        "javax.faces.source": btn_id,
                        "javax.faces.partial.execute": "@all",
                        btn_id: btn_id,
                        "servisUpdateForm": "servisUpdateForm",
                        "javax.faces.ViewState": vs,
                    }
                    r_ajax = self.session.post(
                        INDEX_URL,
                        data=ajax_data,
                        headers={
                            "Faces-Request": "partial/ajax",
                            "X-Requested-With": "XMLHttpRequest",
                            "Referer": INDEX_URL,
                            "Origin": PORTAL_BASE,
                            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                        },
                        timeout=6,
                        allow_redirects=True,
                    )
                    self._follow_primefaces_response(r_ajax.text or "")

                    # 2) Also try standard non-AJAX JSF form POST on attempt >= 2
                    if attempt >= 2:
                        try:
                            r_fresh = self.session.get(INDEX_URL, timeout=5, allow_redirects=True)
                            if self._is_login_page(r_fresh.content, r_fresh.url):
                                verified_out = True
                                break
                            p2 = self.parse_index_html(r_fresh.content)
                            vs2 = p2.get("view_state") or vs
                            btn2 = p2.get("logout_button_id") or btn_id
                            self.session.post(
                                INDEX_URL,
                                data={
                                    "servisUpdateForm": "servisUpdateForm",
                                    btn2: "",
                                    "javax.faces.ViewState": vs2,
                                },
                                headers={"Referer": INDEX_URL, "Origin": PORTAL_BASE},
                                timeout=6,
                                allow_redirects=True,
                            )
                        except Exception:
                            pass

                # 3) Single standard Spring Security logout fallback only if attempt >= 2 (no endpoint spam!)
                if attempt >= 2:
                    try:
                        self.session.get(f"{PORTAL_BASE}/j_spring_security_logout", timeout=4, allow_redirects=True)
                    except Exception:
                        pass

                # 4) STRICT zero-cookie verification that the TRUE IP/RADIUS session is gone!
                time.sleep(0.5 if attempt == 1 else 1.0)
                try:
                    with self._new_session(keep_alive=False) as chk_sess:
                        chk = chk_sess.get(INDEX_URL, timeout=5, allow_redirects=True)
                        if self._is_login_page(chk.content, chk.url):
                            verified_out = True
                            break
                        p_chk = self.parse_index_html(chk.content)
                        if not p_chk.get("logged_in"):
                            verified_out = True
                            break
                        self.logger.warn(f"Çıkış denemesi {attempt}/3: IP oturumu hâlâ '{self._mask_user_for_log(p_chk.get('user_name') or '') if p_chk.get('user_name') else 'aktif'}' gösteriyor.")
                except Exception as chk_err:
                    self.logger.warn(f"Çıkış doğrulama denemesi {attempt}/3 ağ hatası ({type(chk_err).__name__}) — tekrar deneniyor...")

            if verified_out:
                self._reset_session(keep_alive=False)
                self.last_status["connected"] = False
                self.last_status["user_name"] = ""
                self.last_status["session_started_ts"] = None
                self.last_status["session_time"] = "--:--:--"
                self.last_status["login_time"] = "--"
                self.last_status["general_quota"] = None
                self.last_status["social_quota"] = None
                self.logger.info("GSB Wi-Fi oturumu sonlandırıldı ve çıkış %100 doğrulandı.")
            else:
                # Keep accurate connected state so a 2nd click does NOT pretend we are logged out!
                self.fetch_status()
                self.logger.error("GSB Wi-Fi oturumu 3 denemede sunucu tarafından kapatılamadı.")
            return {"ok": verified_out, "verified_logged_out": verified_out, "status": dict(self.last_status)}
        except Exception as e:
            self.logger.error(f"Oturum sonlandırma hatası: {e}")
            return {"ok": False, "verified_logged_out": False, "message": str(e), "status": dict(self.last_status)}
        finally:
            try:
                self.session.close()
            except Exception:
                pass
