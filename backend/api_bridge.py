import os
import socket
import statistics
import sys
import threading
import time
import webbrowser
import winreg
from datetime import datetime
from pathlib import Path
import psutil

from .dns_diag import DnsDiagEngine
from .gsb_portal import GsbPortalClient
from .logger import MaskedLogger
from .net_booster import NetworkBoosterEngine
from . import privacy_mask as pm
from .security_guard import SecurityGuardEngine
from .storage import VaultStorage
from .updater import AppUpdater, RELEASES_PAGE_URL, is_allowed_update_url
from .wifi_radar import WifiRadarEngine


KNOWN_GAME_PROCESSES = {
    "valorant-win64-shipping.exe": "VALORANT",
    "cs2.exe": "Counter-Strike 2",
    "league of legends.exe": "League of Legends",
    "fortniteclient-win64-shipping.exe": "Fortnite",
    "r5apex.exe": "Apex Legends",
    "gta5.exe": "GTA V",
    "tslgame.exe": "PUBG",
    "dota2.exe": "Dota 2",
    "rocketleague.exe": "Rocket League",
    "robloxplayerbeta.exe": "Roblox",
    "overwatch.exe": "Overwatch 2",
    "rainbowSix.exe": "Rainbow Six Siege",
}


class GsbApexApi:
    """
    GSB APEX ULTIMATE v3.0 JS-API bridge:
    - Universal multi-adapter support (GSB Wi-Fi, Mobile Hotspot / USB Tethering, Home Wi-Fi, Ethernet)
    - Full-Duplex Gaming & Cinema Bufferbloat Lab + Gateway vs ISP split
    - Auto-Pilot Keep-Alive + BSSID Pin Guard + Auto-Game Mode Watcher
    - Real-time SHA-256 Code Integrity & Anti-Tampering Security Guard + DPAPI Vault
    """

    def __init__(self, app_dir: Path, on_status_change=None, on_notify=None, demo_mode: bool = False):
        self.app_dir = Path(app_dir)
        self._demo_mode: bool = bool(demo_mode)  # Always starts False unless --demo CLI flag is passed
        self.logger = MaskedLogger()
        self.storage = VaultStorage()
        self.security = SecurityGuardEngine(self.app_dir, self.storage.data_dir, self.logger)
        self.updater = AppUpdater(self.logger)
        self._update_dismissed: bool = False
        self._on_request_exit = None
        self.portal = GsbPortalClient(self.logger)
        self._auth_failed_ids: set[str] = set()  # Stops Auto-Pilot from ever hammering wrong credentials (ban-safe!)
        self._ap_fail_streak: int = 0
        self._ap_backoff_until: float = 0.0
        self._ap_paused_reason: str = ""
        self._ap_last_net_sig: tuple[str, str] = ("", "")
        self._last_portal_sync_ts: float = 0.0
        # Instant zero-flicker startup: preload last known quota snapshot while live sync runs in parallel (<0.8s)
        snap = self.storage.get_portal_snapshot()
        if snap:
            self.portal.last_status["user_name"] = snap.get("user_name", "")
            self.portal.last_status["general_quota"] = snap.get("general_quota")
            self.portal.last_status["social_quota"] = snap.get("social_quota")
            self.portal.last_status["login_time"] = snap.get("login_time", "--")
            self.portal.last_status["last_sync"] = snap.get("last_sync")
        # Restore persisted GSB session start timestamp across app restarts (cleared on logout/disconnect)
        saved_ts = self.storage.get_settings().get("_last_session_ts")
        if saved_ts:
            try:
                saved_f = float(saved_ts)
                if 0 < (time.time() - saved_f) < 86400 * 7:
                    self.portal.last_status["session_started_ts"] = saved_f
                    self.portal.last_status["connected"] = True
            except Exception:
                pass
        self.radar = WifiRadarEngine(self.logger)
        self.booster = NetworkBoosterEngine(self.logger, self.storage)
        self.dns = DnsDiagEngine(self.logger)

        self._on_status_change = on_status_change
        self._on_notify = on_notify
        self._window = None
        self._stop_evt = threading.Event()
        self._login_lock = threading.Lock()
        self._rf_scan_active = threading.Event()
        self._diag_busy = threading.Event()

        # Telemetry & live oscilloscope
        self._traffic_lock = threading.Lock()
        self._rx_kbps = 0.0
        self._tx_kbps = 0.0
        self._session_bytes = 0
        self._traffic_history: list[dict] = []
        self._stability_history: list[dict] = []
        self._last_speed_test: dict | None = None
        self._last_bloat_lab: dict | None = None
        self._low_quota_warned = False
        self._mobile_quota_warned = False
        self._logout_deadline: float | None = None
        self._cached_iface: dict = {"name": "Wi-Fi", "state": "disconnected", "ssid": "", "bssid": "", "signal": 0, "band": "", "channel": 0}
        self._cached_adapter: dict = {"name": "Wi-Fi", "label": "Bağlanıyor...", "kind": "home_wifi", "gateway": "", "is_wifi": True}
        self._cached_booster: dict | None = None

        # Auto-Game Watcher & Security state (populated asynchronously for INSTANT <15ms app launch!)
        self._detected_game: str = ""
        self._pre_game_profile: str = ""
        self._integrity_result: dict | None = {"verified": True, "short_fingerprint": "..."}
        self._code_scan_result: dict | None = {"clean": True, "score": 100}
        self._cached_sec_score: int = 100

        # TC numbers are auto-masked via regex in MaskedLogger; never keep plaintext passwords/PINs in RAM logger._secrets!
        self.logger.info("GSB APEX v10.0.10 (Developed by Kaan) başlatıldı.")
        self._start_daemons()

    def attach_window(self, window) -> None:
        self._window = window

    def attach_exit_callback(self, cb) -> None:
        self._on_request_exit = cb

    def shutdown(self) -> None:
        self._stop_evt.set()
        try:
            self.storage.flush_traffic_stats()
        except Exception:
            pass

    def _notify(self, title: str, message: str) -> None:
        if self.storage.get_settings().get("desktop_notifications", True) and self._on_notify:
            try:
                self._on_notify(title, message)
            except Exception:
                pass

    # --- Background Daemons ---
    def _start_daemons(self) -> None:
        threading.Thread(target=self._async_boot_warmup, daemon=True, name="ApexBoot").start()
        threading.Thread(target=self._traffic_loop, daemon=True, name="ApexTraffic").start()
        threading.Thread(target=self._stability_loop, daemon=True, name="ApexStability").start()
        threading.Thread(target=self._autopilot_loop, daemon=True, name="ApexAutoPilot").start()
        threading.Thread(target=self._game_watcher_loop, daemon=True, name="ApexGameWatch").start()
        threading.Thread(target=self._integrity_watchdog_loop, daemon=True, name="ApexSecWatch").start()

    def _async_boot_warmup(self) -> None:
        """Runs initial portal sync, first ping sample, ACL hardening, adapter detection, security, and booster cache IN PARALLEL for instant <1s dashboard load!"""
        from concurrent.futures import ThreadPoolExecutor

        def _first_ping():
            t0 = time.perf_counter()
            try:
                with socket.create_connection(("1.1.1.1", 443), timeout=1.5):
                    ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    with self._traffic_lock:
                        if not self._stability_history:
                            self._stability_history.append({"t": datetime.now().strftime("%H:%M:%S"), "ping": ms, "signal": self._cached_iface.get("signal", 0), "ok": True})
            except Exception:
                pass

        try:
            if self.storage.get_settings().get("auto_check_updates", True):
                def _boot_update_check():
                    try:
                        res = self.updater.check_for_updates(timeout=4.5)
                        # If cold-boot Wi-Fi/portal wasn't ready yet, retry once after 12s
                        if not res.get("ok") and not self._stop_evt.wait(12.0):
                            self.updater.check_for_updates(timeout=5.0)
                    except Exception as e:
                        self.logger.warn(f"Açılış güncelleme kontrolü atlandı ({type(e).__name__}).")
                threading.Thread(target=_boot_update_check, daemon=True, name="ApexUpdateCheck").start()
            with ThreadPoolExecutor(max_workers=6) as ex:
                ex.submit(self.security.harden_vault_permissions)
                f_if = ex.submit(self.radar.get_current_interface)
                f_ad = ex.submit(self.booster.resolve_active_adapter, self.storage.get_settings().get("selected_adapter", ""))
                f_pt = ex.submit(self.refresh_status)
                ex.submit(_first_ping)
                self._cached_iface = f_if.result()
                self._cached_adapter = f_ad.result()
                try:
                    f_pt.result()
                except Exception:
                    pass
            rep = self.security.get_full_security_report(gateway_ip=self._cached_adapter.get("gateway", ""))
            self._integrity_result = rep["integrity"]
            self._code_scan_result = rep["code_scan"]
            self._cached_sec_score = rep["overall_score"]
            # Pre-warm booster state & radar cache in background
            s = self.storage.get_settings()
            self._cached_booster = {
                "state": self.booster.get_current_state(s.get("target_ssid", "GSBWIFI"), s.get("selected_adapter", "")),
                "profiles": self.booster.PROFILES,
                "active_apps": self.booster.get_active_network_apps(),
            }
            self.radar.scan(active=True, target_ssid=s.get("target_ssid", "GSBWIFI"))
        except Exception:
            pass

    def _integrity_watchdog_loop(self) -> None:
        """Continuously verifies SHA-256 integrity every 30s to catch live runtime file tampering."""
        while not self._stop_evt.is_set():
            for _ in range(60):
                if self._stop_evt.is_set():
                    return
                time.sleep(0.5)
            try:
                res = self.security.verify_integrity()
                self._integrity_result = res
                if not res.get("verified"):
                    self.logger.error(f"CANLI GÜVENLİK ALARMI: Dosya değişikliği tespit edildi! {res.get('modified') or res.get('unexpected')}")
                    self._notify("GSB APEX GÜVENLİK ALARMI", "Uygulama dosyalarında izinsiz değişiklik tespit edildi!")
            except Exception:
                pass

    def _traffic_loop(self) -> None:
        prev = None
        prev_t = time.perf_counter()
        flush_tick = 0
        while not self._stop_evt.is_set():
            try:
                if prev is None:
                    prev = psutil.net_io_counters()
                    prev_t = time.perf_counter()
                time.sleep(1.0)
                if self._stop_evt.is_set():
                    return
                now = psutil.net_io_counters()
                now_t = time.perf_counter()
                if now is None or prev is None:
                    prev, prev_t = now, now_t
                    continue
                dt = max(0.2, now_t - prev_t)
                rx_d = max(0, now.bytes_recv - prev.bytes_recv)
                tx_d = max(0, now.bytes_sent - prev.bytes_sent)
                prev, prev_t = now, now_t

                rx_kbps = round((rx_d / 1024.0) / dt, 1)
                tx_kbps = round((tx_d / 1024.0) / dt, 1)
                self.storage.record_traffic_bytes(rx_d, tx_d)

                with self._traffic_lock:
                    self._rx_kbps = rx_kbps
                    self._tx_kbps = tx_kbps
                    self._session_bytes += rx_d + tx_d
                    self._traffic_history.append({"rx": rx_kbps, "tx": tx_kbps})
                    if len(self._traffic_history) > 60:
                        self._traffic_history.pop(0)

                if self._logout_deadline and time.time() >= self._logout_deadline:
                    self._logout_deadline = None
                    self.storage.update_settings({"auto_logout_minutes": 0})
                    self.logger.warn("Otomatik çıkış zamanlayıcısı doldu — oturum sonlandırılıyor...")
                    threading.Thread(target=self.logout_gsb, daemon=True).start()

                flush_tick += 1
                if flush_tick >= 15:
                    flush_tick = 0
                    self.storage.flush_traffic_stats()
            except Exception:
                prev = None
                time.sleep(1.0)

    def _stability_loop(self) -> None:
        while not self._stop_evt.is_set():
            # Skip stability probe during active WlanScan or Bufferbloat/Speed diagnostics to prevent false spikes!
            if self._rf_scan_active.is_set() or self._diag_busy.is_set():
                for _ in range(4):
                    if self._stop_evt.is_set():
                        return
                    time.sleep(0.5)
                continue
            t0 = time.perf_counter()
            ping_ms = None
            ok = False
            try:
                with socket.create_connection(("1.1.1.1", 443), timeout=1.8):
                    ping_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    ok = True
            except Exception:
                ok = False

            if self._stop_evt.is_set():
                return
            try:
                iface = self.radar.get_current_interface()
                self._cached_iface = iface
                self._cached_adapter = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
            except RuntimeError:
                return
            except Exception:
                iface = self._cached_iface
            sig = iface.get("signal", 0) if iface.get("state") == "connected" else 0
            # Mobile hotspot daily data limit warning
            if self._cached_adapter.get("kind") in ("mobile_hotspot", "mobile_usb"):
                lim = float(self.storage.get_settings().get("mobile_daily_warn_gb", 1.0))
                today_gb = self.storage.get_today_usage_gb()
                if today_gb >= lim and not self._mobile_quota_warned:
                    self._mobile_quota_warned = True
                    self._notify("GSB APEX — Mobil Veri Uyarısı", f"Bugün {today_gb:.2f} GB veri harcandı (Eşik: {lim} GB)!")
            else:
                self._mobile_quota_warned = False
            with self._traffic_lock:
                self._stability_history.append({
                    "t": datetime.now().strftime("%H:%M:%S"),
                    "ping": ping_ms,
                    "signal": sig,
                    "ok": ok,
                })
                if len(self._stability_history) > 45:
                    self._stability_history.pop(0)

            for _ in range(7):
                if self._stop_evt.is_set():
                    return
                time.sleep(0.5)

    def _game_watcher_loop(self) -> None:
        """Automatically switches to Gaming Profile when a known online game launches (if enabled)."""
        while not self._stop_evt.is_set():
            for _ in range(10):
                if self._stop_evt.is_set():
                    return
                time.sleep(0.5)
            try:
                settings = self.storage.get_settings()
                if not settings.get("auto_game_mode", False):
                    self._detected_game = ""
                    continue
                found_game = ""
                for p in psutil.process_iter(["name"]):
                    nm = (p.info.get("name") or "").lower()
                    if nm in KNOWN_GAME_PROCESSES:
                        found_game = KNOWN_GAME_PROCESSES[nm]
                        break
                if found_game and not self._detected_game:
                    self._detected_game = found_game
                    cur_prof = settings.get("active_boost_profile", "balanced")
                    if cur_prof != "gaming":
                        self._pre_game_profile = cur_prof
                        self.logger.boost(f"Otomatik Oyun Algılayıcı: {found_game} açıldı -> Oyun & Düşük Ping Profili etkinleştiriliyor!")
                        self.booster.apply_profile("gaming", settings.get("target_ssid", "GSBWIFI"))
                        self._notify("GSB APEX — Oyun Modu Aktif", f"{found_game} algılandı — Düşük Ping profili otomatik açıldı!")
                elif not found_game and self._detected_game:
                    old = self._detected_game
                    self._detected_game = ""
                    if self._pre_game_profile and self._pre_game_profile in self.booster.PROFILES:
                        self.logger.info(f"Otomatik Oyun Algılayıcı: {old} kapandı -> Önceki profile ({self._pre_game_profile}) dönülüyor.")
                        self.booster.apply_profile(self._pre_game_profile, settings.get("target_ssid", "GSBWIFI"))
                    self._pre_game_profile = ""
            except Exception:
                pass

    _AP_BACKOFF_STEPS = (30, 60, 180, 600)

    def _reset_autopilot_backoff(self) -> None:
        """Resets Auto-Pilot exponential backoff & manual-intervention pause (on manual login, account switch, or network change)."""
        self._ap_fail_streak = 0
        self._ap_backoff_until = 0.0
        self._ap_paused_reason = ""

    def _record_autopilot_outcome(self, res: dict, now_ts: float | None = None) -> None:
        """Applies exponential backoff (30s -> 60s -> 180s -> 600s) and pauses on CAPTCHA / SSL / other-device."""
        t_now = time.time() if now_ts is None else float(now_ts)
        if res.get("ok"):
            self._reset_autopilot_backoff()
            return
        if res.get("captcha_required"):
            self._ap_paused_reason = "captcha_required"
            self.logger.warn("Auto-Pilot duraklatıldı: GSB portalı CAPTCHA istedi — manuel giriş sonrası otomatik devam eder.")
            return
        if res.get("ssl_blocked"):
            self._ap_paused_reason = "ssl_blocked"
            self.logger.error("Auto-Pilot duraklatıldı: TLS/Evil Twin güvenlik uyarısı — ağ değişene veya manuel giriş yapılana kadar durduruldu.")
            return
        if res.get("other_device"):
            self._ap_paused_reason = "other_device"
            self.logger.warn("Auto-Pilot duraklatıldı: Hesapta başka cihaz aktif — manuel karar bekleniyor.")
            return
        self._ap_fail_streak += 1
        delay = self._AP_BACKOFF_STEPS[min(self._ap_fail_streak - 1, len(self._AP_BACKOFF_STEPS) - 1)]
        self._ap_backoff_until = t_now + delay
        self.logger.info(f"Auto-Pilot backoff ({self._ap_fail_streak}. başarısız deneme): {delay} sn bekleniyor.")

    def _autopilot_loop(self) -> None:
        # Initial boot sync & active RF scan now happen in parallel inside _async_boot_warmup (zero boot delay!)
        last_ap_check = time.time()
        last_wall_tick = time.time()
        self._last_portal_sync_ts = time.time()
        while not self._stop_evt.is_set():
            settings = self.storage.get_settings()
            interval = max(15, int(settings.get("auto_pilot_interval", 25)))
            woke_from_sleep = False
            for _ in range(interval):
                if self._stop_evt.is_set():
                    return
                time.sleep(1.0)
                now_wall = time.time()
                if (now_wall - last_wall_tick) > 45.0:
                    woke_from_sleep = True
                    last_wall_tick = now_wall
                    break
                last_wall_tick = now_wall

            # Never collide with an active user account switch or login!
            if self._login_lock.locked():
                continue

            if woke_from_sleep and settings.get("wake_auto_renew", True):
                self.logger.boost("Uyku/Uyanma (Wake-from-Sleep) algılandı — GSB oturumu anında doğrulanıyor...")
                time.sleep(2.0)

            try:
                iface = self.radar.get_current_interface()
                cur_net_sig = ((iface.get("ssid") or "").strip().lower(), (iface.get("bssid") or "").strip().lower())
                if cur_net_sig != self._ap_last_net_sig:
                    if self._ap_last_net_sig != ("", ""):
                        self._reset_autopilot_backoff()
                    self._ap_last_net_sig = cur_net_sig
                # Ban-safe gentle polling: while connected & online, only hit wifi.gsb.gov.tr every 180s (3 min)
                # since GSB itself updates quota every 5 minutes! Use lightweight TCP check in between.
                net_ok, ping_ms = self.portal.check_internet_connectivity()
                self.portal.last_status["internet_ok"] = net_ok
                self.portal.last_status["latency_ms"] = ping_ms
                need_portal_poll = (
                    woke_from_sleep
                    or not net_ok
                    or not self.portal.last_status.get("connected")
                    or (time.time() - self._last_portal_sync_ts) >= 180.0
                )
                if need_portal_poll:
                    status = self.portal.fetch_status(force=woke_from_sleep)
                    self._last_portal_sync_ts = time.time()
                else:
                    status = dict(self.portal.last_status)

                if status.get("connected"):
                    self._sync_active_account_cache(status)
                    if status.get("session_started_ts"):
                        self.storage.update_settings({"_last_session_ts": float(status["session_started_ts"])})
                        # Proactive 8-hour KYK session drop protection (7h 50m = 28200s)
                        elapsed_s = time.time() - float(status["session_started_ts"])
                        if settings.get("proactive_8h_renew", True) and elapsed_s >= 28200:
                            cred_8h = self.storage.get_account_credentials()
                            if cred_8h and not self._login_lock.locked():
                                self.logger.boost("8 Saatlik GSB Oturum Koruyucu: 7s 50dk doldu — kesinti olmadan proaktif yenileniyor...")
                                self.login_gsb(cred_8h["id"], force_switch=True)
                                continue

                    gq = status.get("general_quota")
                    thresh = float(settings.get("low_quota_warn_gb", 2.0))
                    if gq and gq["remaining_gb"] <= thresh and not self._low_quota_warned:
                        self._low_quota_warned = True
                        self._notify("GSB APEX — Düşük Kota Uyarısı", f"Genel kotanız {gq['remaining_gb']} GB seviyesine düştü!")
                    elif gq and gq["remaining_gb"] > thresh:
                        self._low_quota_warned = False

                    # S+ Auto-Account Quota Failover (optional, user-enabled)
                    fail_gb = float(settings.get("failover_threshold_gb", 0.25))
                    if settings.get("auto_quota_failover", False) and gq and gq["remaining_gb"] <= fail_gb:
                        pub = self.storage.list_accounts_public()
                        if not pub.get("locked") and len(pub.get("accounts", [])) >= 2:
                            cur_id = pub.get("active_id")
                            candidates = [
                                a for a in pub["accounts"]
                                if a["id"] != cur_id and (a.get("last_remaining_gb") is None or a["last_remaining_gb"] > fail_gb + 0.25)
                            ]
                            if candidates and not self._login_lock.locked():
                                candidates.sort(key=lambda a: (a.get("last_remaining_gb") if a.get("last_remaining_gb") is not None else 99.0), reverse=True)
                                best_alt = candidates[0]
                                self.logger.boost(f"Otomatik Kota Devri: Aktif kota {gq['remaining_gb']} GB -> Yedek hesaba geçiliyor ({best_alt['label']})...")
                                res_sw = self.login_gsb(best_alt["id"], force_switch=True)
                                if res_sw.get("ok"):
                                    self._notify("GSB APEX — Otomatik Kota Devri", f"Kota bittiği için {best_alt['label']} hesabına otomatik geçildi!")
                                continue

                if self._on_status_change:
                    self._on_status_change(status.get("connected", False) or status.get("internet_ok", False))

                pinned = (settings.get("pinned_bssid") or "").strip().lower()
                target_ssid = settings.get("target_ssid", "GSBWIFI")
                if pinned and iface.get("state") == "connected" and iface.get("ssid", "").lower() == target_ssid.lower():
                    if iface.get("bssid", "").lower() != pinned:
                        self.logger.boost(f"BSSID Kilidi: Sabitlenen modeme ({pinned}) geri bağlanılıyor...")
                        self.radar.connect_to_bssid(target_ssid, pinned)

                # Only run GSB auto-login when actually on GSBWIFI (don't disturb Mobile Hotspot / Home Wi-Fi!)
                on_gsb = (iface.get("ssid", "").lower() == target_ssid.lower())
                if settings.get("auto_pilot", True):
                    if settings.get("auto_switch_gsb_ssid") and not on_gsb:
                        self.logger.info(f"Auto-Pilot: {target_ssid} ağına geçiş yapılıyor...")
                        wr = self.radar.connect_and_wait_gsb(target_ssid, pinned, timeout_sec=12.0)
                        on_gsb = bool(wr.get("ok"))

                    if on_gsb and not status.get("connected") and not status.get("internet_ok"):
                        if self._ap_paused_reason:
                            pass
                        elif time.time() < self._ap_backoff_until:
                            pass
                        else:
                            cred = self.storage.get_account_credentials()
                            if cred and cred["id"] not in self._auth_failed_ids and not self._login_lock.locked():
                                self.logger.info("Auto-Pilot: GSB oturumu yenileniyor...")
                                res = self.login_gsb(cred["id"], _from_autopilot=True)
                                self._record_autopilot_outcome(res)
                                if res.get("ok"):
                                    self._notify("GSB APEX — Auto-Pilot", "GSB Wi-Fi oturumu otomatik yenilendi.")

                if settings.get("auto_best_ap", False) and on_gsb and not pinned and not self._detected_game and not self._diag_busy.is_set() and (time.time() - last_ap_check) >= 90:
                    last_ap_check = time.time()
                    min_sig = int(settings.get("auto_best_ap_min_signal", 45))
                    if iface.get("state") == "connected" and iface.get("signal", 100) < min_sig:
                        self._rf_scan_active.set()
                        try:
                            scan = self.radar.scan(active=True, target_ssid=target_ssid)
                        finally:
                            self._rf_scan_active.clear()
                        rec = scan.get("recommended")
                        cur_ap = next((a for a in scan["aps"] if a["is_connected"]), None)
                        if rec and cur_ap and rec["bssid"] != cur_ap["bssid"] and (rec["score"] - cur_ap["score"]) >= 14:
                            self.logger.boost(f"Akıllı Modem Geçişi: {rec['bssid']} (Skor {rec['score']})")
                            self.radar.connect_to_bssid(rec["ssid"], rec["bssid"])
            except Exception:
                pass

    def _sync_active_account_cache(self, status: dict) -> None:
        self.storage.save_portal_snapshot(status)
        acc = self.storage.list_accounts_public()
        aid = acc.get("active_id")
        if not aid:
            return
        gq = status.get("general_quota")
        sq = status.get("social_quota")
        self.storage.update_account_quota_cache(
            aid,
            full_name=status.get("user_name", ""),
            remaining_gb=gq["remaining_gb"] if gq else None,
            total_gb=gq["total_gb"] if gq else None,
            social_gb=sq["remaining_gb"] if sq else None,
        )

    def _compute_health_score(self, iface: dict, avg_ping, jitter: float, loss_pct: float, internet_ok: bool, sample_count: int = 0) -> int:
        if not internet_ok:
            return 15
        score = 100.0
        if iface.get("state") == "connected":
            sig = iface.get("signal", 75)
            if sig < 75:
                score -= (75 - sig) * 0.45
            if "2.4" in (iface.get("band") or ""):
                score -= 8
        if avg_ping is not None and avg_ping > 45:
            score -= min(30, (avg_ping - 45) * 0.22)
        if sample_count >= 3:
            score -= min(18, jitter * 0.55)
            score -= min(35, loss_pct * 1.4)
        return max(10, min(100, int(round(score))))

    # ================= JS API METHODS =================

    def toggle_demo_mode(self, enabled: bool | None = None) -> dict:
        """Toggles in-memory Demo / Anonymous presentation mode (never persisted as True across restarts)."""
        self._demo_mode = (not self._demo_mode) if enabled is None else bool(enabled)
        self.logger.info(f"Demo / Anonim Mod {'etkinleştirildi (yalnızca görünüm maskelenir)' if self._demo_mode else 'kapatıldı'}.")
        return {"ok": True, "demo_mode": self._demo_mode, "dashboard": self.get_dashboard_state()}

    def get_dashboard_state(self) -> dict:
        settings = self.storage.get_settings()
        settings["privacy_demo_mode"] = self._demo_mode
        accounts = self.storage.list_accounts_public()
        # Zero-lag in-memory read (<1 ms) — updated asynchronously by _stability_loop
        iface = dict(self._cached_iface)
        active_adapter = dict(self._cached_adapter)
        with self._traffic_lock:
            stab = list(self._stability_history)
            valid_pings = [x["ping"] for x in stab if x["ping"] is not None]
            avg_ping = round(statistics.median(valid_pings), 1) if valid_pings else None
            jitter = round(statistics.stdev(valid_pings), 1) if len(valid_pings) >= 3 else 0.0
            loss_pct = round(((len(stab) - len(valid_pings)) / len(stab)) * 100.0, 1) if len(stab) >= 4 else 0.0
            traffic = {
                "rx_kbps": self._rx_kbps,
                "tx_kbps": self._tx_kbps,
                "session_mb": round(self._session_bytes / (1024 * 1024), 2),
                "today_gb": self.storage.get_today_usage_gb(),
                "history": list(self._traffic_history),
                "daily_series": self.storage.get_daily_usage_series(7),
            }
            stability = {"history": stab, "avg_ping": avg_ping, "jitter": jitter, "loss_pct": loss_pct}

        internet_ok = bool(self.portal.last_status.get("internet_ok") or (avg_ping is not None))
        health = self._compute_health_score(iface, avg_ping, jitter, loss_pct, internet_ok, len(stab))
        logout_remaining_sec = max(0, int(self._logout_deadline - time.time())) if self._logout_deadline else 0

        portal_snap = dict(self.portal.last_status)
        if portal_snap.get("connected") and portal_snap.get("session_started_ts"):
            portal_snap["session_time"] = self.portal.format_elapsed_tr(int(max(0, time.time() - float(portal_snap["session_started_ts"]))))

        payload = {
            "portal": portal_snap,
            "interface": iface,
            "active_adapter": active_adapter,
            "health_score": health,
            "detected_game": self._detected_game,
            "integrity_ok": bool(self._integrity_result and self._integrity_result.get("verified") and (not self._code_scan_result or self._code_scan_result.get("clean"))),
            "integrity_fp": (self._integrity_result or {}).get("short_fingerprint", ""),
            "security_score": self._cached_sec_score,
            "traffic": traffic,
            "stability": stability,
            "speed_test": self._last_speed_test,
            "bloat_lab": self._last_bloat_lab,
            "settings": settings,
            "accounts": accounts,
            "logout_remaining_sec": logout_remaining_sec,
            "gsb_ap_count": self.radar.last_scan.get("gsb_count", 0),
            "total_ap_count": self.radar.last_scan.get("total_count", 0),
            "update": self.get_update_status(),
        }
        return pm.mask_dashboard_state(payload) if self._demo_mode else payload

    def refresh_status(self) -> dict:
        settings = self.storage.get_settings()
        active_adapter = self.booster.resolve_active_adapter(settings.get("selected_adapter", ""))
        dns_backup = None
        if settings.get("smart_portal_dns", True) and active_adapter["kind"] == "gsb_wifi" and not self.portal.resolve_portal_ip():
            cur_dns = self.dns.get_dns_status(active_adapter["name"])
            if cur_dns.get("custom_dns_enabled"):
                dns_backup = cur_dns
                self.logger.info("Akıllı Portal DNS: Geçici olarak Yurt DNS'ine dönülüyor...")
                self.dns.apply_dns("auto", adapter_name=active_adapter["name"])
                time.sleep(0.8)

        status = self.portal.fetch_status()
        if status.get("connected"):
            self._sync_active_account_cache(status)
            if status.get("session_started_ts"):
                self.storage.update_settings({"_last_session_ts": float(status["session_started_ts"])})
        else:
            self.storage.update_settings({"_last_session_ts": 0})

        if dns_backup and dns_backup.get("servers"):
            prim = dns_backup["servers"][0]
            sec = dns_backup["servers"][1] if len(dns_backup["servers"]) > 1 else ""
            self.dns.apply_dns("custom", prim, sec, adapter_name=active_adapter["name"])

        if self._on_status_change:
            self._on_status_change(status.get("connected", False) or status.get("internet_ok", False))
        return self.get_dashboard_state()

    def _ensure_gsb_wifi_and_portal_ready(self, settings: dict) -> dict:
        """
        Ensures the laptop is directly associated with GSB Wi-Fi (e.g. GSBWIFI), has a valid
        non-APIPA DHCP IP, refreshes adapter caches, and waits until wifi.gsb.gov.tr resolves &
        accepts TCP-443 (with automatic temporary Dorm DNS fallback if custom DNS blocks the portal).
        Returns {"ok": bool, "wifi_switched": bool, "dns_restore": dict|None, "adapter": dict, ...}.
        """
        target_ssid = settings.get("target_ssid", "GSBWIFI")
        pinned_bssid = settings.get("pinned_bssid", "")

        wifi_res = self.radar.connect_and_wait_gsb(target_ssid=target_ssid, pinned_bssid=pinned_bssid, timeout_sec=15.0)
        if not wifi_res.get("ok"):
            return {
                "ok": False,
                "wifi_failed": True,
                "message": wifi_res.get("message") or f"{target_ssid} Wi-Fi bağlantısı kurulamadı.",
            }

        wifi_switched = bool(wifi_res.get("wifi_switched"))
        self._cached_iface = wifi_res.get("interface") or self.radar.get_current_interface()
        active_adapter = self.booster.resolve_active_adapter(
            settings.get("selected_adapter", ""),
            force_refresh=wifi_switched,
        )
        self._cached_adapter = active_adapter

        if wifi_switched:
            self.dns.flush_dns()

        dns_restore = None
        portal_ready = bool(self.portal.resolve_portal_ip() and self.portal.probe_portal_tcp(1.8))

        # After a fresh Wi-Fi connect, KYK DNS / DHCP routing can take 1-4 seconds to settle
        if not portal_ready:
            self.dns.flush_dns()
            wait_tries = 6 if wifi_switched else 2
            for idx in range(wait_tries):
                if self.portal.resolve_portal_ip() and self.portal.probe_portal_tcp(1.8):
                    portal_ready = True
                    break
                if idx == 1 and settings.get("smart_portal_dns", True) and dns_restore is None:
                    cur_dns = self.dns.get_dns_status(active_adapter["name"])
                    if cur_dns.get("custom_dns_enabled"):
                        dns_restore = cur_dns
                        self.logger.info("Akıllı Portal DNS: Portal erişimi için geçici olarak Yurt DNS etkinleştiriliyor...")
                        self.dns.apply_dns("auto", adapter_name=active_adapter["name"])
                        self.dns.flush_dns()
                if idx in (1, 3):
                    wake = self.portal.trigger_captive_portal_wakeup()
                    if wake.get("redirect_host") and not wake.get("trusted"):
                        return {
                            "ok": False,
                            "ssl_blocked": True,
                            "dns_restore": dns_restore,
                            "adapter": active_adapter,
                            "message": f"🚨 GÜVENLİK: Ağ sahte bir adrese ({wake['redirect_host']}) yönlendiriyor! Kimlik bilginiz korunarak işlem durduruldu.",
                        }
                time.sleep(0.75)

        return {
            "ok": True,
            "wifi_switched": wifi_switched,
            "portal_ready": portal_ready,
            "dns_restore": dns_restore,
            "adapter": active_adapter,
        }

    def login_gsb(
        self,
        account_id: str | None = None,
        force_kick: bool | None = None,
        force_switch: bool = False,
        _from_autopilot: bool = False,
    ) -> dict:
        if not self._login_lock.acquire(blocking=False):
            return {"ok": False, "message": "Zaten devam eden bir doğrulama işlemi var."}
        if not _from_autopilot:
            self._reset_autopilot_backoff()
        dns_restore = None
        active_adapter = None
        try:
            lock_st = self.storage.get_vault_lock_status()
            if lock_st.get("locked"):
                return {
                    "ok": False,
                    "vault_locked": True,
                    "message": "🔒 Hesap Kasası Ana PIN ile kilitli! Giriş yapmak için önce Kasa PIN'inizi girin.",
                }
            prev_active_id = self.storage.list_accounts_public().get("active_id")
            target_id = account_id or prev_active_id
            cred = self.storage.get_account_credentials(target_id)
            if not cred:
                return {"ok": False, "message": "Kayıtlı GSB hesabı bulunamadı. Lütfen Hesap Kasası'ndan hesap ekleyin."}

            settings = self.storage.get_settings()

            # Step 0: Direct one-click GSB Wi-Fi association + DHCP + Portal readiness!
            # Users no longer need to connect to GSBWIFI from Windows tray first after boot.
            prep = self._ensure_gsb_wifi_and_portal_ready(settings)
            dns_restore = prep.get("dns_restore")
            active_adapter = prep.get("adapter")
            if not prep.get("ok"):
                return {
                    "ok": False,
                    "wifi_failed": bool(prep.get("wifi_failed")),
                    "ssl_blocked": bool(prep.get("ssl_blocked")),
                    "message": prep.get("message") or "GSB Wi-Fi ağına bağlanılamadı.",
                    "dashboard": self.get_dashboard_state(),
                    "accounts": self.storage.list_accounts_public(),
                }

            wifi_switched = bool(prep.get("wifi_switched"))
            # Force full logout + fresh login whenever explicitly switching accounts or re-connecting a chosen card
            is_different_account = bool(account_id and prev_active_id and account_id != prev_active_id)
            need_reauth = bool(
                force_switch
                or is_different_account
                or (account_id and self.portal.last_status.get("connected") and not wifi_switched)
            )
            prev_user_name = (self.portal.last_status.get("user_name") or "") if is_different_account else ""

            policy = settings.get("other_device_policy", "ask")
            kick = force_kick if force_kick is not None else (policy == "kick")
            res = self.portal.login(
                tc=cred["tc"],
                password=cred["password"],
                retries=max(int(settings.get("aggressive_retries", 6)), 8 if wifi_switched else 6),
                peak_hour_mode=bool(settings.get("peak_hour_mode", True)),
                kick_other_device=kick,
                force_reauth=need_reauth,
                prev_user=prev_user_name,
            )

            if res.get("ok"):
                self._auth_failed_ids.discard(cred["id"])
                self._last_portal_sync_ts = time.time()
                # Only switch active_id & write quota cache AFTER the new account is actually authenticated!
                self.storage.set_active_account(cred["id"])
                if not res.get("already_connected") or cred["id"] == prev_active_id:
                    self._sync_active_account_cache(res["status"])
                if res["status"].get("session_started_ts"):
                    self.storage.update_settings({"_last_session_ts": float(res["status"]["session_started_ts"])})
                if self._on_status_change:
                    self._on_status_change(True)
                res["switched_account"] = cred["label"]
                res["wifi_switched"] = wifi_switched
            elif res.get("auth_failed"):
                self._auth_failed_ids.add(cred["id"])

            res["dashboard"] = self.get_dashboard_state()
            res["accounts"] = self.storage.list_accounts_public()
            return res
        finally:
            if dns_restore and dns_restore.get("servers") and active_adapter:
                try:
                    prim = dns_restore["servers"][0]
                    sec = dns_restore["servers"][1] if len(dns_restore["servers"]) > 1 else ""
                    self.dns.apply_dns("custom", prim, sec, adapter_name=active_adapter["name"])
                except Exception:
                    pass
            try:
                if "cred" in locals() and isinstance(cred, dict):
                    cred["tc"] = ""
                    cred["password"] = ""
            except Exception:
                pass
            self._login_lock.release()

    def smart_rescue_and_login(self, force_kick: bool | None = None) -> dict:
        """
        5-Step Dorm Captive-Portal Rescue & Peak-Hour Turbo Authenticator:
        Designed for when browsers fail to redirect to wifi.gsb.gov.tr or dorm Wi-Fi is congested.
        1) Ensures connection to target GSB SSID + valid DHCP IP (no need to touch Windows Wi-Fi!)
        2) Flushes stale DNS cache & renews broken APIPA (169.254.x.x) DHCP lease if detected
        3) Temporarily switches custom DNS -> Dorm DHCP DNS if portal is unreachable
        4) Wakes captive portal (HTTP 204 probe) & runs Turbo Peak-Hour direct authentication (up to 10 retries)
        5) Restores user's custom DNS after official authentication succeeds
        """
        if not self._login_lock.acquire(blocking=False):
            return {"ok": False, "message": "Zaten devam eden bir doğrulama işlemi var."}
        self._reset_autopilot_backoff()
        dns_restore = None
        active_adapter = None
        try:
            lock_st = self.storage.get_vault_lock_status()
            if lock_st.get("locked"):
                return {
                    "ok": False,
                    "vault_locked": True,
                    "message": "🔒 Hesap Kasası Ana PIN ile kilitli! Kurtarma ve giriş için önce Kasa PIN'inizi girin.",
                }
            cred = self.storage.get_account_credentials()
            if not cred:
                return {"ok": False, "message": "Kayıtlı GSB hesabı bulunamadı. Lütfen Hesap Kasası'ndan hesap ekleyin."}

            settings = self.storage.get_settings()
            target_ssid = settings.get("target_ssid", "GSBWIFI")
            steps_done: list[str] = []

            # Step 1: Ensure Wi-Fi is connected to target GSB SSID + DHCP IP ready
            self.logger.boost(f"Kurtarma 1/5: {target_ssid} Wi-Fi & DHCP IP bağlantısı doğrulanıyor...")
            wifi_res = self.radar.connect_and_wait_gsb(
                target_ssid=target_ssid,
                pinned_bssid=settings.get("pinned_bssid", ""),
                timeout_sec=16.0,
            )
            if wifi_res.get("ok"):
                self._cached_iface = wifi_res.get("interface") or self.radar.get_current_interface()
                steps_done.append(f"{target_ssid} bağlantısı hazır ({wifi_res.get('ip') or 'IP OK'})")
            else:
                self.logger.warn(wifi_res.get("message") or f"{target_ssid} bağlantısı zayıf, kurtarma devam ediyor...")

            # Step 2: Flush stale DNS & renew broken APIPA (169.254.*) IP if needed
            self.logger.boost("Kurtarma 2/5: Bayat DNS önbelleği temizleniyor ve IP kontrol ediliyor...")
            self.dns.flush_dns()
            steps_done.append("DNS önbelleği temizlendi")
            try:
                has_apipa = False
                for aname, addrs in psutil.net_if_addrs().items():
                    if any(w in aname.lower() for w in ("wi-fi", "wlan", "kablosuz")):
                        for a in addrs:
                            if a.family == socket.AF_INET and str(a.address).startswith("169.254."):
                                has_apipa = True
                if has_apipa:
                    self.logger.warn("Bozuk DHCP IP (169.254.x.x) tespit edildi — IP yenileniyor...")
                    self.booster.flush_and_renew_network()
                    steps_done.append("Bozuk DHCP IP yenilendi")
                    time.sleep(1.5)
            except Exception:
                pass

            # Step 3: Smart temporary Dorm DNS fallback if portal unreachable
            active_adapter = self.booster.resolve_active_adapter(settings.get("selected_adapter", ""), force_refresh=True)
            self._cached_adapter = active_adapter
            if not (self.portal.resolve_portal_ip() and self.portal.probe_portal_tcp(1.8)):
                cur_dns = self.dns.get_dns_status(active_adapter["name"])
                if cur_dns.get("custom_dns_enabled"):
                    dns_restore = cur_dns
                    self.logger.boost("Kurtarma 3/5: Özel DNS geçici olarak Yurt DNS'ine alınıyor...")
                    self.dns.apply_dns("auto", adapter_name=active_adapter["name"])
                    self.dns.flush_dns()
                    steps_done.append("Geçici Yurt DNS aktif edildi")
                    time.sleep(1.0)

            # Step 4: Wake up captive portal & execute Turbo Peak-Hour direct auth
            self.logger.boost("Kurtarma 4/5: Captive portal uyandırılıyor ve Yoğun Saat Turbo girişi başlatılıyor...")
            wake = self.portal.trigger_captive_portal_wakeup()
            if wake.get("redirect_host") and not wake.get("trusted"):
                self.logger.error(f"GÜVENLİK UYARISI: Captive portal güvenilmeyen adrese yönlendirdi ({wake['redirect_host']}) — şifre GÖNDERİLMEDİ!")
                return {
                    "ok": False,
                    "ssl_blocked": True,
                    "message": f"🚨 GÜVENLİK: Ağ sahte bir adrese ({wake['redirect_host']}) yönlendiriyor! Kimlik bilginiz korunarak işlem durduruldu.",
                    "dashboard": self.get_dashboard_state(),
                }
            steps_done.append("Captive portal uyandırıldı")

            policy = settings.get("other_device_policy", "ask")
            kick = force_kick if force_kick is not None else (policy == "kick")
            turbo_retries = max(10, int(settings.get("aggressive_retries", 6)))
            res = self.portal.login(
                tc=cred["tc"],
                password=cred["password"],
                retries=turbo_retries,
                peak_hour_mode=True,
                kick_other_device=kick,
                force_reauth=False,
            )

            # Step 5: Sync & restore user's custom DNS
            if res.get("ok"):
                self._sync_active_account_cache(res["status"])
                if res["status"].get("session_started_ts"):
                    self.storage.update_settings({"_last_session_ts": float(res["status"]["session_started_ts"])})
                if self._on_status_change:
                    self._on_status_change(True)
                steps_done.append("Resmi GSB oturumu doğrulandı")

            if dns_restore and dns_restore.get("servers"):
                steps_done.append("Özel DNS geri yüklendi")

            res["steps"] = steps_done
            res["dashboard"] = self.get_dashboard_state()
            res["accounts"] = self.storage.list_accounts_public()
            return res
        finally:
            if dns_restore and dns_restore.get("servers") and active_adapter:
                try:
                    prim = dns_restore["servers"][0]
                    sec = dns_restore["servers"][1] if len(dns_restore["servers"]) > 1 else ""
                    self.dns.apply_dns("custom", prim, sec, adapter_name=active_adapter["name"])
                except Exception:
                    pass
            try:
                if "cred" in locals() and isinstance(cred, dict):
                    cred["tc"] = ""
                    cred["password"] = ""
            except Exception:
                pass
            self._login_lock.release()

    def get_gsb_last_actions(self) -> dict:
        """Returns official GSB Wi-Fi 'Son İşlemler / Oturum Geçmişi' table for the active session."""
        res = self.portal.fetch_last_actions()
        return pm.mask_last_actions(res) if self._demo_mode else res

    def logout_gsb(self) -> dict:
        res = self.portal.logout()
        if res.get("verified_logged_out"):
            self.storage.update_settings({"_last_session_ts": 0})
            if self._on_status_change:
                self._on_status_change(False)
        res["dashboard"] = self.get_dashboard_state()
        return res

    def set_auto_logout_timer(self, minutes: int) -> dict:
        mins = max(0, int(minutes))
        self.storage.update_settings({"auto_logout_minutes": mins})
        if mins > 0:
            self._logout_deadline = time.time() + (mins * 60)
            self.logger.info(f"Otomatik çıkış zamanlayıcısı ayarlandı: {mins} dakika.")
        else:
            self._logout_deadline = None
            self.logger.info("Otomatik çıkış zamanlayıcısı kapatıldı.")
        return {"ok": True, "minutes": mins, "logout_remaining_sec": mins * 60}

    def _resolve_user_main_browser(self) -> str | None:
        """
        Intelligently detects the user's real main browser executable on ANY Windows PC:
        1) Reads Windows HKCU HTTPS UserChoice default browser.
        2) If UserChoice is still factory-default Edge, checks if the user is actively using
           another main browser (Opera / Opera GX, Chrome, Brave, Firefox, Vivaldi, Zen).
        Always opens in the user's NORMAL main browser window (no separate private/incognito window).
        """
        import shlex

        default_exe = None
        default_is_edge = False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            ) as k:
                prog_id, _ = winreg.QueryValueEx(k, "ProgId")
            default_is_edge = "edge" in str(prog_id).lower()
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, rf"{prog_id}\shell\open\command") as k2:
                cmd_raw, _ = winreg.QueryValueEx(k2, None)
            tokens = shlex.split(str(cmd_raw), posix=False)
            if tokens:
                cand = tokens[0].strip('"')
                if Path(cand).exists():
                    default_exe = cand
        except Exception:
            pass

        if default_exe and not default_is_edge:
            return default_exe

        active_browsers = ("opera.exe", "chrome.exe", "brave.exe", "firefox.exe", "vivaldi.exe", "zen.exe", "arc.exe")
        try:
            for proc in psutil.process_iter(["name", "exe"]):
                nm = (proc.info.get("name") or "").lower()
                exe = proc.info.get("exe") or ""
                if nm in active_browsers and exe and Path(exe).exists():
                    return exe
        except Exception:
            pass

        return default_exe

    def open_portal_browser(self) -> dict:
        """
        Opens official https://wifi.gsb.gov.tr/index.html inside a dedicated, clean zero-cookie
        GSB APEX embedded portal window (PyWebView private_mode=True).
        Why: External browsers (Opera GX/Chrome/Edge) retain the old account's JSESSIONID cookie
        for 30 minutes even after switching accounts, causing GSB's Tomcat server to display the
        previous user's name in a normal browser tab. Opening the official portal inside our clean
        embedded window guarantees 100% live, accurate IP-level identity & quota every single time
        without launching Edge or any separate private browser window!
        """
        url = f"https://wifi.gsb.gov.tr/index.html?t={int(time.time())}"
        try:
            import webview
            # Close previous portal preview window if still open so it always reloads fresh!
            prev_win = getattr(self, "_portal_win", None)
            if prev_win is not None:
                try:
                    prev_win.destroy()
                except Exception:
                    pass
                self._portal_win = None
            self._portal_win = webview.create_window(
                title="Resmi GSB Wi-Fi Portalı (Canlı & Temiz Oturum)",
                url=url,
                width=980,
                height=720,
                min_size=(760, 560),
                background_color="#ffffff",
            )
            return {"ok": True, "embedded": True}
        except Exception:
            exe = self._resolve_user_main_browser()
            if exe:
                try:
                    import subprocess
                    subprocess.Popen([exe, url])
                    return {"ok": True, "browser": Path(exe).name}
                except Exception:
                    pass
            webbrowser.open(url)
            return {"ok": True, "browser": "default"}

    # --- Modem & Radar + BSSID Pin Lock ---
    def scan_wifi(self, active: bool = False, deep: bool = False, auto_trigger: bool = False) -> dict:
        target = self.storage.get_settings().get("target_ssid", "GSBWIFI")
        do_active = bool(active)
        do_deep = bool(deep)
        # Never fire off-channel WlanScan automatically while gaming or running Bufferbloat/Speed diagnostics!
        if auto_trigger and (self._detected_game or self._diag_busy.is_set()):
            do_active = False
            do_deep = False
        if do_active or do_deep:
            self._rf_scan_active.set()
        try:
            res = self.radar.scan(active=do_active, target_ssid=target, deep=do_deep)
        finally:
            if do_active or do_deep:
                self._rf_scan_active.clear()
        res["pinned_bssid"] = self.storage.get_settings().get("pinned_bssid", "")
        return pm.mask_radar_scan(res) if self._demo_mode else res

    def connect_bssid(self, ssid: str, bssid: str) -> dict:
        res = self.radar.connect_to_bssid(ssid, bssid)
        res["scan"] = self.scan_wifi(active=False)
        return res

    def connect_best_modem(self) -> dict:
        target = self.storage.get_settings().get("target_ssid", "GSBWIFI")
        self._rf_scan_active.set()
        try:
            scan = self.radar.scan(active=True, target_ssid=target)
        finally:
            self._rf_scan_active.clear()
        rec = scan.get("recommended")
        if not rec:
            return {"ok": False, "message": "Çevrede uygun modem bulunamadı.", "scan": scan}
        res = self.radar.connect_to_bssid(rec["ssid"], rec["bssid"])
        res["recommended"] = rec
        res["scan"] = self.scan_wifi(active=False)
        return res

    def toggle_pin_bssid(self, bssid: str) -> dict:
        b = (bssid or "").strip().lower()
        cur = (self.storage.get_settings().get("pinned_bssid") or "").strip().lower()
        new_pin = "" if (cur == b or not b) else b
        self.storage.update_settings({"pinned_bssid": new_pin})
        if new_pin:
            self.logger.boost(f"BSSID Kilidi Aktif: {new_pin} sabitlendi.")
        else:
            self.logger.info("BSSID sabitleme kilidi kaldırıldı.")
        return {"ok": True, "pinned_bssid": new_pin, "scan": self.scan_wifi(active=False)}

    # --- Universal Network Booster ---
    def select_adapter(self, adapter_name: str) -> dict:
        self.storage.update_settings({"selected_adapter": adapter_name or ""})
        self.logger.info(f"Hedef ağ bağdaştırıcısı seçildi: {adapter_name or 'Otomatik'}")
        return self.get_booster_state()

    def get_booster_state(self, force: bool = False) -> dict:
        if not force and self._cached_booster is not None:
            # Return instant cached state (<1ms) and refresh silently in background!
            def _bg_refresh():
                s = self.storage.get_settings()
                self._cached_booster = {
                    "state": self.booster.get_current_state(s.get("target_ssid", "GSBWIFI"), s.get("selected_adapter", "")),
                    "profiles": self.booster.PROFILES,
                    "active_apps": self.booster.get_active_network_apps(),
                }
            threading.Thread(target=_bg_refresh, daemon=True).start()
            return pm.mask_booster_state(self._cached_booster) if self._demo_mode else self._cached_booster
        settings = self.storage.get_settings()
        target = settings.get("target_ssid", "GSBWIFI")
        sel_ad = settings.get("selected_adapter", "")
        res = {
            "state": self.booster.get_current_state(target, sel_ad),
            "profiles": self.booster.PROFILES,
            "active_apps": self.booster.get_active_network_apps(),
        }
        self._cached_booster = res
        return pm.mask_booster_state(res) if self._demo_mode else res

    def apply_boost_profile(self, profile_key: str) -> dict:
        settings = self.storage.get_settings()
        res = self.booster.apply_profile(profile_key, settings.get("target_ssid", "GSBWIFI"), settings.get("selected_adapter", ""))
        if res.get("ok") and res.get("state"):
            self._cached_booster = {"state": res["state"], "profiles": self.booster.PROFILES, "active_apps": self.booster.get_active_network_apps()}
        return res

    def toggle_boost_setting(self, key: str, value) -> dict:
        settings = self.storage.get_settings()
        target = settings.get("target_ssid", "GSBWIFI")
        sel_ad = settings.get("selected_adapter", "")
        if key == "nagle_disabled":
            res = self.booster.set_nagle(bool(value), sel_ad)
        elif key == "throttling_disabled":
            res = self.booster.set_throttling(bool(value))
        elif key == "wifi_power_max":
            res = self.booster.set_wifi_power_max(bool(value))
        elif key == "metered_active_wifi":
            res = self.booster.set_metered_wifi(bool(value))
        elif key == "dosvc_paused":
            res = self.booster.set_dosvc_paused(bool(value))
        elif key == "congestion_provider":
            res = self.booster.set_congestion_provider(str(value))
        elif key in ("autotuninglevel", "rss", "ecncapability", "fastopen", "hystart", "prr"):
            res = self.booster.set_tcp_param(key, str(value))
        elif key in ("RoamingPreferredBandType", "RoamAggressiveness", "ThroughputBoosterEnabled", "MIMOPowerSaveMode", "*PacketCoalescing", "uAPSDSupport", "IbssTxPower"):
            res = self.booster.set_adapter_prop(key, str(value), sel_ad)
        else:
            res = {"ok": False, "message": f"Bilinmeyen ayar: {key}"}
        res["state"] = self.booster.get_current_state(target, sel_ad)
        return res

    def find_optimal_mtu(self) -> dict:
        return self.booster.find_optimal_mtu()

    def apply_mtu(self, mtu: int) -> dict:
        settings = self.storage.get_settings()
        sel_ad = settings.get("selected_adapter", "")
        res = self.booster.apply_mtu(mtu, sel_ad)
        res["state"] = self.booster.get_current_state(settings.get("target_ssid", "GSBWIFI"), sel_ad)
        return res

    def flush_network(self) -> dict:
        return self.booster.flush_and_renew_network()

    def get_active_network_apps(self) -> list[dict]:
        return self.booster.get_active_network_apps()

    def stop_quota_hog(self, process_name: str) -> dict:
        res = self.booster.stop_quota_hog_app(process_name)
        res["active_apps"] = self.booster.get_active_network_apps()
        return res

    # --- DNS, Gateway Split & Full-Duplex Bufferbloat Lab ---
    def get_dns_state(self) -> dict:
        active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
        st = self.dns.get_dns_status(active_ad["name"])
        st["adapter_label"] = active_ad["label"]
        return pm.mask_dns_state(st) if self._demo_mode else st

    def apply_dns(self, preset_id: str, primary: str = "", secondary: str = "") -> dict:
        active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
        return self.dns.apply_dns(preset_id, primary, secondary, adapter_name=active_ad["name"])

    def flush_dns(self) -> dict:
        return self.dns.flush_dns()

    def benchmark_dns(self) -> list[dict]:
        active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
        return self.dns.benchmark_dns(active_ad["name"])

    def apply_fastest_dns(self) -> dict:
        active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
        results = self.dns.benchmark_dns(active_ad["name"])
        best = next((r for r in results if r.get("fastest")), None)
        if not best:
            return {"ok": False, "message": "Hiçbir DNS sunucusu yanıt vermedi.", "results": results}
        applied = self.dns.apply_dns(best["id"], adapter_name=active_ad["name"])
        applied["fastest"] = best
        applied["results"] = results
        return applied

    def run_ping_diagnostics(self) -> list[dict]:
        return self.dns.run_ping_diagnostics()

    def run_gateway_check(self) -> dict:
        active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
        return self.dns.ping_gateway_vs_internet(active_ad.get("gateway", ""))

    def run_speed_test(self) -> dict:
        self._diag_busy.set()
        try:
            res = self.dns.run_speed_test()
            if res.get("ok"):
                self._last_speed_test = res
            return res
        finally:
            self._diag_busy.clear()

    def run_gaming_bufferbloat(self) -> dict:
        self._diag_busy.set()
        try:
            active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
            res = self.dns.run_gaming_bufferbloat_test(gateway_ip=active_ad.get("gateway", ""))
            if res.get("ok"):
                prof = self.storage.get_settings().get("active_boost_profile", "balanced")
                try:
                    res["history"] = self.storage.record_test_result("gaming", {
                        "profile": prof, "grade": res["grade"], "score": res["score"],
                        "bloat_ms": res["ul_bloat_ms"], "idle_ms": res["idle_ms"], "mbps": res["upload_mbps"],
                    })
                except Exception as he:
                    self.logger.warn(f"Oyun test geçmişi kaydedilemedi ({type(he).__name__}).")
            return res
        finally:
            self._diag_busy.clear()

    def run_cinema_bufferbloat(self) -> dict:
        self._diag_busy.set()
        try:
            active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
            res = self.dns.run_cinema_bufferbloat_test(gateway_ip=active_ad.get("gateway", ""))
            if res.get("ok"):
                prof = self.storage.get_settings().get("active_boost_profile", "balanced")
                try:
                    res["history"] = self.storage.record_test_result("cinema", {
                        "profile": prof, "grade": res["grade"], "quality": res["max_video_quality"],
                        "bloat_ms": res["dl_bloat_ms"], "idle_ms": res["idle_ms"], "mbps": res["download_mbps"],
                    })
                except Exception as he:
                    self.logger.warn(f"Film test geçmişi kaydedilemedi ({type(he).__name__}).")
            return res
        finally:
            self._diag_busy.clear()

    def get_lab_history(self, kind: str) -> list[dict]:
        return self.storage.get_test_history(kind)

    def get_diagnostic_report_text(self) -> dict:
        """Generates a clean, zero-PII diagnostic summary for troubleshooting or GitHub issue reports."""
        dash = self.get_dashboard_state()
        sec = self.get_security_report()
        iface = dash["interface"]
        ad = dash["active_adapter"]
        st = dash["stability"]
        ad_kind = ad.get("kind") or ""
        safe_conn_label = (
            "GSB Wi-Fi" if ad_kind == "gsb_wifi"
            else "Mobil Hotspot (Gizli)" if ad_kind in ("mobile_hotspot", "mobile_usb")
            else "4.5G/5G Modem (Gizli)" if ad_kind == "lte_router"
            else "Wi-Fi (Kişisel Ağ)" if ad_kind == "home_wifi"
            else ad.get("label") or "Ethernet"
        )
        raw_gw = str(ad.get("gateway") or "")
        safe_gw = "<YEREL-GATEWAY>" if raw_gw else "--"
        lines = [
            "=== GSB APEX v10.0.10 — MASKELİ TANILAMA RAPORU ===",
            f"Tarih           : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Aktif Bağlantı  : {safe_conn_label} | Gateway: {safe_gw}",
            f"Wi-Fi Sinyal    : %{iface.get('signal', 0)} ({iface.get('rssi', -100)} dBm) | {iface.get('band')} Ch {iface.get('channel')} | {iface.get('radio')}",
            f"Aktif Profil    : {dash['settings'].get('active_boost_profile')}",
            f"Ağ Sağlığı      : {dash['health_score']}/100 | Ort. Ping: {st.get('avg_ping')} ms (±{st.get('jitter')} ms) | Kayıp: %{st.get('loss_pct')}",
            f"Güvenlik Skoru  : {sec['overall_score']}/100 | SHA-256: {sec['integrity']['verified']} ({sec['integrity']['short_fingerprint']}) | AST: {sec['code_scan']['clean']} | Dropper: {sec['dropper_scan']['clean']} | ARP: {sec['arp_audit']['clean']} | Firewall: {sec['fw_audit']['ok']}",
            "Not: Bu raporda T.C. Kimlik No, şifre, ad-soyad, kişisel SSID, BSSID veya yerel IP yer almaz.",
        ]
        return {"ok": True, "text": "\n".join(lines)}

    def run_bufferbloat_lab(self, focus: str = "both") -> dict:
        self._diag_busy.set()
        try:
            active_ad = self.booster.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))
            res = self.dns.run_full_bufferbloat_lab(focus=focus, gateway_ip=active_ad.get("gateway", ""))
            if res.get("ok"):
                self._last_bloat_lab = res
            return res
        finally:
            self._diag_busy.clear()

    # --- Security, Integrity & Privacy Transparency ---
    def get_security_report(self) -> dict:
        gw = self._cached_adapter.get("gateway", "")
        rep = self.security.get_full_security_report(gateway_ip=gw)
        self._integrity_result = rep["integrity"]
        self._code_scan_result = rep["code_scan"]
        self._cached_sec_score = rep["overall_score"]
        return pm.mask_security_report(rep) if self._demo_mode else rep

    def open_data_folder(self) -> dict:
        try:
            os.startfile(str(self.storage.data_dir))
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def wipe_all_local_data(self) -> dict:
        try:
            for fname in ("vault.dpapi.json", "vault.dpapi.json.bak", "traffic_stats.json", "settings.json"):
                p = self.storage.data_dir / fname
                if p.exists():
                    p.unlink()
            self.storage = VaultStorage(self.storage.data_dir)
            self.logger.warn("Tüm yerel GSB APEX verileri ve şifreli hesap kasası kalıcı olarak silindi.")
            return {"ok": True, "dashboard": self.get_dashboard_state()}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    # --- Accounts Vault + Master PIN Fortress Lock ---
    def list_accounts(self) -> dict:
        pub = self.storage.list_accounts_public()
        return pm.mask_accounts_public(pub) if self._demo_mode else pub

    def set_vault_pin(self, new_pin: str, current_pin: str = "") -> dict:
        try:
            res = self.storage.set_master_pin(new_pin, current_pin)
            self.logger.success("Kasa Ana Şifresi (AES-256-GCM + scrypt 32MB) etkinleştirildi!")
            return {"ok": True, **res, **self.storage.list_accounts_public()}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def unlock_vault(self, pin: str) -> dict:
        res = self.storage.unlock_vault(pin)
        if res.get("ok"):
            self.logger.success("Hesap Kasası Ana PIN ile açıldı.")
            res.update(self.storage.list_accounts_public())
        return res

    def lock_vault(self) -> dict:
        res = self.storage.lock_vault()
        self.logger.clear_secrets()
        self.logger.info("Hesap Kasası kilitlendi (anahtar bellekten silindi).")
        return {"ok": True, **res, **self.storage.list_accounts_public()}

    def remove_vault_pin(self, current_pin: str) -> dict:
        res = self.storage.remove_master_pin(current_pin)
        if res.get("ok"):
            self.logger.info("Kasa Ana PIN kilidi kaldırıldı (Donanım Entropili DPAPI V2 aktif kalır).")
            res.update(self.storage.list_accounts_public())
        return res

    def reset_empty_vault_pin(self) -> dict:
        res = self.storage.reset_empty_vault_pin()
        if res.get("ok"):
            self.logger.info("Boş kasa PIN kilidi sıfırlandı.")
            res.update(self.storage.list_accounts_public())
        return res

    def save_account(self, label: str, tc: str, password: str, account_id: str = "", set_active: bool = False) -> dict:
        try:
            res = self.storage.upsert_account(label, tc, password, account_id or None, bool(set_active))
            self._auth_failed_ids.clear()  # Re-enable Auto-Pilot once user updates credentials
            self._reset_autopilot_backoff()
            self.security.harden_vault_permissions()
            self.logger.success(f"Hesap kaydedildi (DPAPI + NTFS korumalı): {label}")
            return {"ok": True, **res}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def delete_account(self, account_id: str) -> dict:
        try:
            res = self.storage.delete_account(account_id)
            self.logger.info("Kayıtlı hesap silindi.")
            return {"ok": True, **res}
        except Exception as e:
            return {"ok": False, "message": str(e), **self.storage.list_accounts_public()}

    def switch_and_connect(self, account_id: str) -> dict:
        return self.login_gsb(account_id=account_id, force_switch=True)

    def export_vault_backup_dialog(self, passphrase: str) -> dict:
        if not self._window:
            return {"ok": False, "message": "Pencere hazır değil."}
        try:
            import webview
            default_name = f"GSB_APEX_Vault_{datetime.now().strftime('%Y%m%d')}.gsbvault"
            res_path = self._window.create_file_dialog(
                webview.SAVE_DIALOG,
                save_filename=default_name,
                file_types=("GSB Şifreli Kasa Yedeği (*.gsbvault)", "Tüm Dosyalar (*.*)"),
            )
            if not res_path:
                return {"ok": False, "cancelled": True}
            path = res_path[0] if isinstance(res_path, (list, tuple)) else str(res_path)
            r = self.storage.export_encrypted_backup(path, passphrase)
            self.logger.success(f"Şifreli kasa yedeği (.gsbvault) oluşturuldu ({r['count']} hesap).")
            return r
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def import_vault_backup_dialog(self, passphrase: str) -> dict:
        if not self._window:
            return {"ok": False, "message": "Pencere hazır değil."}
        try:
            import webview
            files = self._window.create_file_dialog(
                webview.OPEN_DIALOG,
                allow_multiple=False,
                file_types=("GSB Şifreli Kasa Yedeği (*.gsbvault)", "Tüm Dosyalar (*.*)"),
            )
            if not files:
                return {"ok": False, "cancelled": True}
            path = files[0] if isinstance(files, (list, tuple)) else str(files)
            r = self.storage.import_encrypted_backup(path, passphrase)
            self.security.harden_vault_permissions()
            self.logger.success(f"Şifreli kasa yedeği içe aktarıldı ({r['imported']} hesap).")
            return r
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def import_config_ini_dialog(self) -> dict:
        if not self._window:
            return {"ok": False, "message": "Pencere hazır değil."}
        try:
            import webview
            files = self._window.create_file_dialog(
                webview.OPEN_DIALOG,
                allow_multiple=False,
                file_types=("INI Dosyaları (*.ini)", "Tüm Dosyalar (*.*)"),
            )
            if not files:
                return {"ok": False, "cancelled": True}
            path = files[0] if isinstance(files, (list, tuple)) else str(files)
            res = self.storage.import_config_ini(path)
            self.security.harden_vault_permissions()
            self.logger.success(f"config.ini içe aktarıldı ({res['imported']} hesap, DPAPI ile şifrelendi).")
            return {"ok": True, **res}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    # --- Settings ---
    def get_settings(self) -> dict:
        return self.storage.get_settings()

    def update_settings(self, patch: dict) -> dict:
        if "start_with_windows" in patch:
            self._set_windows_startup(bool(patch["start_with_windows"]))
        # Never persist privacy_demo_mode=True to disk so app always restarts cleanly with Demo OFF
        clean_patch = dict(patch)
        if "privacy_demo_mode" in clean_patch:
            self._demo_mode = bool(clean_patch["privacy_demo_mode"])
            clean_patch["privacy_demo_mode"] = False
        updated = self.storage.update_settings(clean_patch)
        updated["privacy_demo_mode"] = self._demo_mode
        return {"ok": True, "settings": updated}

    def _set_windows_startup(self, enable: bool) -> None:
        run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        if getattr(sys, "frozen", False):
            cmd = f'"{sys.executable}" --minimized'
        else:
            pyw = Path(sys.executable).with_name("pythonw.exe")
            exe = str(pyw if pyw.exists() else Path(sys.executable))
            cmd = f'"{exe}" "{self.app_dir / "launch.py"}" --minimized'
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as k:
                if enable:
                    winreg.SetValueEx(k, "GSB_APEX", 0, winreg.REG_SZ, cmd)
                    self.logger.info("Windows başlangıcına eklendi.")
                else:
                    try:
                        winreg.DeleteValue(k, "GSB_APEX")
                        self.logger.info("Windows başlangıcından kaldırıldı.")
                    except FileNotFoundError:
                        pass
        except Exception as e:
            self.logger.warn(f"Başlangıç ayarı güncellenemedi: {e}")

    # --- Self-Updater (Python-free GitHub Releases) ---
    def get_update_status(self) -> dict:
        st = dict(self.updater.last_check) if self.updater.last_check else {
            "ok": False,
            "update_available": False,
            "current_version": self.updater.current_version,
            "latest_version": self.updater.current_version,
            "size_mb": 0.0,
            "notes": "",
            "release_url": RELEASES_PAGE_URL,
            "can_auto_swap": bool(getattr(sys, "frozen", False)),
        }
        st["dismissed"] = self._update_dismissed
        st["progress"] = self.updater.get_progress()
        return st

    def get_update_progress(self) -> dict:
        return self.updater.get_progress()

    def check_updates_now(self) -> dict:
        self._update_dismissed = False
        res = self.updater.check_for_updates(timeout=5.0)
        res = dict(res)
        res["dismissed"] = False
        return res

    def dismiss_update_banner(self) -> dict:
        self._update_dismissed = True
        return {"ok": True}

    def open_release_page(self) -> dict:
        url = (self.updater.last_check or {}).get("release_url") or RELEASES_PAGE_URL
        if not is_allowed_update_url(url):
            url = RELEASES_PAGE_URL
        try:
            webbrowser.open(url)
            return {"ok": True, "url": url}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def apply_app_update(self) -> dict:
        return self.updater.apply_update(on_ready_to_exit=self._on_request_exit)

    def open_windows_location_settings(self) -> dict:
        """Opens Windows Privacy -> Location settings so Win11 24H2+ users can enable Wi-Fi scanning in 1 click."""
        try:
            os.startfile("ms-settings:privacy-location")
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    # --- Logs ---
    def get_logs(self, after_id: int = 0) -> list[dict]:
        return self.logger.get_logs(after_id=int(after_id))

    def clear_logs(self) -> dict:
        self.logger.clear()
        self.logger.info("Günlük temizlendi.")
        return {"ok": True}

    @staticmethod
    def _resolve_desktop_dir(fallback_dir: Path | None = None) -> Path:
        """Resolves the real Windows Desktop folder (supports OneDrive Desktop/Masaüstü redirection)."""
        # 1. Windows Known Folder API (FOLDERID_Desktop)
        try:
            import ctypes
            import uuid

            class _GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", ctypes.c_ulong),
                    ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

            u = uuid.UUID("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}")
            g = _GUID(u.fields[0], u.fields[1], u.fields[2], (ctypes.c_ubyte * 8)(*u.bytes[8:]))
            p_out = ctypes.c_wchar_p()
            hr = ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(p_out))
            try:
                if hr == 0 and p_out.value:
                    cand = Path(p_out.value)
                    if cand.exists() and cand.is_dir():
                        return cand
            finally:
                if p_out:
                    ctypes.windll.ole32.CoTaskMemFree(p_out)
        except Exception:
            pass
        # 2. Windows Registry User Shell Folders (expands %OneDrive% / %USERPROFILE%)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", 0, winreg.KEY_READ) as k:
                raw_val, _ = winreg.QueryValueEx(k, "Desktop")
                cand = Path(os.path.expandvars(str(raw_val)))
                if cand.exists() and cand.is_dir():
                    return cand
        except Exception:
            pass
        # 3. Direct OneDrive / standard Desktop fallbacks
        home = Path(os.path.expanduser("~"))
        onedrive = os.environ.get("OneDrive") or os.environ.get("OneDriveConsumer") or ""
        candidates = []
        if onedrive:
            candidates.extend([Path(onedrive) / "Desktop", Path(onedrive) / "Masaüstü"])
        candidates.extend([home / "OneDrive" / "Desktop", home / "OneDrive" / "Masaüstü", home / "Desktop", home / "Masaüstü"])
        for cand in candidates:
            if cand.exists() and cand.is_dir():
                return cand
        return fallback_dir if fallback_dir is not None else home

    def export_logs(self) -> dict:
        fname = f"GSB_APEX_Log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        out_dir = self._resolve_desktop_dir(fallback_dir=self.storage.data_dir)
        out_path = out_dir / fname
        saved = self.logger.save_to_file(out_path)
        self.logger.success(f"Günlük dışa aktarıldı: {saved}")
        return {"ok": True, "path": saved}
