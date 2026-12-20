import re
import sys
import tempfile
import unittest
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from backend.gsb_portal import GsbPortalClient
from backend.logger import MaskedLogger
from backend.security_guard import SecurityGuardEngine
from backend.storage import VaultStorage


class TestGsbApexFortressSuite(unittest.TestCase):
    """Automated regression, cryptography, ACL persistence, parser, and UI integrity test suite."""

    def test_01_dom_id_integrity(self):
        """Every $('id') reference in ui/app.js must exist in ui/index.html."""
        html_txt = (APP_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        js_txt = (APP_ROOT / "ui" / "app.js").read_text(encoding="utf-8")
        html_ids = set(re.findall(r'id="([^"]+)"', html_txt))
        js_ids = set(re.findall(r'\$\("([^"]+)"\)', js_txt))
        self.assertEqual(sorted(js_ids - html_ids), [])

    def test_02_vault_dpapi_pin_ram_zeroize_and_persistent_lockout(self):
        """Verifies DPAPI V2 + 600K PBKDF2 PIN, RAM zeroization on lock, and disk-persisted brute-force lockout."""
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("TestAcc", "12345678902", "SuperSecret!99", set_active=True)
            st.set_master_pin("482910")
            self.assertIsNotNone(st._pin_key_buf)
            # Lock must zeroize RAM buffer
            buf_ref = st._pin_key_buf
            st.lock_vault()
            self.assertIsNone(st._pin_key_buf)
            self.assertTrue(all(b == 0 for b in buf_ref))
            # Locked vault must block deletion
            with self.assertRaises(PermissionError):
                st.delete_account(st.list_accounts_public()["accounts"][0]["id"])
            # 5 wrong attempts trigger 15s lockout persisted across restarts
            for _ in range(5):
                r = st.unlock_vault("0000")
                self.assertFalse(r["ok"])
            self.assertIn("15 sn", r["message"])
            # Restarting VaultStorage must STILL enforce the lockout!
            st_reloaded = VaultStorage(Path(td))
            r_after_restart = st_reloaded.unlock_vault("482910")
            self.assertFalse(r_after_restart["ok"])
            self.assertIn("bekleyin", r_after_restart["message"])

    def test_03_shadow_backup_auto_recovery(self):
        """Corrupting primary vault.dpapi.json must auto-recover transparently from vault.dpapi.json.bak."""
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("ShadowTest", "12345678902", "PassShadow1", set_active=True)
            self.assertTrue(st.vault_backup_path.exists())
            # Simulate power-loss corruption on primary vault file
            st.vault_path.write_text("{CORRUPTED_JSON", encoding="utf-8")
            st2 = VaultStorage(Path(td))
            accs = st2.list_accounts_public()["accounts"]
            self.assertEqual(len(accs), 1)
            self.assertEqual(accs[0]["label"], "ShadowTest")
            cred = st2.get_account_credentials()
            self.assertEqual(cred["password"], "PassShadow1")

    def test_04_encrypted_portable_gsbvault_backup_restore(self):
        """Tests 600K PBKDF2 .gsbvault export, wrong-password rejection, and clean import on a fresh vault."""
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            st1 = VaultStorage(Path(td1))
            st1.upsert_account("BackupUser", "12345678902", "PortablePw#7", set_active=True)
            bak_file = Path(td1) / "portable.gsbvault"
            exp = st1.export_encrypted_backup(bak_file, "StrongBackupPass99")
            self.assertTrue(exp["ok"])
            self.assertEqual(exp["count"], 1)
            # Ensure plaintext credentials NEVER appear in the backup file
            raw_bak = bak_file.read_text(encoding="utf-8")
            self.assertNotIn("12345678902", raw_bak)
            self.assertNotIn("PortablePw#7", raw_bak)
            # Wrong password must fail
            st2 = VaultStorage(Path(td2))
            with self.assertRaises(ValueError):
                st2.import_encrypted_backup(bak_file, "WrongPass123")
            # Correct password must restore cleanly
            imp = st2.import_encrypted_backup(bak_file, "StrongBackupPass99")
            self.assertTrue(imp["ok"])
            self.assertEqual(imp["imported"], 1)
            cred = st2.get_account_credentials()
            self.assertEqual(cred["tc"], "12345678902")
            self.assertEqual(cred["password"], "PortablePw#7")

    def test_05_acl_hardening_preserves_readability_across_restarts(self):
        """Running harden_vault_permissions repeatedly must NEVER lock out the current user."""
        log = MaskedLogger()
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            sg = SecurityGuardEngine(APP_ROOT, Path(td), log)
            st.upsert_account("AclTest", "12345678902", "AclPw123", set_active=True)
            for _ in range(3):
                res = sg.harden_vault_permissions()
                self.assertTrue(res["ok"])
                st_r = VaultStorage(Path(td))
                self.assertEqual(len(st_r.list_accounts_public()["accounts"]), 1)

    def test_06_logger_masks_tc_and_secrets(self):
        log = MaskedLogger()
        log.register_secret("MySecretPass42")
        entry = log.info("User 12345678902 logged in with MySecretPass42")
        self.assertNotIn("12345678902", entry["message"])
        self.assertNotIn("MySecretPass42", entry["message"])
        self.assertIn("123******02", entry["message"])

    def test_07_gsb_portal_parser_filters_chrome_and_parses_quotas(self):
        sample = b"""
        <html><body>
        <form id="servisUpdateForm">
          <label class="ui-outputlabel">Internet Service:</label>
          <button id="servisUpdateForm:endBtn">End Session</button>
        </form>
        <form id="mainPanel:kota">
          <label>Session Time:</label><label>0 Day 0 h 0 m 0 s</label>
          <label>Login Time:</label><label>20/12/2026 00:10:23</label>
          <label>Package Type:</label><span>Social Media</span>
          <label>Total Quota (MB):</label><label>5120.0</label>
          <label>Total Remaining Quota (MB):</label><label>4998.43</label>
          <label>Start Date:</label><label>01.12.2026</label>
          <label>Expiration Date:</label><label>31.12.2026</label>
          <label>Remaining Quota Time:</label><label>11 Day 23 h 49 m 36 s</label>
          <label>Package Type:</label><span>Total</span>
          <label>Total Quota (MB):</label><label>32768.0</label>
          <label>Total Remaining Quota (MB):</label><label>8603.05</label>
          <label>Start Date:</label><label>01.12.2026</label>
          <label>Expiration Date:</label><label>31.12.2026</label>
          <label>Remaining Quota Time:</label><label>11 Day 23 h 49 m 36 s</label>
        </form>
        </body></html>
        """
        portal = GsbPortalClient(MaskedLogger())
        parsed = portal.parse_index_html(sample)
        self.assertTrue(parsed["logged_in"])
        self.assertEqual(parsed["user_name"], "")  # Must NOT capture "Internet Service:"!
        self.assertIsNotNone(parsed["general_quota"])
        self.assertIsNotNone(parsed["social_quota"])
        self.assertAlmostEqual(parsed["general_quota"]["total_gb"], 32.0, places=1)
        self.assertAlmostEqual(parsed["social_quota"]["total_gb"], 5.0, places=1)

    def test_08_security_anti_rat_ast_gate_clean(self):
        log = MaskedLogger()
        with tempfile.TemporaryDirectory() as td:
            sg = SecurityGuardEngine(APP_ROOT, Path(td), log)
            scan = sg.run_anti_rat_code_scan()
            self.assertTrue(scan["clean"], f"AST findings: {scan['findings']}")
            self.assertEqual(scan["score"], 100)

    def test_09_account_switch_forces_logout_and_never_reuses_old_session(self):
        """Switching accounts with force_reauth=True must call logout() and refuse stale sessions."""
        portal = GsbPortalClient(MaskedLogger())
        calls = []
        portal.logout = lambda: (calls.append("logout"), {"ok": True, "verified_logged_out": False})[1]
        res = portal.login("12345678902", "Pass123", retries=1, force_reauth=True)
        self.assertEqual(calls, ["logout"])
        self.assertFalse(res["ok"])
        self.assertIn("kapatılamadı", res["message"])

    def test_10_portal_trusted_captive_wakeup_and_tcp_probe(self):
        """Captive portal wakeup and TCP probe must return structured dicts without throwing."""
        portal = GsbPortalClient(MaskedLogger())
        self.assertIsInstance(portal.probe_portal_tcp(timeout=1.5), bool)
        wake = portal.trigger_captive_portal_wakeup()
        self.assertIsInstance(wake, dict)
        self.assertIn("woke", wake)

    def test_11_multi_vendor_wifi_driver_vendor_detection(self):
        """Ensures Intel, Realtek, MediaTek, and Qualcomm/Killer Wi-Fi cards map cleanly."""
        from backend.net_booster import NetworkBoosterEngine
        with tempfile.TemporaryDirectory() as td:
            nb = NetworkBoosterEngine(MaskedLogger(), VaultStorage(Path(td)))
            self.assertEqual(nb.detect_adapter_vendor("Intel(R) Wi-Fi 6 AX201 160MHz"), "Intel")
            self.assertEqual(nb.detect_adapter_vendor("Realtek 8852BE Wireless LAN WiFi 6"), "Realtek")
            self.assertEqual(nb.detect_adapter_vendor("MediaTek Wi-Fi 6E MT7922"), "MediaTek")
            self.assertEqual(nb.detect_adapter_vendor("Qualcomm FastConnect 6900"), "Qualcomm/Killer")
            self.assertIn("RegROAMSensitiveLevel", nb.VENDOR_KEY_ALIASES["RoamAggressiveness"])
            self.assertIn("PreferredBand", nb.VENDOR_KEY_ALIASES["RoamingPreferredBandType"])

    def test_12_adaptive_portal_fallback_and_captcha_detection(self):
        """Adaptive Layer-2 parser must still extract quotas even if JSF form IDs change, and flag CAPTCHA."""
        portal = GsbPortalClient(MaskedLogger())
        shifted_html = b"""
        <html><body>
        <div id="newFutureForm">
          <label>Package Type:</label><span>Total</span>
          <label>Total Quota (MB):</label><label>32768.0</label>
          <label>Total Remaining Quota (MB):</label><label>10240.0</label>
          <button id="btnOutNew">Oturumu Sonlandir</button>
          <button id="btnHistNew">Son Islemler</button>
        </div>
        </body></html>
        """
        p = portal.parse_index_html(shifted_html)
        self.assertTrue(p["logged_in"])
        self.assertIsNotNone(p["general_quota"])
        self.assertAlmostEqual(p["general_quota"]["remaining_gb"], 10.0, places=1)
        captcha_html = b'<html><body><form action="/j_spring_security_check"><input name="j_username"/><div class="g-recaptcha"></div></form></body></html>'
        pc = portal.parse_index_html(captcha_html)
        self.assertFalse(pc["logged_in"])
        self.assertTrue(pc["captcha_required"])

    def test_13_myinfo_real_username_extraction(self):
        """Must extract real GSB user full name from <span class='myinfo'> and ignore chrome labels."""
        html = b"""
        <html><body>
        <span class="myinfo">ORNEK KULLANICI</span>
        <form id="servisUpdateForm"><label class="ui-outputlabel">Internet Service:</label></form>
        </body></html>
        """
        portal = GsbPortalClient(MaskedLogger())
        p = portal.parse_index_html(html)
        self.assertTrue(p["logged_in"])
        self.assertEqual(p["user_name"], "ORNEK KULLANICI")

    def test_14_security_14_layers_and_dns_presets(self):
        """Verifies 14-layer security engine (Proxy MITM + DNS Hijack) and 8 modern DNS presets."""
        from backend.dns_diag import DNS_PRESETS
        self.assertGreaterEqual(len(DNS_PRESETS), 8)
        with tempfile.TemporaryDirectory() as td:
            sg = SecurityGuardEngine(APP_ROOT, Path(td), MaskedLogger())
            self.assertIn("clean", sg.audit_windows_proxy_mitm())
            self.assertIn("clean", sg.audit_live_dns_hijack())

    def test_15_duplicate_tc_prevention_and_instant_snapshot(self):
        """Adding the same TC twice must update cleanly instead of creating duplicate vault cards, and snapshot must persist."""
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("Ilk", "12345678902", "Pw1")
            st.upsert_account("Guncel", "12345678902", "Pw2")
            accs = st.list_accounts_public()["accounts"]
            self.assertEqual(len(accs), 1)
            self.assertEqual(accs[0]["label"], "Guncel")
            self.assertEqual(st.get_account_credentials()["password"], "Pw2")
            st.save_portal_snapshot({"user_name": "TEST USER", "general_quota": {"remaining_gb": 12.5}})
            snap = st.get_portal_snapshot()
            self.assertEqual(snap["user_name"], "TEST USER")

    def test_16_reauth_timeout_recognizes_new_user_without_logout_loop(self):
        """If POST times out on attempt 1 but GSB already switched to NEW user, must succeed instead of logging out."""
        import requests as _req
        portal = GsbPortalClient(MaskedLogger())
        logout_calls = []
        portal.logout = lambda: (logout_calls.append(1), {"ok": True, "verified_logged_out": True})[1]
        portal.fetch_ip_level_status = lambda: {
            "logged_in": True, "user_name": "ORNEK KULLANICI A",
            "session_time": "0 Day 0 h 0 m 2 s", "login_time": "20/12/2026 01:35:00",
            "general_quota": {"remaining_gb": 4.5, "total_gb": 32.0}, "social_quota": None,
        }

        class _FakeSess:
            cookies = {}
            def get(self, *a, **kw):
                raise _req.Timeout("slow login.html")
            def post(self, *a, **kw):
                raise _req.Timeout("slow auth post")

        portal._new_session = lambda: _FakeSess()
        res = portal.login("12345678902", "Pw123", retries=2, force_reauth=True, prev_user="ORNEK KULLANICI B")
        self.assertTrue(res["ok"])
        self.assertEqual(len(logout_calls), 1)  # Only the initial logout before switching — NEVER logged out the new user!
        self.assertEqual(res["status"]["user_name"], "ORNEK KULLANICI A")

    def test_17_scrypt_hybrid_kdf_and_autolock_setting(self):
        """New Master PIN must use GPU-resistant scrypt+pbkdf2 KDF and respect configurable autolock minutes."""
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("ScryptAcc", "12345678902", "ScryptPass!9", set_active=True)
            info = st.set_master_pin("Strong#Pin99")
            self.assertEqual(info["pin_kdf"], "scrypt+pbkdf2")
            self.assertEqual(info["autolock_minutes"], 5)
            st.update_settings({"vault_autolock_minutes": 3})
            self.assertEqual(st.get_vault_lock_status()["autolock_minutes"], 3)
            st.lock_vault()
            self.assertTrue(st.unlock_vault("Strong#Pin99")["ok"])
            self.assertEqual(st.get_account_credentials()["password"], "ScryptPass!9")

    def test_18_security_guard_self_ast_and_obfuscation_rules(self):
        """AST scanner must scan security_guard.py itself and catch importlib/getattr(__builtins__) obfuscation."""
        with tempfile.TemporaryDirectory() as td:
            fake_app = Path(td)
            (fake_app / "ui").mkdir()
            (fake_app / "ui" / "index.html").write_text('<meta http-equiv="Content-Security-Policy" content="script-src \'self\'">', encoding="utf-8")
            (fake_app / "evil.py").write_text("import importlib\nimportlib.import_module('os')\ngetattr(__builtins__, 'ev' + 'al')('1')\n", encoding="utf-8")
            sg = SecurityGuardEngine(fake_app, Path(td), MaskedLogger())
            res = sg.run_anti_rat_code_scan()
            self.assertFalse(res["clean"])
            reasons = " ".join(f["reason"] for f in res["findings"])
            self.assertIn("importlib", reasons)
            self.assertIn("builtins", reasons)

    def test_19_trusted_gsb_url_whitelist_blocks_ssrf(self):
        """Redirect/form URL allowlist must only accept HTTPS *.gsb.gov.tr domains."""
        self.assertTrue(GsbPortalClient.is_trusted_gsb_url("https://wifi.gsb.gov.tr/index.html"))
        self.assertTrue(GsbPortalClient.is_trusted_gsb_url("https://portal.gsb.gov.tr/logout"))
        self.assertFalse(GsbPortalClient.is_trusted_gsb_url("http://wifi.gsb.gov.tr/index.html"))
        self.assertFalse(GsbPortalClient.is_trusted_gsb_url("https://wifi.gsb.gov.tr.evil.com/steal"))
        self.assertFalse(GsbPortalClient.is_trusted_gsb_url("https://evil.example/hook"))

    def test_20_system32_absolute_binary_pinning(self):
        """Windows system commands must resolve to absolute System32 paths to prevent PATH hijacking."""
        from backend.net_booster import _resolve_sys_bin
        netsh_cmd = _resolve_sys_bin(["netsh", "wlan", "show", "interfaces"])
        ps_cmd = _resolve_sys_bin(["powershell", "-NoProfile"])
        self.assertIn("system32", netsh_cmd[0].lower())
        self.assertTrue(netsh_cmd[0].lower().endswith("netsh.exe"))
        self.assertIn("system32", ps_cmd[0].lower())
        self.assertTrue(ps_cmd[0].lower().endswith("powershell.exe"))

    def test_21_general_fast_profile_and_mtu_tcp_fallback(self):
        """Ensures general_fast profile is registered and Optimal MTU falls back to TCP-MSS/PMTUD when ICMP is blocked."""
        from unittest.mock import patch
        from backend.net_booster import NetworkBoosterEngine
        with tempfile.TemporaryDirectory() as td:
            nb = NetworkBoosterEngine(MaskedLogger(), VaultStorage(Path(td)))
            self.assertIn("general_fast", nb.PROFILES)
            self.assertIn("mobile", nb.PROFILES)
            self.assertFalse(nb._is_icmp_reply_ok(0, "Reply from 192.0.2.2: Destination net unreachable."))
            self.assertTrue(nb._is_icmp_reply_ok(0, "Reply from 1.1.1.1: bytes=1200 time=12ms TTL=56"))
            # Simulate firewall blocking all ICMP ping, while TCP-443 returns real IP_MTU & MSS
            with patch("backend.net_booster._run", return_value=(1, "Request timed out.")):
                with patch.object(nb, "_probe_tcp_path_mtu", return_value={"host": "1.1.1.1", "ip_mtu": 1492, "mss": 1452}):
                    with patch.object(nb, "resolve_active_adapter", return_value={"name": "Wi-Fi", "kind": "gsb_wifi", "gateway": "192.0.2.1"}):
                        res = nb.find_optimal_mtu("1.1.1.1")
            self.assertTrue(res["ok"])
            self.assertEqual(res["method"], "TCP-MSS/PMTUD")
            self.assertEqual(res["optimal_mtu"], 1492)
            self.assertEqual(res["payload"], 1464)

    def test_22_wifi_direct_connect_and_wait_gsb(self):
        """Verifies direct GSB Wi-Fi connect helper skips reconnect when already linked with IP, and waits on cold boot."""
        from unittest.mock import patch
        from backend.wifi_radar import WifiRadarEngine
        radar = WifiRadarEngine(MaskedLogger())
        # Case A: Already connected to GSBWIFI with valid DHCP IP -> instant OK
        with patch.object(radar, "get_current_interface", return_value={"name": "Wi-Fi", "state": "connected", "ssid": "GSBWIFI", "signal": 82}):
            with patch.object(radar, "_get_wifi_ipv4", return_value="192.0.2.129"):
                r = radar.connect_and_wait_gsb("GSBWIFI")
        self.assertTrue(r["ok"])
        self.assertTrue(r["already_on_wifi"])
        self.assertFalse(r["wifi_switched"])
        # Case B: Cold boot disconnected -> connects via netsh and waits until IP arrives
        states = iter([
            {"name": "Wi-Fi", "state": "disconnected", "ssid": "", "signal": 0},
            {"name": "Wi-Fi", "state": "connected", "ssid": "GSBWIFI", "signal": 80, "band": "5 GHz"},
        ])
        with patch.object(radar, "get_current_interface", side_effect=lambda: next(states)):
            with patch.object(radar, "has_wlan_profile", return_value=True):
                with patch("backend.wifi_radar._run_hidden", return_value=(0, "Connection request was completed successfully.")):
                    with patch.object(radar, "_get_wifi_ipv4", return_value="192.0.2.129"):
                        with patch("backend.wifi_radar.time.sleep", return_value=None):
                            r2 = radar.connect_and_wait_gsb("GSBWIFI", timeout_sec=5.0)
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["wifi_switched"])
        self.assertEqual(r2["ip"], "192.0.2.129")

    def test_23_bufferbloat_strict_grading_no_false_a_plus(self):
        """Strict Waveform grading must reject false A+ on high P95 spikes, packet loss, or failed upload/download load."""
        from unittest.mock import patch
        from backend.dns_diag import DnsDiagEngine
        eng = DnsDiagEngine(MaskedLogger())
        # Low average bloat (+4ms) with huge P95 spike (+210ms) must NEVER get A+!
        self.assertNotIn(eng._grade_bloat(4.0, p95_delta_ms=210.0, loss_pct=0.0, jitter_ms=3.0), ("A+", "A", "B", "C"))
        self.assertEqual(eng._grade_bloat(4.0, p95_delta_ms=210.0, loss_pct=0.0, jitter_ms=3.0), "D")
        # Packet loss (>0%) must disqualify A+
        self.assertNotEqual(eng._grade_bloat(2.0, p95_delta_ms=5.0, loss_pct=3.0, jitter_ms=2.0), "A+")
        # Truly clean line gets A+
        self.assertEqual(eng._grade_bloat(3.0, p95_delta_ms=9.0, loss_pct=0.0, jitter_ms=4.0), "A+")
        # Failed upload load (0 bytes) must return ok=False instead of fabricating A+!
        with patch.object(eng, "_tcp_ping", return_value=25.0):
            with patch.object(eng, "_run_sustained_upload_load", return_value={"bytes": 0, "mbps": 0.0, "samples": [], "lost": 0, "elapsed": 0.5}):
                res_fail = eng.run_gaming_bufferbloat_test()
        self.assertFalse(res_fail["ok"])

    def test_24_aes256_gcm_and_legacy_pin1_compat(self):
        """Verifies NIST AES-256-GCM ('GCM2') encryption, tamper rejection, and backward compatibility with legacy 'PIN1' blobs."""
        import hashlib, hmac, os
        from backend.storage import _pin_wrap, _pin_unwrap, _keystream_xor
        key = os.urandom(32)
        blob = _pin_wrap(b"SecretGsbPass!2026", key)
        self.assertTrue(blob.startswith(b"GCM2"))
        self.assertEqual(_pin_unwrap(blob, key), b"SecretGsbPass!2026")
        # Tampering 1 byte in ciphertext/tag must fail authentication
        tampered = bytearray(blob)
        tampered[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            _pin_unwrap(bytes(tampered), key)
        # Legacy v6-v9 PIN1 blob must still decrypt seamlessly
        nonce = os.urandom(16)
        enc_k = hashlib.sha256(key + b":enc").digest()
        mac_k = hashlib.sha256(key + b":mac").digest()
        ct = _keystream_xor(b"LegacyVaultData", enc_k, nonce)
        tag = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
        legacy_blob = b"PIN1" + nonce + tag + ct
        self.assertEqual(_pin_unwrap(legacy_blob, key), b"LegacyVaultData")

    def test_25_dynamic_ndis_semantic_driver_resolver(self):
        """Semantic Wi-Fi intents must map to exact driver-specific RegistryValues across Intel, Realtek, and MediaTek enums."""
        from backend.net_booster import NetworkBoosterEngine
        # Simulated Realtek driver where 5 GHz is '3' (not Intel's '2') and Lowest Roaming is '1' (not Intel's '0')
        realtek_band = {"1": "No Preference", "2": "Prefer 2.4GHz band", "3": "Prefer 5GHz band"}
        realtek_roam = {"1": "1. Disabled", "2": "2. Low", "3": "3. Medium", "4": "4. High"}
        intel_tr_tx = {"0": "1. En düşük", "50": "3. Orta", "100": "5. En yüksek"}
        self.assertEqual(NetworkBoosterEngine.resolve_semantic_driver_value(realtek_band, "@5ghz", "2"), "3")
        self.assertEqual(NetworkBoosterEngine.resolve_semantic_driver_value(realtek_roam, "@roam_lowest", "0"), "1")
        self.assertEqual(NetworkBoosterEngine.resolve_semantic_driver_value(realtek_roam, "@roam_low", "1"), "2")
        self.assertEqual(NetworkBoosterEngine.resolve_semantic_driver_value(intel_tr_tx, "@tx_max", "100"), "100")

    def test_26_critical_process_whitelist_and_self_pid_guard(self):
        """Critical Windows processes (explorer.exe, StartMenuExperienceHost.exe, svchost.exe) and GSB_APEX.exe must NEVER be stoppable."""
        from backend.net_booster import NetworkBoosterEngine
        with tempfile.TemporaryDirectory() as td:
            nb = NetworkBoosterEngine(MaskedLogger(), VaultStorage(Path(td)))
            for proc in ("explorer.exe", "StartMenuExperienceHost.exe", "svchost.exe", "dwm.exe", "GSB_APEX.exe", "python.exe", "lsass.exe"):
                r = nb.stop_quota_hog_app(proc)
                self.assertFalse(r["ok"])
                self.assertIn("KORUMA", r["message"])

    def test_27_cinema_low_speed_never_gets_a_plus_and_no_fake_85(self):
        """0.76 Mbps policed line with 0ms bloat must NEVER receive A+; empty chunk_speeds must yield stability_pct=None (not 85)."""
        from unittest.mock import patch
        from backend.dns_diag import DnsDiagEngine
        eng = DnsDiagEngine(MaskedLogger())
        self.assertEqual(eng._cap_cinema_grade("A+", 0.76, None), "F")
        self.assertEqual(eng._cap_cinema_grade("A+", 1.2, 90), "D")
        self.assertEqual(eng._cap_cinema_grade("A+", 2.5, 90), "C")
        self.assertEqual(eng._cap_cinema_grade("A+", 25.0, 50), "C")
        self.assertEqual(eng._cap_cinema_grade("A+", 25.0, 88), "A+")
        with patch.object(eng, "_tcp_ping", return_value=25.0):
            with patch.object(eng, "_run_sustained_download_load", return_value={
                "bytes": 400_000, "mbps": 0.76, "samples": [26.0, 27.0, 26.5, 25.5],
                "lost": 0, "chunk_speeds": [], "elapsed": 4.2,
            }):
                with patch.object(eng, "_parallel_ping_hosts", return_value=[]):
                    with patch.object(eng, "ping_gateway_vs_internet", return_value={"verdict": "ok"}):
                        res = eng.run_cinema_bufferbloat_test()
        self.assertTrue(res["ok"])
        self.assertEqual(res["grade"], "F")
        self.assertIsNone(res["stability_pct"])

    def test_28_bbr2_post_verify_and_turkish_netsh_parse(self):
        """BBR2 must verify post-apply via `show supplemental` and parse both English and Turkish netsh outputs."""
        from unittest.mock import patch
        from backend.net_booster import NetworkBoosterEngine
        self.assertEqual(NetworkBoosterEngine._parse_congestion_provider("Congestion Control Provider : bbr2"), "bbr2")
        self.assertEqual(NetworkBoosterEngine._parse_congestion_provider("Tıkanıklık Denetimi Sağlayıcısı : bbr2"), "bbr2")
        with tempfile.TemporaryDirectory() as td:
            nb = NetworkBoosterEngine(MaskedLogger(), VaultStorage(Path(td)))
            # Simulate netsh set returning rc=0, yet show supplemental reports cubic -> must NOT silently claim BBR2 ok!
            def _fake_run(cmd, timeout=10):
                if "show" in cmd and "supplemental" in cmd:
                    return (0, "Congestion Control Provider : cubic")
                return (0, "Ok.")
            with patch("backend.net_booster.is_admin", return_value=True):
                with patch.object(nb, "supports_bbr2", return_value=True):
                    with patch("backend.net_booster._run", side_effect=_fake_run):
                        res = nb.set_congestion_provider("bbr2")
            self.assertFalse(res["ok"])
            self.assertFalse(res["verified"])
            self.assertEqual(res["provider"], "cubic")

    def test_29_empty_band_no_fake_channel_vault_auto_upgrade_and_logger_clear(self):
        """Empty 2.4GHz scan must return best_ch_24=None; legacy PBKDF2 vault must auto-upgrade on unlock; logger must clear secrets."""
        from unittest.mock import patch
        from backend.wifi_radar import WifiRadarEngine
        radar = WifiRadarEngine(MaskedLogger())
        with patch.object(radar, "get_current_interface", return_value={"bssid": "", "state": "disconnected", "band": ""}):
            with patch.object(radar, "_read_native_bss_list", return_value={}):
                with patch("backend.wifi_radar._run_hidden", return_value=(0, "")):
                    sc = radar.scan(active=False)
        self.assertIsNone(sc["best_ch_24"])
        self.assertIsNone(sc["best_ch_5"])
        # Legacy PBKDF2 vault auto-upgrades to scrypt+pbkdf2 on unlock
        import base64, hashlib, hmac, os
        from backend.storage import _derive_pin_key, dpapi_encrypt
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("LegacyAcc", "12345678902", "OldPw!123", set_active=True)
            salt = os.urandom(16)
            old_key = _derive_pin_key("554433", salt, "pbkdf2")
            st._vault["pin_enabled"] = True
            st._vault["pin_kdf"] = "pbkdf2"
            st._vault["pin_salt"] = base64.b64encode(salt).decode("ascii")
            st._vault["pin_check"] = hmac.new(old_key, b"GSB_APEX_PIN_VERIFIER_V6", hashlib.sha256).hexdigest()
            st._vault["accounts"][0]["tc_enc"] = dpapi_encrypt("12345678902", old_key)
            st._vault["accounts"][0]["pw_enc"] = dpapi_encrypt("OldPw!123", old_key)
            st._save_json(st.vault_path, st._vault)
            st2 = VaultStorage(Path(td))
            self.assertEqual(st2._vault["pin_kdf"], "pbkdf2")
            u = st2.unlock_vault("554433")
            self.assertTrue(u["ok"])
            self.assertEqual(u["pin_kdf"], "scrypt+pbkdf2")
            self.assertEqual(st2.get_account_credentials()["password"], "OldPw!123")
        # Logger clear_secrets wipes registered secrets
        lg = MaskedLogger()
        lg.register_secret("TempSecret")
        self.assertTrue(len(lg._secrets) == 1)
        lg.clear_secrets()
        self.assertEqual(len(lg._secrets), 0)

    def test_30_dns_udp53_hijack_detection_clean_vs_hijacked(self):
        """RFC 5737 canary answering UDP 53 must flag hijacked=True with DoH warning; clean networks must stay hijacked=False."""
        from unittest.mock import patch
        from backend.dns_diag import DnsDiagEngine
        eng = DnsDiagEngine(MaskedLogger())
        # Case 1: Hijacked dorm transparent proxy answers RFC 5737 canary 198.51.100.1
        with patch.object(eng, "_dns_udp_probe_a", return_value={"ok": True, "ms": 18.5, "a_ips": ["216.239.38.120"]}):
            hj = eng.detect_udp53_hijack()
        self.assertTrue(hj["hijacked"])
        self.assertIn("DoH", hj["warning"])
        self.assertIn("UDP 53", hj["warning"])
        # Case 2: Clean Home Wi-Fi / Mobile Hotspot -> canaries timeout -> hijacked=False
        with patch.object(eng, "_dns_udp_probe_a", return_value={"ok": False}):
            clean = eng.detect_udp53_hijack()
        self.assertFalse(clean["hijacked"])
        self.assertEqual(clean["warning"], "")

    def test_31_pii_path_and_export_log_redaction(self):
        """MaskedLogger must redact C:\\Users\\, C:\\\\Users\\\\, and C:/Users/ paths plus local IPs, MACs, and hotspot SSIDs on export."""
        lg = MaskedLogger()
        lg.info(r"Yol1: C:\Users\demo_user\Desktop\out.txt")
        lg.info(r"Yol2: C:\\Users\\demo_user\\AppData\\Local")
        lg.info("Yol3: C:/Users/demo_user/GSB_APEX/launch.py")
        lg.info("[Mobil Hotspot (Ali iPhone)] IP: 10.20.30.40 BSSID: 00:fd:22:ad:83:6f")
        exported = lg.export_text(redact_network=True)
        self.assertNotIn("demo_user", exported)
        self.assertEqual(exported.count("%USERPROFILE%"), 3)
        self.assertNotIn("10.20.30.40", exported)
        self.assertIn("<YEREL-IP>", exported)
        self.assertNotIn("ad:83:6f", exported)
        self.assertIn("00:fd:22:**:**:**", exported)
        self.assertNotIn("Ali iPhone", exported)
        self.assertIn("[Mobil Hotspot (Gizli)]", exported)
        # Portal name masker hides full name while preserving initials
        self.assertEqual(GsbPortalClient._mask_user_for_log("ORNEK KULLANICI"), "O*** K***")

    def test_32_corrupt_settings_and_stats_bak_recovery_preserves_corrupt(self):
        """Corrupt settings.json and traffic_stats.json must be saved as .corrupt and recover from good .bak without overwriting .bak."""
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.update_settings({"theme": "emerald", "low_quota_warn_gb": 3.5})
            st.record_traffic_bytes(1024 * 1024 * 500, 1024 * 1024 * 100)
            st.flush_traffic_stats()
            self.assertTrue((Path(td) / "settings.json.bak").exists())
            self.assertTrue((Path(td) / "traffic_stats.json.bak").exists())
            # Corrupt both primary files
            (Path(td) / "settings.json").write_text("{BROKEN_SETTINGS", encoding="utf-8")
            (Path(td) / "traffic_stats.json").write_text("{BROKEN_STATS", encoding="utf-8")
            st2 = VaultStorage(Path(td))
            self.assertEqual(st2.get_settings()["theme"], "emerald")
            self.assertEqual(st2.get_settings()["low_quota_warn_gb"], 3.5)
            self.assertGreater(st2.get_today_usage_gb(), 0.5)
            self.assertTrue((Path(td) / "settings.json.corrupt").exists())
            self.assertTrue((Path(td) / "traffic_stats.json.corrupt").exists())

    def test_33_autopilot_exponential_backoff_and_pause_reset(self):
        """Auto-Pilot must apply 30->60->180->600s backoff, pause on CAPTCHA/SSL/other_device, and reset on manual login."""
        from backend.api_bridge import GsbApexApi
        api = GsbApexApi.__new__(GsbApexApi)
        api.logger = MaskedLogger()
        api._ap_fail_streak = 0
        api._ap_backoff_until = 0.0
        api._ap_paused_reason = ""
        # 4 consecutive transient failures -> 30, 60, 180, 600s
        expected_delays = [30, 60, 180, 600, 600]
        for exp in expected_delays:
            api._record_autopilot_outcome({"ok": False, "message": "timeout"}, now_ts=1000.0)
            self.assertAlmostEqual(api._ap_backoff_until - 1000.0, exp, delta=0.1)
        # CAPTCHA pauses until manual intervention
        api._record_autopilot_outcome({"ok": False, "captcha_required": True}, now_ts=2000.0)
        self.assertEqual(api._ap_paused_reason, "captcha_required")
        # Reset clears streak, backoff, and pause
        api._reset_autopilot_backoff()
        self.assertEqual(api._ap_fail_streak, 0)
        self.assertEqual(api._ap_backoff_until, 0.0)
        self.assertEqual(api._ap_paused_reason, "")

    def test_34_crash_log_rotation_and_path_redaction(self):
        """crash.log must redact user paths & TC numbers and rotate to <= 128 KB when exceeding 256 KB."""
        import launch
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td)
            # Pre-seed 270 KB file
            (cdir / "crash.log").write_bytes(b"X" * (270 * 1024))
            launch._write_crash_entry(cdir, "TEST", r"File 'C:\Users\secret_user\app.py' TC 12345678902")
            raw = (cdir / "crash.log").read_text(encoding="utf-8", errors="ignore")
            self.assertLessEqual((cdir / "crash.log").stat().st_size, 128 * 1024)
            self.assertNotIn("secret_user", raw)
            self.assertNotIn("12345678902", raw)
            self.assertIn("%USERPROFILE%", raw)
            self.assertIn("***TC***", raw)

    def test_35_privacy_demo_mode_masks_outputs_without_mutating_vault(self):
        """Demo/Anonymous mode must mask UI/report outputs, leave real vault untouched, and default to False on restart."""
        from backend import privacy_mask as pm
        with tempfile.TemporaryDirectory() as td:
            st = VaultStorage(Path(td))
            st.upsert_account("GercekHesap", "12345678902", "RealPass#99", set_active=True)
            st.update_account_quota_cache(st.list_accounts_public()["active_id"], full_name="GERCEK AD SOYAD", remaining_gb=12.3, total_gb=32.0)
            self.assertFalse(st.get_settings()["privacy_demo_mode"])
            pub_off = st.list_accounts_public()
            pub_on = pm.mask_accounts_public(pub_off)
            # Demo ON hides real label, name, and TC digits
            self.assertEqual(pub_on["accounts"][0]["label"], "Demo Hesap 1")
            self.assertEqual(pub_on["accounts"][0]["full_name"], "Örnek Kullanıcı 1")
            self.assertEqual(pub_on["accounts"][0]["masked_tc"], "***********")
            # Real vault & credentials remain completely intact!
            self.assertEqual(st.list_accounts_public()["accounts"][0]["label"], "GercekHesap")
            self.assertEqual(st.get_account_credentials()["tc"], "12345678902")
            self.assertEqual(st.get_account_credentials()["password"], "RealPass#99")
            # Dashboard, Radar, Last Actions & Security masking checks
            dash_masked = pm.mask_dashboard_state({
                "portal": {"user_name": "GERCEK AD", "portal_ip": "10.20.30.40"},
                "interface": {"ssid": "Ali iPhone", "bssid": "00:fd:22:11:22:33"},
                "active_adapter": {"label": "Mobil Hotspot (Ali iPhone)", "kind": "mobile_hotspot", "ip": "192.168.1.5", "gateway": "192.168.1.1"},
                "accounts": pub_off,
                "settings": {"pinned_bssid": "00:fd:22:11:22:33", "privacy_demo_mode": True},
            })
            self.assertEqual(dash_masked["portal"]["user_name"], "Örnek Kullanıcı")
            self.assertEqual(dash_masked["portal"]["portal_ip"], "10.x.x.x")
            self.assertEqual(dash_masked["interface"]["bssid"], "00:fd:22:**:**:**")
            self.assertEqual(dash_masked["active_adapter"]["label"], "Mobil Hotspot (Gizli)")
            sec_masked = pm.mask_security_report({
                "data_dir": r"C:\Users\alice\AppData\Roaming\GSB_APEX",
                "app_dir": "C:/Users/alice/GSB_APEX",
                "arp_audit": {"gateway_ip": "10.0.0.1", "gateway_mac": "aa:bb:cc:dd:ee:ff"},
                "files": [{"name": "vault.dpapi.json", "path": r"C:\Users\alice\AppData\Roaming\GSB_APEX\vault.dpapi.json"}],
                "self_sockets": [{"remote_ip": "10.0.0.25", "remote_port": 443}],
            })
            self.assertNotIn("alice", sec_masked["data_dir"])
            self.assertNotIn("alice", sec_masked["app_dir"])
            self.assertEqual(sec_masked["arp_audit"]["gateway_ip"], "10.x.x.x")
            self.assertEqual(sec_masked["arp_audit"]["gateway_mac"], "aa:bb:cc:**:**:**")
            act_masked = pm.mask_last_actions({"ok": True, "rows": [{"dormitory": "ANKARA YURDU"}]})
            self.assertEqual(act_masked["rows"][0]["dormitory"], "Örnek KYK Yurdu")

    def test_36_updater_semver_domain_allowlist_and_security_map(self):
        """Updater must compare semver cleanly, enforce HTTPS + GitHub host allowlist, and appear in SecurityGuard network map."""
        from backend.updater import (
            VERSION_JSON_URL, is_newer_version, is_allowed_update_url, AppUpdater,
        )
        from backend.security_guard import ALLOWED_DOMAINS
        self.assertEqual(VERSION_JSON_URL, "https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json")
        self.assertTrue(is_newer_version("v10.1.0", "10.0.0"))
        self.assertTrue(is_newer_version("10.0.1", "v10.0.0"))
        self.assertFalse(is_newer_version("v10.0.0", "10.0.0"))
        self.assertFalse(is_newer_version("v9.9.9", "10.0.0"))
        self.assertFalse(is_newer_version("invalid", "10.0.0"))
        # Strict HTTPS + allowed hosts only
        self.assertTrue(is_allowed_update_url("https://github.com/9kavn/GSB_APEX/releases/latest/download/version.json"))
        self.assertTrue(is_allowed_update_url("https://objects.githubusercontent.com/github-production-release-asset/123"))
        self.assertTrue(is_allowed_update_url("https://release-assets.githubusercontent.com/github-production-release-asset/123?jwt=abc&sig=xyz"))
        self.assertFalse(is_allowed_update_url("http://github.com/9kavn/GSB_APEX/releases/latest/download/version.json"))
        self.assertFalse(is_allowed_update_url("http://release-assets.githubusercontent.com/asset"))
        self.assertFalse(is_allowed_update_url("https://evil.example/GSB_APEX.exe"))
        self.assertFalse(is_allowed_update_url("https://github.com.evil.example/GSB_APEX.exe"))
        self.assertFalse(is_allowed_update_url("https://api.github.com/repos/9kavn/GSB_APEX/releases/latest"))
        self.assertFalse(is_allowed_update_url("https://user:pass@github.com/9kavn/GSB_APEX"))
        # Disallowed domain rejected in _safe_get and logged cleanly without leaking signed query params
        log = MaskedLogger()
        upd = AppUpdater(log, version_url="https://evil.example/version.json?jwt=SECRET_JWT_999&sig=SECRET_SIG_888")
        with self.assertRaises(ValueError):
            upd._safe_get("https://evil.example/version.json?jwt=SECRET_JWT_999&sig=SECRET_SIG_888")
        chk = upd.check_for_updates(timeout=2.0)
        self.assertFalse(chk["ok"])
        logged_txt = " ".join(e["message"] for e in log.get_logs())
        self.assertIn("Güncelleme kontrolü alınamadı", logged_txt)
        self.assertNotIn("SECRET_JWT_999", logged_txt)
        self.assertNotIn("SECRET_SIG_888", logged_txt)
        self.assertNotIn("SECRET_JWT_999", chk["error"])
        # SecurityGuard network map lists official GitHub release hosts
        hosts_blob = " ".join(d["host"] for d in ALLOWED_DOMAINS)
        self.assertIn("github.com", hosts_blob)
        self.assertIn("objects.githubusercontent.com", hosts_blob)
        self.assertIn("release-assets.githubusercontent.com", hosts_blob)

    def test_37_updater_sha256_rejection_ed25519_hook_and_appdata_untouched(self):
        """Wrong SHA-256 must abort & delete temp files; Ed25519 hook must verify; %APPDATA% files must never be touched."""
        import base64
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        from backend.updater import AppUpdater, verify_ed25519_signature

        class _FakeResp:
            def __init__(self, body: bytes, status_code: int = 200):
                self._body = body
                self.status_code = status_code
                self._gsb_session = None

            def iter_content(self, chunk_size=65536):
                yield self._body

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            appdata = root / "appdata_gsb"
            appdata.mkdir()
            protected = {}
            for fn in ("vault.dpapi.json", "settings.json", "traffic_stats.json", "net_backup.json"):
                p = appdata / fn
                content = f'{{"file": "{fn}", "marker": 1}}'.encode("utf-8")
                p.write_bytes(content)
                protected[p] = content

            exe_dir = root / "app_bin"
            exe_dir.mkdir()
            fake_exe = exe_dir / "GSB_APEX.exe"
            fake_exe.write_bytes(b"ORIGINAL_EXE_V10_0")

            # Source-mode guard when not frozen and target_exe omitted
            upd = AppUpdater(MaskedLogger())
            src_res = upd.download_and_verify(meta={"update_available": True, "download_url": "https://github.com/9kavn/GSB_APEX/releases/download/v10.1.0/GSB_APEX.exe", "sha256": "a" * 64})
            self.assertFalse(src_res["ok"])
            self.assertTrue(src_res.get("source_mode"))

            # Wrong SHA-256 must fail and clean up temporary download file
            payload = b"TAMPERED_BINARY_BYTES"
            upd._safe_get = lambda url, timeout=30.0, stream=True: _FakeResp(payload)
            bad = upd.download_and_verify(
                meta={
                    "update_available": True,
                    "download_url": "https://objects.githubusercontent.com/release/GSB_APEX.exe",
                    "sha256": "0" * 64,
                },
                target_exe=fake_exe,
            )
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error"], "sha256_mismatch")
            self.assertEqual(list(exe_dir.glob("*.tmp")), [])
            self.assertFalse((exe_dir / "GSB_APEX.exe.new").exists())

            # Valid SHA-256 + Ed25519 signature verification hook
            priv = Ed25519PrivateKey.generate()
            pub_b64 = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
            good_sha = hashlib.sha256(payload).hexdigest()
            sig_b64 = base64.b64encode(priv.sign(good_sha.encode("ascii"))).decode("ascii")
            ok_sig, st_sig = verify_ed25519_signature(good_sha.encode("ascii"), sig_b64, pub_b64)
            self.assertTrue(ok_sig)
            self.assertEqual(st_sig, "ed25519_verified")
            bad_sig, _ = verify_ed25519_signature(b"wrong_sha", sig_b64, pub_b64)
            self.assertFalse(bad_sig)

            upd_signed = AppUpdater(MaskedLogger(), public_key_b64=pub_b64)
            upd_signed._safe_get = lambda url, timeout=30.0, stream=True: _FakeResp(payload)
            good = upd_signed.download_and_verify(
                meta={
                    "update_available": True,
                    "download_url": "https://objects.githubusercontent.com/release/GSB_APEX.exe",
                    "sha256": good_sha,
                    "ed25519_sig": sig_b64,
                },
                target_exe=fake_exe,
            )
            self.assertTrue(good["ok"])
            self.assertTrue((exe_dir / "GSB_APEX.exe.new").exists())

            # %APPDATA% user files must remain 100% untouched
            for p, content in protected.items():
                self.assertEqual(p.read_bytes(), content)

    def test_38_updater_powershell_atomic_swap_and_cleanup_special_chars(self):
        """Python-free PowerShell swap helper must atomically swap renamed EXE in path with spaces, Turkish chars & parens."""
        from backend.updater import AppUpdater, cleanup_old_update_artifacts
        with tempfile.TemporaryDirectory() as td:
            special_dir = Path(td) / "GSB Çalışma (Klasör 1)"
            special_dir.mkdir(parents=True)
            target = special_dir / "GSB_Özel (v10).exe"
            staged = special_dir / "GSB_Özel (v10).exe.new"
            target.write_bytes(b"OLD_EXE_V10_0")
            staged.write_bytes(b"NEW_EXE_V10_1")

            upd = AppUpdater(MaskedLogger())
            res = upd.launch_atomic_swap(
                target_exe=target,
                staged_exe=staged,
                wait_pid=0,
                wait_timeout_sec=5,
                relaunch=False,
                simulate_fail=False,
                wait_for_helper=True,
            )
            self.assertTrue(res["ok"], f"Swap helper failed: {res}")
            self.assertEqual(target.read_bytes(), b"NEW_EXE_V10_1")
            old_bak = Path(res["old_path"])
            self.assertTrue(old_bak.exists())
            self.assertEqual(old_bak.read_bytes(), b"OLD_EXE_V10_0")
            self.assertFalse(Path(res["script"]).exists())  # Helper cleans up itself
            # Startup cleanup removes leftover .old
            removed = cleanup_old_update_artifacts(target)
            self.assertGreaterEqual(removed, 1)
            self.assertFalse(old_bak.exists())

    def test_39_updater_powershell_swap_rollback_on_failure(self):
        """If moving the new EXE fails mid-swap, PowerShell helper must roll back .old to restore original EXE."""
        from backend.updater import AppUpdater
        with tempfile.TemporaryDirectory() as td:
            special_dir = Path(td) / "GSB Rollback (Test)"
            special_dir.mkdir(parents=True)
            target = special_dir / "GSB_APEX.exe"
            staged = special_dir / "GSB_APEX.exe.new"
            target.write_bytes(b"SAFE_ORIGINAL_V10_0")
            staged.write_bytes(b"NEW_CANDIDATE_V10_1")

            upd = AppUpdater(MaskedLogger())
            res = upd.launch_atomic_swap(
                target_exe=target,
                staged_exe=staged,
                wait_pid=0,
                wait_timeout_sec=5,
                relaunch=False,
                simulate_fail=True,
                wait_for_helper=True,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["returncode"], 6)
            self.assertTrue(target.exists())
            self.assertEqual(target.read_bytes(), b"SAFE_ORIGINAL_V10_0")
            self.assertFalse(Path(res["script"]).exists())

    def test_40_cinema_fast_link_no_false_failure_fallback_and_ssl_logging(self):
        """Fast links finishing 8 MB in <0.5s must not fail with false 'tamamlanamadı'; SSL errors must log clearly."""
        from unittest.mock import patch
        import requests as _req
        from backend.dns_diag import DnsDiagEngine

        class _FastStreamResp:
            def __init__(self, nbytes: int):
                self._nbytes = nbytes

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def raise_for_status(self):
                pass

            def iter_content(self, chunk_size=65536):
                sent = 0
                blk = b"X" * 262_144
                while sent < self._nbytes:
                    yield blk
                    sent += len(blk)

        log = MaskedLogger()
        eng = DnsDiagEngine(log)
        eng._tcp_ping = lambda host, port=443, timeout=1.8: 15.0 if host != "1.1.1.1" else None
        self.assertEqual(eng._select_ping_target(), ("cloudflare.com", 443))

        eng._tcp_ping = lambda host, port=443, timeout=1.8: 14.0
        eng.ping_gateway_vs_internet = lambda gw="": {"gateway_ip": gw, "gateway_ms": 2.0, "internet_ms": 14.0, "verdict": "OK"}
        eng._parallel_ping_hosts = lambda items: [{"name": n, "host": h, "ms": 18.0, "jitter": 1.0} for n, h in items]

        with patch("backend.dns_diag.requests.Session.get", side_effect=lambda *a, **kw: _FastStreamResp(3_000_000)):
            res = eng.run_cinema_bufferbloat_test(gateway_ip="192.0.2.1")
        self.assertTrue(res["ok"], f"Fast-link cinema test should not fail: {res}")
        self.assertGreaterEqual(res["probe_count"], 2)
        self.assertGreater(res["download_mbps"], 10.0)
        cdn_hosts = [s["host"] for s in res["servers"]]
        self.assertNotIn("d111111abcdef8.cloudfront.net", cdn_hosts)

        # SSL failure must surface reason in message and write a warning to MaskedLogger
        log2 = MaskedLogger()
        eng2 = DnsDiagEngine(log2)
        eng2._tcp_ping = lambda host, port=443, timeout=1.8: 14.0
        with patch("backend.dns_diag.requests.Session.get", side_effect=_req.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED")):
            bad = eng2.run_cinema_bufferbloat_test(gateway_ip="192.0.2.1")
        self.assertFalse(bad["ok"])
        self.assertIn("SSL/TLS", bad["message"])
        self.assertTrue(any("SSL/TLS" in e["message"] for e in log2.get_logs()))

    def test_41_cp857_decoding_and_security_guard_rc_nonzero_no_false_clean(self):
        """CP857 Turkish CLI bytes must decode cleanly; rc!=0 in ARP/Firewall audits must never return false clean/ok."""
        from unittest.mock import patch
        from backend import dns_diag as dd
        from backend import security_guard as sg
        from backend import wifi_radar as wr

        sample_tr = "süre=12ms | Özel Profil | Durum Kapalı | Bağlı"
        raw_cp857 = sample_tr.encode("cp857")
        for fn in (dd._decode_win_output, sg._decode_win_output, wr._decode_win_output):
            decoded = fn(raw_cp857)
            self.assertIn("süre=12ms", decoded)
            self.assertIn("Özel Profil", decoded)
            self.assertIn("Kapalı", decoded)
            self.assertIn("Bağlı", decoded)

        with tempfile.TemporaryDirectory() as td:
            eng = sg.SecurityGuardEngine(Path(__file__).resolve().parent.parent, Path(td), MaskedLogger())
            # Turkish Firewall OFF parsed cleanly after CP857 decode
            fw_tr = "Özel Profil Ayarları:\nDurum                                 Kapalı\n"
            with patch("backend.security_guard._run_hidden", return_value=(0, fw_tr)):
                fw = eng.audit_firewall_status()
            self.assertFalse(fw["ok"])
            self.assertTrue(fw["verified"])
            self.assertIn("Özel (Private)", fw["disabled_profiles"])

            # Non-zero return codes must NEVER report false clean=True / ok=True
            with patch("backend.security_guard._run_hidden", return_value=(1, "Access denied")):
                arp_fail = eng.audit_arp_mitm("192.0.2.1")
                fw_fail = eng.audit_firewall_status()
            self.assertFalse(arp_fail["clean"])
            self.assertFalse(arp_fail["verified"])
            self.assertFalse(fw_fail["ok"])
            self.assertFalse(fw_fail["verified"])

    def test_42_radar_location_denied_and_updater_ppid_swap_safety(self):
        """Radar must detect Win11 Location permission denial; updater swap must wait for PPID and preserve staged .new on cleanup."""
        from unittest.mock import patch
        from backend import wifi_radar as wr
        from backend.updater import build_swap_ps1_script, cleanup_old_update_artifacts

        log = MaskedLogger()
        radar = wr.WifiRadarEngine(log)
        radar._read_native_bss_list = lambda: {}
        radar.get_current_interface = lambda: {"name": "Wi-Fi", "state": "disconnected", "ssid": "", "bssid": "", "signal": 0, "band": "", "channel": 0}
        with patch("backend.wifi_radar._run_hidden", return_value=(1, "Location permission is required (ms-settings:privacy-location)")):
            res = radar.scan(active=False)
        self.assertTrue(res["location_denied"])
        self.assertIn("Konum", res["location_note"])
        self.assertTrue(any("Konum İzni" in e["message"] for e in log.get_logs()))

        ps_src = build_swap_ps1_script()
        self.assertIn("GSB_UPD_PPID", ps_src)
        self.assertIn("Wait-PidExit $ppidRaw", ps_src)
        # cleanup_old_update_artifacts removes .old and .download.*.tmp but keeps staged .new intact
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            exe = d / "GSB_APEX.exe"
            exe.write_bytes(b"EXE")
            old = d / "GSB_APEX.exe.old"
            old.write_bytes(b"OLD")
            tmp = d / "GSB_APEX.exe.download.123.tmp"
            tmp.write_bytes(b"TMP")
            staged = d / "GSB_APEX.exe.new"
            staged.write_bytes(b"NEW")
            removed = cleanup_old_update_artifacts(exe)
            self.assertEqual(removed, 2)
            self.assertFalse(old.exists())
            self.assertFalse(tmp.exists())
            self.assertTrue(staged.exists())

    def test_43_frozen_dropper_scan_ignores_downloads_and_never_crashes(self):
        """In frozen EXE mode, scan_for_droppers must scan only private data_dir, NOT user Downloads/Desktop."""
        from unittest.mock import patch
        from backend import security_guard as sg

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            downloads = root / "Downloads"
            downloads.mkdir()
            (downloads / "GSB_APEX.exe").write_bytes(b"APP")
            (downloads / "SteamSetup.exe").write_bytes(b"OTHER_USER_FILE")
            (downloads / "random.dll").write_bytes(b"OTHER_DLL")

            data_dir = root / "AppData_GSB_APEX"
            data_dir.mkdir()
            (data_dir / "settings.json").write_text("{}", encoding="utf-8")

            eng = sg.SecurityGuardEngine(root, data_dir, MaskedLogger())
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(downloads / "GSB_APEX.exe")):
                res = eng.scan_for_droppers()
            self.assertTrue(res["clean"], f"Frozen dropper scan falsely flagged user Downloads files: {res}")
            self.assertEqual(res["droppers"], [])

            # But a real dropper inside our private %APPDATA%\GSB_APEX data_dir MUST be caught!
            (data_dir / "evil_drop.ps1").write_text("echo 1", encoding="utf-8")
            with patch.object(sys, "frozen", True, create=True), patch.object(sys, "executable", str(downloads / "GSB_APEX.exe")):
                res2 = eng.scan_for_droppers()
            self.assertFalse(res2["clean"])
            self.assertEqual(res2["droppers"][0]["file"], "evil_drop.ps1")

    def test_44_sid_acl_hardening_and_readonly_save_self_heal(self):
        """SID-based ACL hardening must pass write-probe cleanly, and read-only locked JSON must self-heal on save."""
        import os
        import stat
        from backend import security_guard as sg

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            st = VaultStorage(d)
            eng = sg.SecurityGuardEngine(Path(__file__).resolve().parent.parent, d, MaskedLogger())
            sid = eng._current_user_sid()
            self.assertTrue(sid.startswith("S-1-"), f"Expected valid Windows SID, got: {sid!r}")
            res = eng.harden_vault_permissions()
            self.assertTrue(res["ok"], f"SID ACL hardening failed: {res}")
            # Simulate read-only / locked traffic_stats.json & .tmp file
            st.flush_traffic_stats()
            tmp_locked = st.stats_path.with_suffix(st.stats_path.suffix + ".tmp")
            tmp_locked.write_text("stale", encoding="utf-8")
            os.chmod(st.stats_path, stat.S_IREAD)
            os.chmod(tmp_locked, stat.S_IREAD)
            try:
                st.record_test_result("cinema", {"grade": "A", "bloat_ms": 5.0, "mbps": 40.0})
                hist = st.get_test_history("cinema")
                self.assertEqual(len(hist), 1)
                self.assertEqual(hist[0]["grade"], "A")
            finally:
                for p in (st.stats_path, tmp_locked):
                    if p.exists():
                        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)

    def test_45_updater_live_progress_and_tcp_motor_presets(self):
        """Updater must track live MB/percentage progress; TCP motor presets must map all profiles cleanly."""
        import hashlib
        from unittest.mock import patch
        from backend.updater import AppUpdater
        from backend.net_booster import NetworkBoosterEngine

        payload = b"Z" * 524_288  # 0.5 MB
        good_sha = hashlib.sha256(payload).hexdigest()

        class _ChunkResp:
            status_code = 200
            headers = {"Content-Length": str(len(payload))}
            _gsb_session = None

            def iter_content(self, chunk_size=65536):
                for off in range(0, len(payload), 65536):
                    yield payload[off:off + 65536]

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as td:
            fake_exe = Path(td) / "GSB_APEX.exe"
            fake_exe.write_bytes(b"OLD")
            upd = AppUpdater(MaskedLogger())
            upd._safe_get = lambda url, timeout=30.0, stream=True: _ChunkResp()
            res = upd.download_and_verify(
                meta={
                    "update_available": True,
                    "download_url": "https://release-assets.githubusercontent.com/asset/GSB_APEX.exe",
                    "sha256": good_sha,
                    "size_bytes": len(payload),
                },
                target_exe=fake_exe,
            )
            self.assertTrue(res["ok"])
            prog = upd.get_progress()
            self.assertEqual(prog["stage"], "swapping")
            self.assertGreaterEqual(prog["pct"], 95)
            self.assertGreater(prog["downloaded_mb"], 0.4)

            # Verify all TCP motor presets exist and map cleanly
            for key in ("bbr2_general", "bbr2_cinema", "bbr2_download", "bbr2_mobile", "cubic_gaming", "cubic_study", "cubic", "ctcp"):
                self.assertIn(key, NetworkBoosterEngine.TCP_MOTOR_PRESETS)

            eng = NetworkBoosterEngine(MaskedLogger(), VaultStorage(Path(td)))
            calls = []
            def _fake_run(cmd, timeout=10):
                calls.append(cmd)
                if "show" in cmd:
                    return 0, "Tıkanıklık Denetimi Sağlayıcısı   : bbr2\n"
                return 0, "Tamam."
            with patch("backend.net_booster.is_admin", return_value=True), \
                 patch.object(eng, "supports_bbr2", return_value=True), \
                 patch("backend.net_booster._run", side_effect=_fake_run):
                r = eng.set_congestion_provider("bbr2_download")
            self.assertTrue(r["ok"])
            self.assertEqual(r["provider"], "bbr2")
            self.assertTrue(any("ecncapability=enabled" in " ".join(c) for c in calls))

    def test_46_updater_scrubs_pyinstaller_env_vars_before_swap(self):
        """Swap helper must strip PyInstaller 6.x _PYI_* / _MEIPASS* env vars so relaunched EXE never hits parent-PID error."""
        import os
        from unittest.mock import patch
        from backend.updater import AppUpdater, build_swap_ps1_script

        ps_src = build_swap_ps1_script()
        self.assertIn("_PYI_", ps_src)
        self.assertIn("_MEIPASS", ps_src)

        captured_env = {}

        class _FakeProc:
            pid = 43210

            def wait(self, timeout=10):
                return 0

        def _fake_popen(cmd, env=None, **kw):
            captured_env.update(env or {})
            return _FakeProc()

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            target = d / "GSB_APEX.exe"
            staged = d / "GSB_APEX.exe.new"
            target.write_bytes(b"OLD")
            staged.write_bytes(b"NEW")
            fake_os_env = dict(os.environ)
            fake_os_env["_PYI_PARENT_PROCESS_LEVEL"] = "1"
            fake_os_env["_PYI_APPLICATION_HOME_DIR"] = r"C:\Temp\_MEI99999"
            fake_os_env["_PYI_ARCHIVE_FILE"] = str(target)
            fake_os_env["_MEIPASS2"] = r"C:\Temp\_MEI99999"
            upd = AppUpdater(MaskedLogger())
            with patch.dict(os.environ, fake_os_env, clear=True), \
                 patch("backend.updater.subprocess.Popen", side_effect=_fake_popen):
                res = upd.launch_atomic_swap(target, staged, wait_pid=0, relaunch=True, wait_for_helper=False)
            self.assertTrue(res["ok"])
            Path(res["script"]).unlink(missing_ok=True)
            for bad_k in ("_PYI_PARENT_PROCESS_LEVEL", "_PYI_APPLICATION_HOME_DIR", "_PYI_ARCHIVE_FILE", "_MEIPASS2"):
                self.assertNotIn(bad_k, captured_env)
            self.assertEqual(captured_env.get("GSB_UPD_TARGET"), str(target.resolve()))


if __name__ == "__main__":
    unittest.main()
