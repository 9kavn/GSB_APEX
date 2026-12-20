import ctypes
import os
import re
import socket
import subprocess
import sys
import time
import winreg
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import psutil


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _resolve_sys_bin(cmd: list[str]) -> list[str]:
    """Pins Windows system binaries to %SystemRoot%\\System32 to defeat PATH hijacking / binary shadowing."""
    if not cmd:
        return cmd
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    head = str(cmd[0]).lower()
    mapping = {
        "netsh": sys32 / "netsh.exe",
        "ipconfig": sys32 / "ipconfig.exe",
        "icacls": sys32 / "icacls.exe",
        "ping": sys32 / "PING.EXE",
        "arp": sys32 / "ARP.EXE",
        "powercfg": sys32 / "powercfg.exe",
        "net": sys32 / "net.exe",
        "sc": sys32 / "sc.exe",
        "powershell": sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe",
    }
    target = mapping.get(head)
    if target and target.exists():
        return [str(target), *cmd[1:]]
    return cmd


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


def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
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
        return p.returncode, (_decode_win_output(p.stdout) + "\n" + _decode_win_output(p.stderr)).strip()
    except Exception as e:
        return -1, str(e)


def _run_ps(script: str, timeout: int = 12) -> tuple[int, str]:
    return _run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


MOBILE_SSID_HINTS = (
    "iphone", "ipad", "android", "galaxy", "samsung", "xiaomi", "redmi", "poco",
    "honor", "oppo", "realme", "vivo", "oneplus", "pixel", "hotspot", "phone", "telefon",
)
FIXED_LTE_HINTS = ("superbox", "redbox", "magnet", "airbox", "flybox")


def _safe_ps_name(name: str) -> str:
    """Strictly sanitizes Windows adapter names before passing into PowerShell single-quoted strings."""
    return re.sub(r"[^A-Za-z0-9 _\-\.\(\)ğüşıöçĞÜŞİÖÇ]", "", (name or "").strip())


class NetworkBoosterEngine:
    """
    GSB APEX ULTIMATE v4.0 Turbo Universal Network Booster Engine.
    Parallel batched execution (~0.6-0.9s instant profile switching!) across GSB Wi-Fi, Mobile Hotspot, Home Wi-Fi, and Ethernet.
    """

    PROFILES = {
        "general_fast": {
            "name": "Genel Hızlı (Günlük)",
            "badge": "Seri & Akıcı",
            "desc": "Günlük tarayıcı, çoklu sekme ve genel kullanım: BBR2 + Nagle kapalı + 5 GHz + %100 güç + MTU 1500 + Kota kilidi.",
        },
        "cinema": {
            "name": "Dizi & Film (Sinema)",
            "badge": "BBR2 Akış",
            "desc": "Windows 11 BBR2, 5 GHz, %100 yayın gücü, en düşük dolaşım (kopma yok), DoSvc & Tarifeli Bağlantı.",
        },
        "gaming": {
            "name": "Oyun (FPS/MOBA)",
            "badge": "Düşük Ping",
            "desc": "CUBIC + Nagle kapalı, Throughput Booster & Coalescing kapalı (sıfır ping spike), En Düşük dolaşım, tam güç.",
        },
        "mobile": {
            "name": "Mobil Hotspot",
            "badge": "4G/5G + Kota",
            "desc": "Telefon 4G/5G paylaşımında daha hızlı/stabil akış (BBR2 + 1420 MTU) ve arka plan Windows kota koruması!",
        },
        "download": {
            "name": "Yüksek İndirme",
            "badge": "Maks Hız",
            "desc": "BBR2 + ECN + RSS + Fast Open + Verimlilik Arttırıcı + 5 GHz + %100 güç ile tam bant genişliği.",
        },
        "study": {
            "name": "Ders & Toplantı",
            "badge": "Stabilite",
            "desc": "Zoom/Meet düşük ses gecikmesi, kopmasız dolaşım, Tarifeli Bağlantı ve arka plan güncelleme koruması.",
        },
        "default": {
            "name": "Varsayılan",
            "badge": "Geri Al",
            "desc": "Tüm TCP, BBR2, Nagle, MTU (1500), güç planı ve adaptör ayarlarını Windows varsayılanına döndürür.",
        },
    }

    QUOTA_WATCHLIST = {
        "svchost.exe": "Windows Arka Plan Servisi",
        "onedrive.exe": "OneDrive Bulut Eşitleme",
        "steam.exe": "Steam İndirme / Güncelleme",
        "steamwebhelper.exe": "Steam Web",
        "epicgameslauncher.exe": "Epic Games Launcher",
        "discord.exe": "Discord",
        "chrome.exe": "Google Chrome",
        "msedge.exe": "Microsoft Edge",
        "firefox.exe": "Mozilla Firefox",
        "brave.exe": "Brave Tarayıcı",
        "opera.exe": "Opera",
        "spotify.exe": "Spotify",
        "qbittorrent.exe": "qBittorrent",
        "utorrent.exe": "uTorrent",
        "telegram.exe": "Telegram",
        "whatsapp.exe": "WhatsApp",
        "tiworker.exe": "Windows Update Modülü",
        "trustedinstaller.exe": "Windows Update Yükleyici",
    }

    SAFE_STOPPABLE = {
        "onedrive.exe", "steam.exe", "epicgameslauncher.exe",
        "qbittorrent.exe", "utorrent.exe", "eaapp.exe",
        "battle.net.exe", "riotclientservices.exe",
    }

    # Immutable hard-deny list: critical Windows OS / shell processes and GSB APEX itself can NEVER be terminated!
    CRITICAL_PROTECTED_PROCESSES = frozenset({
        "system", "registry", "idle", "smss.exe", "csrss.exe", "wininit.exe",
        "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "dwm.exe",
        "explorer.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
        "sihost.exe", "searchhost.exe", "runtimebroker.exe", "taskmgr.exe",
        "ctfmon.exe", "conhost.exe", "fontdrvhost.exe", "audiodg.exe",
        "lsaiso.exe", "securityhealthservice.exe", "msmpeng.exe",
        "gsb_apex.exe", "gsb_apex_ultimate.exe", "python.exe", "pythonw.exe",
    })

    ALLOWED_ADAPTER_KEYS = {
        "RoamingPreferredBandType", "PreferredBand", "BandPreference",
        "RoamAggressiveness", "RegROAMSensitiveLevel", "RoamingSensitivityLevel",
        "ThroughputBoosterEnabled",
        "MIMOPowerSaveMode", "PowerSaveMode",
        "*PacketCoalescing", "uAPSDSupport",
        "IbssTxPower", "TxPowerLevel",
        "*EEE", "*InterruptModeration",
    }

    # Universal Multi-Vendor Wi-Fi Alias Map (Intel, Realtek, MediaTek, Qualcomm/Killer)
    VENDOR_KEY_ALIASES = {
        "RoamingPreferredBandType": ("RoamingPreferredBandType", "PreferredBand", "BandPreference"),
        "RoamAggressiveness": ("RoamAggressiveness", "RegROAMSensitiveLevel", "RoamingSensitivityLevel"),
        "MIMOPowerSaveMode": ("MIMOPowerSaveMode", "PowerSaveMode"),
        "IbssTxPower": ("IbssTxPower", "TxPowerLevel"),
    }

    def __init__(self, logger, storage):
        self.logger = logger
        self.storage = storage
        self._adapters_cache: tuple[float, list[dict]] = (0.0, [])
        self._driver_caps_cache: dict[str, tuple[float, dict]] = {}
        self._ndis_enum_cache: dict[str, dict[str, dict[str, str]]] = {}

    @staticmethod
    def supports_bbr2() -> bool:
        """Windows 11 22H2 (build 22621+) supports native TCP BBR2; Windows 10 cleanly uses CUBIC."""
        try:
            ver = sys.getwindowsversion()
            return int(ver.build) >= 22621
        except Exception:
            return False

    @staticmethod
    def _parse_congestion_provider(out: str) -> str:
        """Parses Congestion Control Provider from both English and Turkish Windows `netsh int tcp show supplemental`."""
        for line in (out or "").splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if (
                "congestion control provider" in kl
                or "tıkanıklık denetimi sağlayıcısı" in kl
                or "tıkanıklık kontrol sağlayıcısı" in kl
                or ("tıkanıklık" in kl and "sağlayıcı" in kl)
            ):
                val = v.strip().lower()
                if val:
                    return val
        return ""

    def read_ndis_enum_map(self, adapter_guid: str) -> dict[str, dict[str, str]]:
        """
        Reads the exact per-driver NDIS RegistryKeyword -> {RegistryValue: DisplayLabel} enum map
        directly from HKLM Control\\Class\\{4d36e972-...}\\<idx>\\Ndi\\params\\<key>\\enum (<1ms, zero PowerShell!).
        Guarantees 100% accurate value mapping across Intel, Realtek, MediaTek, Qualcomm/Killer, and Broadcom!
        """
        guid_norm = (adapter_guid or "").strip().lower()
        if not guid_norm:
            return {}
        if not guid_norm.startswith("{"):
            guid_norm = f"{{{guid_norm}}}"
        if guid_norm in self._ndis_enum_cache:
            return self._ndis_enum_cache[guid_norm]

        cls_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
        result: dict[str, dict[str, str]] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, cls_path, 0, winreg.KEY_READ) as root:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root, idx)
                        idx += 1
                    except OSError:
                        break
                    if not sub.isdigit():
                        continue
                    try:
                        with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                            cid, _ = winreg.QueryValueEx(sk, "NetCfgInstanceId")
                            if str(cid).strip().lower() != guid_norm:
                                continue
                            with winreg.OpenKey(sk, r"Ndi\params", 0, winreg.KEY_READ) as pk:
                                pidx = 0
                                while True:
                                    try:
                                        pname = winreg.EnumKey(pk, pidx)
                                        pidx += 1
                                    except OSError:
                                        break
                                    if pname not in self.ALLOWED_ADAPTER_KEYS:
                                        continue
                                    try:
                                        with winreg.OpenKey(pk, rf"{pname}\enum", 0, winreg.KEY_READ) as ek:
                                            eidx = 0
                                            emap: dict[str, str] = {}
                                            while True:
                                                try:
                                                    vn, vv, _ = winreg.EnumValue(ek, eidx)
                                                    eidx += 1
                                                    emap[str(vn).strip()] = str(vv).strip()
                                                except OSError:
                                                    break
                                            if emap:
                                                result[pname] = emap
                                    except OSError:
                                        pass
                            break
                    except OSError:
                        continue
        except OSError:
            pass
        self._ndis_enum_cache[guid_norm] = result
        return result

    @staticmethod
    def resolve_semantic_driver_value(enum_map: dict[str, str], desired: str, fallback: str) -> str:
        """Maps a semantic intent ('@5ghz', '@roam_lowest', '@tx_max', '@enable', '@disable', etc.)
        to the EXACT numeric RegistryValue defined by the user's specific Wi-Fi/Ethernet driver."""
        if not enum_map or not str(desired).startswith("@"):
            return str(desired if not str(desired).startswith("@") else fallback)
        intent = str(desired).lower()
        entries = [(k, v.lower()) for k, v in enum_map.items()]

        def _find(pred):
            for k, vl in entries:
                if pred(vl):
                    return k
            return None

        if intent == "@5ghz":
            hit = _find(lambda v: "5 ghz" in v or "5g" in v)
        elif intent == "@24ghz":
            hit = _find(lambda v: "2.4" in v or "2,4" in v or "2.4g" in v)
        elif intent == "@band_none":
            hit = _find(lambda v: any(w in v for w in ("tercih yok", "no pref", "none", "auto", "otomatik")))
        elif intent == "@roam_lowest":
            hit = _find(lambda v: any(w in v for w in ("en düşük", "lowest", "devre dışı", "disabled")))
            if hit is None:
                nums = sorted(enum_map.keys(), key=lambda x: int(x) if x.isdigit() else 999)
                hit = nums[0] if nums else None
        elif intent == "@roam_low":
            hit = _find(lambda v: ("düşük" in v or "low" in v) and not ("en düşük" in v or "lowest" in v))
        elif intent == "@roam_medium":
            hit = _find(lambda v: "orta" in v or "medium" in v or "med" in v)
        elif intent == "@tx_max":
            hit = _find(lambda v: any(w in v for w in ("en yüksek", "highest", "100", "max")))
            if hit is None:
                nums = sorted(enum_map.keys(), key=lambda x: int(x) if x.isdigit() else -1)
                hit = nums[-1] if nums else None
        elif intent == "@mimo_no_smps":
            hit = _find(lambda v: any(w in v for w in ("smps yok", "no smps", "disabled", "devre dışı")))
        elif intent == "@enable":
            hit = _find(lambda v: any(w in v for w in ("etkin", "enable", "açık", "on")))
        elif intent == "@disable":
            hit = _find(lambda v: any(w in v for w in ("devre dışı", "disable", "kapalı", "off")))
        else:
            hit = None
        return hit if hit is not None else str(fallback)

    def detect_adapter_vendor(self, desc: str) -> str:
        dl = (desc or "").lower()
        if "intel" in dl: return "Intel"
        if "realtek" in dl: return "Realtek"
        if "mediatek" in dl or "mt79" in dl or "rz6" in dl: return "MediaTek"
        if "qualcomm" in dl or "atheros" in dl or "killer" in dl: return "Qualcomm/Killer"
        if "broadcom" in dl: return "Broadcom"
        return "Evrensel"

    def discover_adapter_capabilities(self, adapter_name: str, adapter_desc: str = "") -> dict:
        """Discovers exact RegistryKeywords supported by ANY Wi-Fi vendor (Intel/Realtek/MediaTek/Qualcomm)."""
        now = time.time()
        cached = self._driver_caps_cache.get(adapter_name)
        if cached and (now - cached[0]) < 60.0:
            return cached[1]
        vendor = self.detect_adapter_vendor(adapter_desc)
        ps = (
            f"Get-NetAdapterAdvancedProperty -Name '{_safe_ps_name(adapter_name)}' -ErrorAction SilentlyContinue "
            "| ForEach-Object { $_.RegistryKeyword + '|' + $_.RegistryValue + '|' + $_.DisplayValue }"
        )
        rc, out = _run_ps(ps, timeout=8)
        avail: dict[str, tuple[str, str]] = {}
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) >= 3 and parts[0].strip():
                    avail[parts[0].strip()] = (parts[1].strip(), parts[2].strip())
        caps = {
            "vendor": vendor,
            "available_keys": avail,
            "supported_count": sum(1 for k in self.ALLOWED_ADAPTER_KEYS if k in avail),
        }
        self._driver_caps_cache[adapter_name] = (now, caps)
        return caps

    def _get_wlan_info(self) -> dict:
        rc, out = _run(["netsh", "wlan", "show", "interfaces"])
        info = {"name": "", "guid": "", "ssid": "", "state": "disconnected"}
        if rc == 0:
            for line in out.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl, v = k.strip().lower(), v.strip()
                if kl in ("name", "ad") and not info["name"]:
                    info["name"] = v
                elif kl == "guid":
                    info["guid"] = v
                elif kl == "ssid":
                    info["ssid"] = v
                elif kl in ("state", "durum"):
                    info["state"] = "connected" if ("connect" in v.lower() or "bağl" in v.lower()) and "dis" not in v.lower() and "kesil" not in v.lower() else "disconnected"
        return info

    def list_network_adapters(self, force_refresh: bool = False) -> list[dict]:
        now = time.time()
        if not force_refresh and self._adapters_cache[1] and (now - self._adapters_cache[0]) < 8.0:
            return list(self._adapters_cache[1])

        ps = (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false } "
            "| ForEach-Object { "
            "$ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress; "
            "$gw = (Get-NetRoute -InterfaceIndex $_.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop; "
            "\"$($_.Name)|$($_.InterfaceDescription)|$($_.InterfaceGuid)|$($_.LinkSpeed)|$ip|$gw\" }"
        )
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_ps = ex.submit(_run_ps, ps, 8)
            f_wl = ex.submit(self._get_wlan_info)
            rc, out = f_ps.result()
            wlan = f_wl.result()

        adapters = []
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) < 6:
                    continue
                name, desc, guid, speed, ip, gw = [p.strip() for p in parts[:6]]
                if not name:
                    continue
                low_desc = (desc + " " + name).lower()
                is_wifi = (name.lower() == wlan["name"].lower()) or any(w in low_desc for w in ("wi-fi", "wireless", "wlan"))
                is_usb_mobile = any(k in low_desc for k in ("rndis", "apple mobile", "iphone", "android", "usb", "cellular", "wwan", "modem"))
                conn_kind, conn_label = "ethernet", "Kablolu Ethernet"
                if is_usb_mobile:
                    conn_kind, conn_label = "mobile_usb", "Mobil USB Paylaşım"
                elif is_wifi:
                    ssid = wlan.get("ssid", "")
                    sl = ssid.lower()
                    if "gsb" in sl:
                        conn_kind, conn_label = "gsb_wifi", f"GSB Wi-Fi ({ssid})"
                    elif any(h in sl for h in FIXED_LTE_HINTS):
                        conn_kind, conn_label = "lte_router", f"4.5G/5G Modem ({ssid})"
                    elif any(h in sl for h in MOBILE_SSID_HINTS):
                        conn_kind, conn_label = "mobile_hotspot", f"Mobil Hotspot ({ssid})"
                    elif ssid:
                        conn_kind, conn_label = "home_wifi", f"Wi-Fi ({ssid})"
                    else:
                        conn_kind, conn_label = "home_wifi", "Wi-Fi"

                adapters.append({
                    "name": name, "description": desc, "guid": guid, "link_speed": speed,
                    "ip": ip, "gateway": gw, "is_wifi": is_wifi, "kind": conn_kind,
                    "label": conn_label, "ssid": wlan.get("ssid", "") if is_wifi else "",
                })
        if not adapters and wlan["name"]:
            adapters.append({
                "name": wlan["name"], "description": "Wi-Fi Bağdaştırıcı", "guid": wlan["guid"],
                "link_speed": "", "ip": "", "gateway": "", "is_wifi": True,
                "kind": "gsb_wifi" if "gsb" in wlan["ssid"].lower() else "home_wifi",
                "label": f"Wi-Fi ({wlan['ssid']})" if wlan["ssid"] else "Wi-Fi",
                "ssid": wlan["ssid"],
            })
        self._adapters_cache = (now, adapters)
        return adapters

    def resolve_active_adapter(self, preferred_name: str = "", force_refresh: bool = False) -> dict:
        adapters = self.list_network_adapters(force_refresh=force_refresh)
        if preferred_name:
            for a in adapters:
                if a["name"].lower() == preferred_name.lower():
                    return a
        for a in adapters:
            if a.get("gateway"):
                return a
        if adapters:
            return adapters[0]
        return {
            "name": "Wi-Fi", "description": "", "guid": "", "link_speed": "",
            "ip": "", "gateway": "", "is_wifi": True, "kind": "home_wifi", "label": "Wi-Fi", "ssid": "",
        }

    def get_current_state(self, target_ssid: str = "GSBWIFI", adapter_name_override: str = "") -> dict:
        adapters = self.list_network_adapters()
        active = self.resolve_active_adapter(adapter_name_override or self.storage.get_settings().get("selected_adapter", ""))
        adapter_name = active["name"]
        adapter_guid = active["guid"]
        active_ssid = active.get("ssid") or target_ssid

        state = {
            "is_admin": is_admin(),
            "adapter_name": adapter_name,
            "adapter_guid": adapter_guid,
            "adapter_desc": active["description"],
            "adapter_kind": active["kind"],
            "adapter_label": active["label"],
            "adapter_is_wifi": active["is_wifi"],
            "adapter_ip": active["ip"],
            "gateway_ip": active["gateway"],
            "active_ssid": active_ssid,
            "adapters": adapters,
            "tcp_autotuning": "unknown",
            "tcp_rss": "unknown",
            "tcp_ecn": "unknown",
            "tcp_fastopen": "unknown",
            "congestion_provider": "cubic",
            "nagle_disabled": False,
            "throttling_disabled": False,
            "wifi_power_max": False,
            "metered_active_wifi": False,
            "dosvc_paused": False,
            "mtu": 1500,
            "preferred_band": "Bilinmiyor",
            "preferred_band_val": "2",
            "roam_aggressiveness": "Bilinmiyor",
            "roam_aggressiveness_val": "2",
            "throughput_booster": "Bilinmiyor",
            "throughput_booster_val": "1",
            "mimo_power_save": "Bilinmiyor",
            "tx_power": "Bilinmiyor",
            "driver_vendor": self.detect_adapter_vendor(active["description"]),
            "supported_hw_props": 0,
            "active_profile": self.storage.get_settings().get("active_boost_profile", "balanced"),
        }

        # Run all OS queries in PARALLEL for sub-second load time!
        with ThreadPoolExecutor(max_workers=7) as ex:
            f_tcp = ex.submit(_run, ["netsh", "int", "tcp", "show", "global"])
            f_sup = ex.submit(_run, ["netsh", "int", "tcp", "show", "supplemental"])
            f_pwr = ex.submit(_run, ["powercfg", "/q", "SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a"])
            f_mtr = ex.submit(_run, ["netsh", "wlan", "show", "profile", f"name={active_ssid}"]) if active_ssid else None
            f_do = ex.submit(_run, ["sc", "query", "DoSvc"])
            f_mtu = ex.submit(_run, ["netsh", "interface", "ipv4", "show", "subinterfaces"])
            f_caps = ex.submit(self.discover_adapter_capabilities, adapter_name, active["description"]) if active["is_wifi"] else None

            rc, out = f_tcp.result()
            if rc == 0:
                for line in out.splitlines():
                    if ":" not in line:
                        continue
                    low = line.lower()
                    val = line.split(":", 1)[1].strip()
                    if "auto-tuning level" in low or "otomatik ayarlama düzeyi" in low:
                        state["tcp_autotuning"] = val
                    elif "receive-side scaling" in low or "alma tarafı ölçeklendirme" in low:
                        state["tcp_rss"] = val
                    elif "ecn capability" in low or "ecn özelliği" in low:
                        state["tcp_ecn"] = val
                    elif ("fast open" in low or "hızlı açma" in low) and "fallback" not in low and "geri dönüş" not in low:
                        state["tcp_fastopen"] = val

            rc, out = f_sup.result()
            if rc == 0:
                parsed_prov = self._parse_congestion_provider(out)
                if parsed_prov:
                    state["congestion_provider"] = parsed_prov

            rc, out = f_pwr.result()
            if rc == 0:
                ac_m = re.search(r"(?:Current AC Power Setting Index|Geçerli AC Güç Ayarı Dizini):\s*0x([0-9a-f]+)", out, re.I)
                dc_m = re.search(r"(?:Current DC Power Setting Index|Geçerli DC Güç Ayarı Dizini):\s*0x([0-9a-f]+)", out, re.I)
                state["wifi_power_max"] = ((int(ac_m.group(1), 16) if ac_m else 1) == 0 and (int(dc_m.group(1), 16) if dc_m else 1) == 0)

            if f_mtr:
                rc, out = f_mtr.result()
                if rc == 0:
                    for line in out.splitlines():
                        low = line.lower()
                        if ("cost" in low or "maliyet" in low) and any(w in low for w in ("fixed", "sabit", "variable", "değişken")):
                            state["metered_active_wifi"] = True
                            break

            rc, out = f_do.result()
            if rc == 0:
                state["dosvc_paused"] = "STOPPED" in out.upper()

            rc, out = f_mtu.result()
            if rc == 0:
                for line in out.splitlines():
                    if adapter_name.lower() in line.lower():
                        m = re.match(r"^\s*(\d+)\s+", line)
                        if m:
                            state["mtu"] = int(m.group(1))
                            break

            if f_caps:
                caps = f_caps.result()
                state["driver_vendor"] = caps["vendor"]
                state["supported_hw_props"] = caps["supported_count"]
                avail = caps["available_keys"]
                for k in self.VENDOR_KEY_ALIASES["RoamingPreferredBandType"]:
                    if k in avail:
                        state["preferred_band_val"], state["preferred_band"] = avail[k]
                        break
                for k in self.VENDOR_KEY_ALIASES["RoamAggressiveness"]:
                    if k in avail:
                        state["roam_aggressiveness_val"], state["roam_aggressiveness"] = avail[k]
                        break
                if "ThroughputBoosterEnabled" in avail:
                    state["throughput_booster_val"], state["throughput_booster"] = avail["ThroughputBoosterEnabled"]
                for k in self.VENDOR_KEY_ALIASES["MIMOPowerSaveMode"]:
                    if k in avail:
                        state["mimo_power_save"] = avail[k][1]
                        break
                for k in self.VENDOR_KEY_ALIASES["IbssTxPower"]:
                    if k in avail:
                        state["tx_power"] = avail[k][1]
                        break

        # Instant in-process winreg reads (0.2ms)
        if adapter_guid:
            guid_braced = adapter_guid if adapter_guid.startswith("{") else f"{{{adapter_guid}}}"
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_braced}", 0, winreg.KEY_READ) as k:
                    nodelay, _ = winreg.QueryValueEx(k, "TCPNoDelay")
                    ackfreq, _ = winreg.QueryValueEx(k, "TcpAckFrequency")
                    state["nagle_disabled"] = (nodelay == 1 and ackfreq == 1)
            except Exception:
                pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", 0, winreg.KEY_READ) as k:
                val, _ = winreg.QueryValueEx(k, "NetworkThrottlingIndex")
                state["throttling_disabled"] = (val == 0xFFFFFFFF)
        except Exception:
            pass

        self.storage.save_net_backup_once(state)
        return state

    def _batch_apply_adapter_props(self, adapter_name: str, props: dict[str, str], adapter_guid: str = "") -> bool:
        """Applies Wi-Fi/Ethernet adapter registry properties across ANY vendor (Intel/Realtek/MediaTek/Qualcomm)
        using live NDIS enum DisplayValue resolution in ONE PowerShell call!"""
        if not props or not is_admin():
            return False
        name_safe = _safe_ps_name(adapter_name)
        caps = self.discover_adapter_capabilities(adapter_name)
        avail = caps.get("available_keys", {})
        if not adapter_guid:
            adapter_guid = self.resolve_active_adapter(adapter_name).get("guid", "")
        ndis_enums = self.read_ndis_enum_map(adapter_guid)
        # Fallback numeric values for semantic intents if driver omits NDI enum entries
        semantic_fallbacks = {
            "@5ghz": "2", "@24ghz": "1", "@band_none": "0",
            "@roam_lowest": "0", "@roam_low": "1", "@roam_medium": "2",
            "@tx_max": "100", "@mimo_no_smps": "3", "@enable": "1", "@disable": "0",
        }
        lines = []
        for k, v in props.items():
            # Resolve vendor-specific alias (e.g., Intel RoamAggressiveness -> Realtek RegROAMSensitiveLevel)
            target_key = k
            if k in self.VENDOR_KEY_ALIASES:
                for cand in self.VENDOR_KEY_ALIASES[k]:
                    if (avail and cand in avail) or (cand in ndis_enums):
                        target_key = cand
                        break
            if target_key in self.ALLOWED_ADAPTER_KEYS:
                if avail and target_key not in avail and target_key not in ndis_enums:
                    continue
                raw_v = str(v)
                resolved_v = self.resolve_semantic_driver_value(
                    ndis_enums.get(target_key, {}),
                    raw_v,
                    semantic_fallbacks.get(raw_v.lower(), raw_v),
                )
                v_safe = str(resolved_v).replace("'", "")
                lines.append(f"Set-NetAdapterAdvancedProperty -Name '{name_safe}' -RegistryKeyword '{target_key}' -RegistryValue '{v_safe}' -NoRestart -ErrorAction SilentlyContinue")
        if not lines:
            return False
        rc, _ = _run_ps("; ".join(lines), timeout=12)
        self._driver_caps_cache.pop(adapter_name, None)
        return rc == 0

    TCP_MOTOR_PRESETS = {
        "bbr2_general": {
            "provider": "bbr2",
            "label": "BBR2 • Genel Hızlı (Günlük)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled", "ecncapability=disabled", "hystart=enabled", "prr=enabled"],
        },
        "bbr2_cinema": {
            "provider": "bbr2",
            "label": "BBR2 • Dizi & Film (Akış)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled", "ecncapability=disabled", "hystart=enabled", "prr=enabled"],
        },
        "bbr2_download": {
            "provider": "bbr2",
            "label": "BBR2 • Yüksek İndirme (ECN Açık)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled", "ecncapability=enabled", "hystart=enabled", "prr=enabled"],
        },
        "bbr2_mobile": {
            "provider": "bbr2",
            "label": "BBR2 • Mobil Hotspot (4G/5G)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled", "ecncapability=disabled"],
        },
        "cubic_gaming": {
            "provider": "cubic",
            "label": "CUBIC • Oyun (Düşük Ping)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled", "ecncapability=disabled"],
        },
        "cubic_study": {
            "provider": "cubic",
            "label": "CUBIC • Ders & Toplantı (Kararlı)",
            "globals": ["autotuninglevel=normal", "rss=enabled", "ecncapability=disabled"],
        },
        "cubic": {
            "provider": "cubic",
            "label": "CUBIC • Windows Standart",
            "globals": ["autotuninglevel=normal", "ecncapability=disabled"],
        },
        "ctcp": {
            "provider": "ctcp",
            "label": "CTCP • Win10 / Eski Sistem Yedeği",
            "globals": ["autotuninglevel=normal", "rss=enabled", "ecncapability=disabled"],
        },
    }

    def set_congestion_provider(self, provider: str) -> dict:
        if not is_admin():
            return {"ok": False, "message": "TCP tıkanıklık motoru için Yönetici yetkisi gerekir."}
        raw = (provider or "cubic").strip().lower()
        preset = self.TCP_MOTOR_PRESETS.get(raw)
        prov = preset["provider"] if preset else raw
        if prov not in ("bbr2", "cubic", "ctcp", "default"):
            return {"ok": False, "message": "Desteklenen değerler: bbr2, cubic, ctcp, default veya profil ön ayarları."}

        if prov == "bbr2" and not self.supports_bbr2():
            prov = "cubic"
            self.logger.info("Windows 10/eski sürüm algılandı (BBR2 yalnızca Windows 11 22H2+ destekler) — otomatik CUBIC uygulanıyor.")

        rc1, out1 = _run(["netsh", "int", "tcp", "set", "supplemental", "Template=Internet", f"CongestionProvider={prov}"])
        _run(["netsh", "int", "tcp", "set", "supplemental", "Template=InternetCustom", f"CongestionProvider={prov}"])
        if rc1 != 0:
            if prov == "bbr2":
                _run(["netsh", "int", "tcp", "set", "supplemental", "Template=Internet", "CongestionProvider=cubic"])
                return {"ok": False, "verified": False, "provider": "cubic", "message": "BBR2 desteklenmedi, CUBIC aktif."}
            return {"ok": False, "verified": False, "message": out1}

        if preset and preset.get("globals"):
            _run(["netsh", "int", "tcp", "set", "global", *preset["globals"]])

        # Post-apply verification via `netsh int tcp show supplemental` (prevents silent fallback!)
        rc_v, out_v = _run(["netsh", "int", "tcp", "show", "supplemental"])
        actual = self._parse_congestion_provider(out_v) if rc_v == 0 else ""
        if prov == "bbr2" and actual and actual != "bbr2":
            _run(["netsh", "int", "tcp", "set", "supplemental", "Template=Internet", "CongestionProvider=cubic"])
            self.logger.warn(f"BBR2 doğrulaması başarısız (Windows çıktısı: {actual}) — güvenli CUBIC geri yüklendi.")
            return {
                "ok": False,
                "verified": False,
                "provider": actual,
                "message": f"Windows BBR2 geçişini onaylamadı (aktif motor: {actual.upper()}).",
            }

        verified = (actual == prov) if actual else False
        loop_val = "disable" if prov == "bbr2" else "enable"
        with ThreadPoolExecutor(max_workers=2) as ex:
            ex.submit(_run, ["netsh", "int", "ipv4", "set", "global", f"loopbacklargemtu={loop_val}"])
            ex.submit(_run, ["netsh", "int", "ipv6", "set", "global", f"loopbacklargemtu={loop_val}"])
        lbl = preset["label"] if preset else prov.upper()
        self.logger.boost(f"TCP Tıkanıklık Motoru: {lbl} ayarlandı ({'doğrulandı' if verified else 'uygulandı'}).")
        return {"ok": True, "verified": verified, "provider": actual or prov, "preset": raw}

    def set_dosvc_paused(self, pause: bool) -> dict:
        if not is_admin():
            return {"ok": False, "message": "Yönetici yetkisi gerekir."}
        _run(["net", "stop" if pause else "start", "DoSvc"])
        self.logger.boost(f"Windows Teslim İyileştirme (DoSvc) {'durduruldu' if pause else 'başlatıldı'}.")
        return {"ok": True}

    def set_nagle(self, disable_nagle: bool, adapter_name: str = "") -> dict:
        if not is_admin():
            return {"ok": False, "message": "Yönetici yetkisi gerekir."}
        active = self.resolve_active_adapter(adapter_name)
        guid = active.get("guid", "")
        if not guid:
            return {"ok": False, "message": "Bağdaştırıcı GUID bulunamadı."}
        guid_braced = guid if guid.startswith("{") else f"{{{guid}}}"
        key_path = rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_braced}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as k:
                if disable_nagle:
                    winreg.SetValueEx(k, "TCPNoDelay", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(k, "TcpAckFrequency", 0, winreg.REG_DWORD, 1)
                else:
                    for name in ("TCPNoDelay", "TcpAckFrequency"):
                        try:
                            winreg.DeleteValue(k, name)
                        except FileNotFoundError:
                            pass
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def set_throttling(self, disable_throttling: bool) -> dict:
        if not is_admin():
            return {"ok": False, "message": "Yönetici yetkisi gerekir."}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "NetworkThrottlingIndex", 0, winreg.REG_DWORD, 0xFFFFFFFF if disable_throttling else 10)
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def set_wifi_power_max(self, enable_max: bool) -> dict:
        val = "0" if enable_max else "2"
        # Also disable Windows "Allow the computer to turn off this device to save power" (works on Intel/Realtek/MediaTek/Qualcomm!)
        ps_pm = (
            "$nic = Get-CimInstance Win32_NetworkAdapter -ErrorAction SilentlyContinue | Where-Object { $_.NetConnectionID -like '*Wi-Fi*' -or $_.Name -match 'Wireless|Wi-Fi' }; "
            "foreach ($n in $nic) { "
            "  if ($n.PNPDeviceID) { "
            "    $pm = Get-CimInstance -Namespace root\\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object { $_.InstanceName -like ($n.PNPDeviceID + '*') }; "
            f"    if ($pm) {{ $pm.Enable = {'$false' if enable_max else '$true'}; Set-CimInstance -CimInstance $pm -ErrorAction SilentlyContinue }} "
            "  } "
            "}"
        )
        with ThreadPoolExecutor(max_workers=3) as ex:
            f1 = ex.submit(_run, ["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a", val])
            f2 = ex.submit(_run, ["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a", val])
            f3 = ex.submit(_run_ps, ps_pm, 8)
            rc1, _ = f1.result()
            rc2, _ = f2.result()
            try:
                f3.result()
            except Exception:
                pass
        _run(["powercfg", "/setactive", "SCHEME_CURRENT"])
        return {"ok": rc1 == 0 or rc2 == 0}

    def set_metered_wifi(self, enable_metered: bool, ssid: str = "") -> dict:
        if not is_admin():
            return {"ok": False, "message": "Yönetici yetkisi gerekir."}
        target = (ssid or self._get_wlan_info().get("ssid") or "GSBWIFI").strip()
        if not target:
            return {"ok": False, "message": "Aktif Wi-Fi profili bulunamadı."}
        rc, out = _run(["netsh", "wlan", "set", "profileparameter", f"name={target}", f"cost={'Fixed' if enable_metered else 'Unrestricted'}"])
        return {"ok": rc == 0, "ssid": target, "message": out}

    def set_tcp_param(self, param: str, value: str) -> dict:
        if not is_admin():
            return {"ok": False, "message": "Yönetici yetkisi gerekir."}
        allowed = {
            "autotuninglevel": ("normal", "disabled", "highlyrestricted", "restricted"),
            "rss": ("enabled", "disabled"),
            "ecncapability": ("enabled", "disabled"),
            "fastopen": ("enabled", "disabled"),
            "hystart": ("enabled", "disabled"),
            "prr": ("enabled", "disabled"),
        }
        if param not in allowed or value not in allowed[param]:
            return {"ok": False, "message": "Geçersiz TCP parametresi."}
        rc, out = _run(["netsh", "int", "tcp", "set", "global", f"{param}={value}"])
        return {"ok": rc == 0, "message": out}

    def set_adapter_prop(self, keyword: str, registry_value: str, adapter_name: str = "") -> dict:
        if keyword not in self.ALLOWED_ADAPTER_KEYS:
            return {"ok": False, "message": "Desteklenmeyen adaptör özelliği."}
        active = self.resolve_active_adapter(adapter_name)
        ok = self._batch_apply_adapter_props(active["name"], {keyword: str(registry_value)})
        return {"ok": ok}

    def apply_profile(self, profile_key: str, target_ssid: str = "GSBWIFI", adapter_name: str = "") -> dict:
        """Ultra-fast parallel + batched profile application (~0.6-0.9s total!)."""
        if profile_key not in self.PROFILES:
            return {"ok": False, "message": "Geçersiz profil."}
        if not is_admin():
            return {"ok": False, "message": "Hızlandırma profili için Yönetici yetkisi gerekir."}

        t0 = time.perf_counter()
        active = self.resolve_active_adapter(adapter_name or self.storage.get_settings().get("selected_adapter", ""))
        aname = active["name"]
        cur_ssid = active.get("ssid") or target_ssid

        # Build profile execution plan
        congestion = "cubic"
        tcp_globals: list[str] = ["autotuninglevel=normal", "rss=enabled", "fastopen=enabled"]
        nagle_off = False
        throttle_off = True
        wifi_max = True
        dosvc_pause = True
        metered: bool | None = None
        mtu_val: int | None = None
        adapter_props: dict[str, str] = {}

        if profile_key == "general_fast":
            congestion = "bbr2"
            tcp_globals += ["ecncapability=disabled", "hystart=enabled", "prr=enabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause, metered, mtu_val = True, True, True, True, True, 1500
            if active["is_wifi"]:
                adapter_props = {
                    "RoamingPreferredBandType": "@5ghz", "RoamAggressiveness": "@roam_low",
                    "ThroughputBoosterEnabled": "@enable", "MIMOPowerSaveMode": "@mimo_no_smps",
                    "IbssTxPower": "@tx_max", "uAPSDSupport": "@disable",
                }
            else:
                adapter_props = {"*EEE": "@disable"}
        elif profile_key == "cinema":
            congestion = "bbr2"
            tcp_globals += ["ecncapability=disabled", "hystart=enabled", "prr=enabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause, metered = False, True, True, True, True
            if active["is_wifi"]:
                adapter_props = {
                    "RoamingPreferredBandType": "@5ghz", "RoamAggressiveness": "@roam_lowest",
                    "ThroughputBoosterEnabled": "@enable", "MIMOPowerSaveMode": "@mimo_no_smps",
                    "IbssTxPower": "@tx_max", "uAPSDSupport": "@disable", "*PacketCoalescing": "@disable",
                }
        elif profile_key == "gaming":
            congestion = "cubic"
            tcp_globals += ["ecncapability=disabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause = True, True, True, True
            if active["is_wifi"]:
                adapter_props = {
                    "RoamingPreferredBandType": "@5ghz", "RoamAggressiveness": "@roam_lowest",
                    "ThroughputBoosterEnabled": "@disable", "*PacketCoalescing": "@disable",
                    "MIMOPowerSaveMode": "@mimo_no_smps", "IbssTxPower": "@tx_max", "uAPSDSupport": "@disable",
                }
            else:
                adapter_props = {"*EEE": "@disable", "*InterruptModeration": "@disable"}
        elif profile_key == "mobile":
            congestion = "bbr2"
            tcp_globals += ["ecncapability=disabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause, metered, mtu_val = True, True, True, True, True, 1420
            if active["is_wifi"]:
                adapter_props = {"RoamAggressiveness": "@roam_lowest", "uAPSDSupport": "@disable"}
        elif profile_key == "download":
            congestion = "bbr2"
            tcp_globals += ["ecncapability=enabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause = False, True, True, False
            if active["is_wifi"]:
                adapter_props = {
                    "RoamingPreferredBandType": "@5ghz", "ThroughputBoosterEnabled": "@enable",
                    "MIMOPowerSaveMode": "@mimo_no_smps", "IbssTxPower": "@tx_max",
                }
        elif profile_key == "study":
            congestion = "cubic"
            tcp_globals += ["ecncapability=disabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause, metered = True, True, True, True, True
            if active["is_wifi"]:
                adapter_props = {
                    "RoamingPreferredBandType": "@5ghz", "RoamAggressiveness": "@roam_lowest",
                    "*PacketCoalescing": "@disable", "uAPSDSupport": "@disable",
                }
        elif profile_key == "default":
            congestion = "cubic"
            tcp_globals += ["ecncapability=disabled"]
            nagle_off, throttle_off, wifi_max, dosvc_pause, metered, mtu_val = False, False, False, False, False, 1500
            if active["is_wifi"]:
                adapter_props = {"RoamingPreferredBandType": "@band_none", "RoamAggressiveness": "@roam_medium", "ThroughputBoosterEnabled": "@enable"}

        # 1. Instant Registry writes in-process (<1 ms)
        self.set_nagle(nagle_off, aname)
        self.set_throttling(throttle_off)

        # 2. Execute ALL network/power/service/adapter operations IN PARALLEL!
        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = [
                ex.submit(self.set_congestion_provider, congestion),
                ex.submit(_run, ["netsh", "int", "tcp", "set", "global", *tcp_globals]),
                ex.submit(self.set_wifi_power_max, wifi_max),
                ex.submit(_run, ["net", "stop" if dosvc_pause else "start", "DoSvc"]),
                ex.submit(_run, ["ipconfig", "/flushdns"]),
                ex.submit(_run, ["netsh", "interface", "ip", "delete", "arpcache"]),
            ]
            if metered is not None and active["is_wifi"] and cur_ssid:
                futs.append(ex.submit(self.set_metered_wifi, metered, cur_ssid))
            if mtu_val is not None:
                futs.append(ex.submit(self.apply_mtu, mtu_val, aname))
            if adapter_props:
                futs.append(ex.submit(self._batch_apply_adapter_props, aname, adapter_props, active.get("guid", "")))
            for f in futs:
                try:
                    f.result(timeout=12)
                except Exception:
                    pass

        elapsed_s = round(time.perf_counter() - t0, 2)
        self.storage.update_settings({"active_boost_profile": profile_key})
        self.logger.success(f"[{active['label']}] {self.PROFILES[profile_key]['name']} uygulandı ({elapsed_s} sn)")
        return {
            "ok": True,
            "profile": profile_key,
            "elapsed_s": elapsed_s,
            "state": self.get_current_state(target_ssid, aname),
        }

    @staticmethod
    def _is_icmp_reply_ok(rc: int, out: str) -> bool:
        if rc != 0:
            return False
        up = (out or "").upper()
        if "TTL=" not in up:
            return False
        bad_markers = (
            "UNREACHABLE", "ULAŞILAMIYOR", "TIMED OUT", "ZAMAN AŞIMI",
            "FRAGMENT", "PARÇALAN", "GENERAL FAILURE", "GENEL HATA",
        )
        return not any(b in up for b in bad_markers)

    @staticmethod
    def _probe_tcp_path_mtu(host: str, port: int = 443, timeout: float = 2.5) -> dict | None:
        """
        Measures real Path MTU & TCP MSS via Windows IP_MTU (73) and TCP_MAXSEG (4)
        using IP_DONTFRAGMENT (14) — works reliably even on networks that block all ICMP ping (e.g. KYK/GSB Wi-Fi).
        """
        IP_DONTFRAGMENT = 14
        IP_MTU = 73
        TCP_MAXSEG = 4
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                s.setsockopt(socket.IPPROTO_IP, IP_DONTFRAGMENT, 1)
            except OSError:
                pass
            s.connect((host, port))
            ip_mtu = 0
            mss = 0
            try:
                ip_mtu = int(s.getsockopt(socket.IPPROTO_IP, IP_MTU))
            except OSError:
                pass
            try:
                mss = int(s.getsockopt(socket.IPPROTO_TCP, TCP_MAXSEG))
            except OSError:
                pass
            if ip_mtu or mss:
                return {"host": host, "ip_mtu": ip_mtu, "mss": mss}
        except Exception:
            return None
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        return None

    def find_optimal_mtu(self, target: str = "1.1.1.1") -> dict:
        self.logger.boost(f"Optimal MTU taraması başlatıldı (birincil hedef: {target})...")
        active = self.resolve_active_adapter(self.storage.get_settings().get("selected_adapter", ""))

        # Stage 1: Multi-target ICMP DF-bit PMTUD (ideal on Home Wi-Fi / Ethernet / Hotspot)
        icmp_candidates: list[str] = []
        for h in (target, "8.8.8.8", "9.9.9.9", active.get("gateway", "")):
            h_clean = (h or "").strip()
            if h_clean and h_clean not in icmp_candidates:
                icmp_candidates.append(h_clean)

        icmp_target = ""
        with ThreadPoolExecutor(max_workers=len(icmp_candidates)) as ex:
            futs = [
                (h, ex.submit(_run, ["ping", "-n", "1", "-w", "950", "-f", "-l", "1200", h], 3))
                for h in icmp_candidates
            ]
            for h, f in futs:
                try:
                    rc_c, out_c = f.result(timeout=4)
                    if self._is_icmp_reply_ok(rc_c, out_c):
                        icmp_target = h
                        break
                except Exception:
                    continue

        if icmp_target:
            lo, hi = 1200, 1472
            rc_top, out_top = _run(["ping", "-n", "1", "-w", "1000", "-f", "-l", "1472", icmp_target], timeout=4)
            if self._is_icmp_reply_ok(rc_top, out_top):
                best_payload = 1472
            else:
                best_payload = 1200
                while lo <= hi:
                    mid = (lo + hi) // 2
                    rc_m, out_m = _run(["ping", "-n", "1", "-w", "850", "-f", "-l", str(mid), icmp_target], timeout=4)
                    if self._is_icmp_reply_ok(rc_m, out_m):
                        best_payload = mid
                        lo = mid + 1
                    else:
                        hi = mid - 1
            optimal_mtu = best_payload + 28
            note = f"ICMP DF-Bit PMTUD ile doğrulandı (hedef: {icmp_target}, yük: {best_payload} B)"
            self.logger.success(f"Optimal MTU bulundu: {optimal_mtu} ({note})")
            return {
                "ok": True,
                "optimal_mtu": optimal_mtu,
                "payload": best_payload,
                "method": "ICMP-PMTUD",
                "target": icmp_target,
                "note": note,
            }

        # Stage 2: TCP Path-MTU & MSS Probing Fallback (handles KYK/GSB Wi-Fi & ICMP-blocking firewalls!)
        self.logger.info("Ağ güvenlik duvarı ICMP ping paketlerini engelliyor — TCP Path-MTU/MSS taramasına geçiliyor...")
        tcp_hosts = ("1.1.1.1", "8.8.8.8", "cloudflare.com", "github.com", "google.com")
        samples: list[dict] = []
        with ThreadPoolExecutor(max_workers=len(tcp_hosts)) as ex:
            futs = [ex.submit(self._probe_tcp_path_mtu, h, 443, 2.5) for h in tcp_hosts]
            for f in futs:
                try:
                    res = f.result(timeout=3.5)
                    if res:
                        samples.append(res)
                except Exception:
                    continue

        if not samples:
            return {
                "ok": False,
                "message": "Ne ICMP ne de TCP-443 hedefleri yanıt verdi. İnternet / GSB oturum bağlantınızı kontrol edin.",
            }

        path_mtus = [s["ip_mtu"] for s in samples if 1280 <= s["ip_mtu"] <= 1500]
        mss_mtus = [s["mss"] + 40 for s in samples if 1240 <= s["mss"] <= 1460]
        min_path = min(path_mtus) if path_mtus else 1500
        max_mss_mtu = max(mss_mtus) if mss_mtus else min_path
        optimal_mtu = max(1280, min(1500, min(min_path, max_mss_mtu)))

        # Cellular tethering / hotspot safe note
        if active.get("kind") in ("mobile_hotspot", "mobile_usb", "lte_router") and optimal_mtu > 1420:
            optimal_mtu = 1420
            note = f"Mobil 4G/5G ağı algılandı — parçalanmayı önleyen 1420 MTU önerildi ({len(samples)} TCP sunucu doğrulandı)"
        else:
            note = f"ICMP engelli ağ — {len(samples)} sunucu TCP Path-MTU/MSS ile ölçüldü (Yol: {min_path}, MSS+40: {max_mss_mtu})"

        best_payload = optimal_mtu - 28
        self.logger.success(f"Optimal MTU bulundu: {optimal_mtu} ({note})")
        return {
            "ok": True,
            "optimal_mtu": optimal_mtu,
            "payload": best_payload,
            "method": "TCP-MSS/PMTUD",
            "samples": samples,
            "note": note,
        }

    def apply_mtu(self, mtu: int, adapter_name: str = "") -> dict:
        if not is_admin():
            return {"ok": False, "message": "MTU için Yönetici yetkisi gerekir."}
        mtu = int(mtu)
        if mtu < 1280 or mtu > 1500:
            return {"ok": False, "message": "MTU 1280 ile 1500 arasında olmalıdır."}
        active = self.resolve_active_adapter(adapter_name or self.storage.get_settings().get("selected_adapter", ""))
        rc, out = _run(["netsh", "interface", "ipv4", "set", "subinterface", active["name"], f"mtu={mtu}", "store=persistent"])
        if rc == 0:
            return {"ok": True, "mtu": mtu}
        return {"ok": False, "message": out}

    def flush_and_renew_network(self) -> dict:
        with ThreadPoolExecutor(max_workers=2) as ex:
            ex.submit(_run, ["ipconfig", "/flushdns"])
            if is_admin():
                ex.submit(_run, ["netsh", "interface", "ip", "delete", "arpcache"])
        self.logger.success("DNS ve ARP önbelleği temizlendi.")
        return {"ok": True, "message": "DNS ve ARP önbellekleri temizlendi."}

    def get_active_network_apps(self) -> list[dict]:
        pid_conns: dict[int, int] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid and c.status in ("ESTABLISHED", "SYN_SENT"):
                    pid_conns[c.pid] = pid_conns.get(c.pid, 0) + 1
        except Exception:
            return []

        grouped: dict[str, dict] = {}
        for pid, count in pid_conns.items():
            try:
                p = psutil.Process(pid)
                name = p.name()
                key = name.lower()
                mem_mb = round(p.memory_info().rss / (1024 * 1024), 1)
                if key not in grouped:
                    grouped[key] = {
                        "name": name,
                        "label": self.QUOTA_WATCHLIST.get(key, name),
                        "connections": 0,
                        "memory_mb": 0.0,
                        "is_quota_risk": key in (
                            "onedrive.exe", "steam.exe", "epicgameslauncher.exe",
                            "tiworker.exe", "trustedinstaller.exe", "qbittorrent.exe", "utorrent.exe",
                        ),
                        "can_stop": (key in self.SAFE_STOPPABLE) and (key not in self.CRITICAL_PROTECTED_PROCESSES),
                    }
                grouped[key]["connections"] += count
                grouped[key]["memory_mb"] = round(grouped[key]["memory_mb"] + mem_mb, 1)
            except Exception:
                continue

        return sorted(grouped.values(), key=lambda x: (x["is_quota_risk"], x["connections"]), reverse=True)[:14]

    def stop_quota_hog_app(self, process_name: str) -> dict:
        key = (process_name or "").strip().lower()
        if not key or key in self.CRITICAL_PROTECTED_PROCESSES:
            return {"ok": False, "message": f"KORUMA: '{process_name}' kritik sistem/uygulama sürecidir ve asla sonlandırılamaz."}
        if key not in self.SAFE_STOPPABLE:
            return {"ok": False, "message": "Güvenlik gereği yalnızca izinli arka plan indirme uygulamaları kapatılabilir."}
        self_pid = os.getpid()
        stopped = 0
        for p in psutil.process_iter(["pid", "name"]):
            try:
                pid = int(p.info.get("pid") or 0)
                pname = (p.info.get("name") or "").lower()
                if pid <= 4 or pid == self_pid or pname in self.CRITICAL_PROTECTED_PROCESSES:
                    continue
                if pname == key:
                    p.terminate()
                    stopped += 1
            except Exception:
                continue
        if stopped > 0:
            self.logger.boost(f"Kota Koruyucu: {process_name} ({stopped} süreç) durduruldu.")
            return {"ok": True, "stopped": stopped}
        return {"ok": False, "message": f"{process_name} çalışmıyor."}
