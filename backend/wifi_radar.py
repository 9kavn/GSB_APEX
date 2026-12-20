import ctypes
import ctypes.wintypes as wt
import math
import os
import re
import subprocess
import time
from collections import Counter
from pathlib import Path


# --- Native Windows WLAN API (wlanapi.dll) structures ---
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", wt.WCHAR * 256),
        ("isState", wt.DWORD),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wt.DWORD),
        ("dwIndex", wt.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", wt.ULONG),
        ("ucSSID", ctypes.c_ubyte * 32),
    ]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", wt.ULONG),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", wt.DWORD),
        ("dot11BssPhyType", wt.DWORD),
        ("lRssi", wt.LONG),
        ("uLinkQuality", wt.ULONG),
        ("bInRegDomain", wt.BOOL),
        ("usBeaconPeriod", wt.USHORT),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", wt.USHORT),
        ("ulChCenterFrequency", wt.ULONG),
        ("wlanRateSet", ctypes.c_ubyte * 256),
        ("ulIeOffset", wt.ULONG),
        ("ulIeSize", wt.ULONG),
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [
        ("dwTotalSize", wt.DWORD),
        ("dwNumberOfItems", wt.DWORD),
        ("wlanBssEntries", WLAN_BSS_ENTRY * 1),
    ]


class NDIS_OBJECT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Type", ctypes.c_ubyte),
        ("Revision", ctypes.c_ubyte),
        ("Size", ctypes.c_ushort),
    ]


class DOT11_BSSID_LIST(ctypes.Structure):
    _fields_ = [
        ("Header", NDIS_OBJECT_HEADER),
        ("uNumOfEntries", wt.ULONG),
        ("uTotalNumOfEntries", wt.ULONG),
        ("BSSIDs", (ctypes.c_ubyte * 6) * 1),
    ]


class WLAN_CONNECTION_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("wlanConnectionMode", wt.DWORD),
        ("strProfile", wt.LPCWSTR),
        ("pDot11Ssid", ctypes.POINTER(DOT11_SSID)),
        ("pDesiredBssidList", ctypes.POINTER(DOT11_BSSID_LIST)),
        ("dot11BssType", wt.DWORD),
        ("dwFlags", wt.DWORD),
    ]


PHY_MAP = {
    4: "802.11a",
    5: "802.11b",
    6: "802.11g",
    7: "802.11n",
    8: "802.11ac",
    10: "802.11ax",
    11: "802.11be",
}

OUI_VENDORS = {
    "00:fd:22": "Cisco Systems",
    "00:1b:d5": "Cisco Systems",
    "00:26:cb": "Cisco Systems",
    "cc:d8:c1": "Cisco Systems",
    "f4:cf:e2": "Cisco Systems",
    "00:24:6c": "Aruba / HPE",
    "20:4c:03": "Aruba / HPE",
    "9c:1c:12": "Aruba / HPE",
    "00:e0:fc": "Huawei",
    "28:6e:d4": "Huawei",
    "48:46:fb": "Huawei",
    "5c:7d:ae": "Huawei / Superbox",
    "44:5e:82": "ZTE / Superbox",
    "d4:6e:0e": "TP-Link",
    "50:c7:bf": "TP-Link",
    "c0:25:e9": "TP-Link",
    "f4:f2:6d": "TP-Link",
    "78:8a:20": "Ubiquiti",
    "fc:ec:da": "Ubiquiti",
    "24:5a:4c": "Ubiquiti",
    "00:27:22": "Ubiquiti",
    "2c:54:cf": "ASUS",
    "04:d4:c4": "ASUS",
    "00:19:cb": "ZyXEL",
    "5c:f4:ab": "ZyXEL",
    "50:ff:20": "Keenetic",
    "c4:ad:34": "MikroTik",
    "74:4d:28": "MikroTik",
    "ac:de:48": "Apple",
    "f0:18:98": "Apple",
    "3c:22:fb": "Apple",
    "28:cf:da": "Apple",
    "88:36:6c": "Samsung",
    "c4:42:02": "Samsung",
    "64:b8:53": "Samsung",
    "64:cc:2e": "Xiaomi",
    "78:11:dc": "Xiaomi",
    "28:e3:1f": "Xiaomi",
    "34:ce:00": "Xiaomi",
    "00:18:0a": "Cisco Meraki",
    "e0:cb:bc": "Cisco Meraki",
    "c0:c5:20": "Ruckus Wireless",
    "58:b6:33": "Ruckus Wireless",
    "cc:2d:21": "Tenda",
    "c8:3a:35": "Tenda",
    "b0:be:76": "TP-Link",
    "ec:08:6b": "TP-Link",
    "98:da:c4": "TP-Link",
    "00:1c:f0": "D-Link",
    "1c:7e:e5": "D-Link",
    "a0:04:60": "Netgear",
    "c4:04:15": "Netgear",
    "88:41:fc": "AirTies",
    "18:28:61": "AirTies",
    "9c:2e:a1": "Xiaomi",
    "b4:bf:f6": "Samsung",
    "a8:7c:01": "Samsung",
    "d0:c5:f3": "Apple",
    "7c:d1:c3": "Apple",
    "00:09:0f": "Fortinet",
    "70:4c:a5": "Fortinet",
    "90:6c:ac": "Fortinet",
    "5c:5b:35": "Juniper / Mist",
    "d4:20:b0": "Juniper / Mist",
    "00:04:56": "Cambium Networks",
    "bc:a9:93": "Cambium Networks",
    "6c:3b:6b": "MikroTik",
    "48:8f:5a": "MikroTik",
    "dc:2c:6e": "MikroTik",
    "00:1a:1e": "Aruba / HPE",
    "24:de:c6": "Aruba / HPE",
    "70:3a:0e": "Aruba / HPE",
    "00:23:69": "Cisco Systems",
    "70:db:98": "Cisco Systems",
    "68:ca:e4": "Cisco Systems",
    "a4:93:4c": "Cisco Systems",
    "3c:57:31": "Cisco Systems",
    "80:e0:1d": "Cisco Systems",
    "00:1e:10": "Huawei",
    "04:c0:6f": "Huawei",
    "54:25:ea": "Huawei",
    "e4:68:a3": "Huawei",
    "78:d2:94": "Netgear",
    "28:80:88": "Netgear",
    "14:cc:20": "TP-Link",
    "98:48:27": "TP-Link",
    "ac:84:c6": "TP-Link",
    "b0:95:75": "TP-Link",
    "50:d4:f7": "TP-Link",
    "38:d5:47": "ASUS",
    "f8:32:e4": "ASUS",
    "08:60:6e": "ASUS",
    "e8:9f:80": "Keenetic",
    "2c:91:ab": "AVM Fritz!Box",
    "30:b5:c2": "TP-Link",
    "2c:c8:1b": "MikroTik",
    "b8:69:f4": "MikroTik",
    "3c:a6:f6": "Apple",
    "a4:83:e7": "Apple",
    "f4:5c:89": "Apple",
    "dc:a9:04": "Apple",
    "78:4f:43": "Apple",
    "5c:1d:d9": "Samsung",
    "d0:22:be": "Samsung",
    "ec:9b:f3": "Samsung",
    "c0:bd:d1": "Samsung",
    "50:8f:4c": "Xiaomi",
    "fc:64:ba": "Xiaomi",
    "8c:be:be": "Xiaomi",
    "c8:28:32": "Xiaomi",
    "e0:dc:ff": "Xiaomi",
    "3c:bd:d8": "Google Pixel",
    "f4:f5:d8": "Google Pixel",
    "94:eb:2c": "Google Pixel",
    "2c:be:eb": "Nothing Phone",
    "a4:50:46": "Xiaomi / Redmi",
    "74:23:44": "Xiaomi / Redmi",
    "c0:9f:05": "OPPO",
    "a8:1b:5a": "OPPO",
    "94:65:2d": "OnePlus",
    "ac:37:43": "HTC / OnePlus",
    "4c:63:71": "Huawei / Honor",
    "00:18:de": "Intel",
    "a0:4f:52": "Intel",
    "00:e0:4c": "Realtek",
    "00:0c:43": "MediaTek",
    "04:92:26": "ASUS",
    "c8:60:00": "ASUS",
    "74:da:38": "Edimax",
    "00:1f:33": "Netgear",
    "28:c6:8e": "Netgear",
    "e8:fc:af": "Netgear",
    "00:26:5a": "D-Link",
    "28:10:7b": "D-Link",
    "f0:7d:68": "D-Link",
    "00:0f:cc": "ZTE",
    "34:4b:50": "ZTE",
    "cc:1a:fa": "ZTE",
    "ec:8a:4c": "ZTE",
}

# Strictly phone hotspots (NOT Superbox / fixed LTE home routers!)
PHONE_HOTSPOT_HINTS = (
    "iphone", "ipad", "androidap", "android", "galaxy", "samsung", "xiaomi", "redmi",
    "poco", "honor", "oppo", "realme", "vivo", "oneplus", "pixel", "hotspot", "phone", "telefon",
)

# Fixed 4.5G/5G cellular routers & ISP home modems (NEVER tagged as phone hotspot)
FIXED_LTE_ROUTER_HINTS = ("superbox", "redbox", "magnet", "airbox", "flybox", "4.5g", "5g_cpe")
FIXED_HOME_ROUTER_HINTS = ("superonline", "turknet", "ttnet", "turktelekom", "vodafone", "kablonet", "tp-link", "zyxel", "keenetic", "asus", "tenda", "mercusys", "huawei", "airties")


def _freq_to_channel(freq_khz: int) -> tuple[str, int]:
    mhz = freq_khz // 1000
    if 2412 <= mhz <= 2472:
        return "2.4 GHz", (mhz - 2407) // 5
    if mhz == 2484:
        return "2.4 GHz", 14
    if 5180 <= mhz <= 5885:
        return "5 GHz", (mhz - 5000) // 5
    if mhz >= 5955:
        return "6 GHz", (mhz - 5950) // 5
    return ("5 GHz" if mhz >= 5000 else "2.4 GHz"), 0


def _lookup_vendor(bssid: str, ssid: str = "") -> tuple[str, bool]:
    parts = (bssid or "").lower().split(":")
    if len(parts) < 3:
        return "Bilinmiyor", False
    prefix = ":".join(parts[:3])
    sl = (ssid or "").lower()
    if "superbox" in sl:
        return OUI_VENDORS.get(prefix, "Turkcell Superbox"), False
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix], False
    try:
        is_local = bool(int(parts[0], 16) & 0x02)
        if is_local:
            return "Yerel / Rastgele MAC", True
    except ValueError:
        pass
    return "Standart AP", False


def _classify_ap(ssid: str, is_local_mac: bool, target_ssid: str) -> tuple[bool, bool, bool]:
    """Returns (is_gsb, is_lte_router, is_hotspot) accurately separating Superbox from phone hotspots."""
    sl = (ssid or "").lower()
    is_gsb = (target_ssid.lower() in sl) or ("gsb" in sl)
    if is_gsb:
        return True, False, False
    is_lte_router = any(h in sl for h in FIXED_LTE_ROUTER_HINTS)
    if is_lte_router:
        return False, True, False
    is_fixed_home = any(h in sl for h in FIXED_HOME_ROUTER_HINTS)
    if is_fixed_home:
        return False, False, False
    is_hotspot = any(h in sl for h in PHONE_HOTSPOT_HINTS) or is_local_mac
    return False, False, is_hotspot


def _estimate_distance_m(rssi: int, band: str) -> tuple[float, str]:
    """Honest indoor RF proximity estimator: returns (approx_m_for_sorting, honest_range_label)."""
    r = int(rssi)
    if r >= -52:
        return 3.0, "Çok Yakın (<4m)"
    if r >= -64:
        return 7.0, "Yakın (4–9m)"
    if r >= -75:
        return 14.0, "Orta (9–18m)"
    if r >= -85:
        return 24.0, "Uzak (18–30m)"
    return 35.0, "Çok Uzak (30m+)"


def _resolve_sys_bin(cmd: list[str]) -> list[str]:
    if not cmd:
        return cmd
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    mapping = {
        "netsh": sys32 / "netsh.exe",
        "powershell": sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe",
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


def _run_hidden(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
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


class WifiRadarEngine:
    """
    Dual-Engine RF Wi-Fi Radar (Native wlanapi.dll WlanGetNetworkBssList + netsh BSS Load merge + 5-min Dual-Band Cache):
    - Accurately separates GSB Wi-Fi, Fixed 4.5G/5G Routers (Superbox), Home Routers, and Phone Hotspots
    - Merges live 2.4 GHz + 5 GHz + 6 GHz beacons with rolling 300s cache so 2.4 GHz APs don't vanish during 5 GHz partial scans
    """

    CACHE_TTL_SEC = 900.0  # 15-minute building-wide RF map memory (keeps weak distant APs visible!)

    def __init__(self, logger):
        self.logger = logger
        self._wlanapi = None
        try:
            self._wlanapi = ctypes.windll.wlanapi
        except Exception:
            self._wlanapi = None
        self._bssid_cache: dict[str, dict] = {}
        self.last_scan: dict = {
            "interface": {}, "aps": [], "channels": {"band_24": [], "band_5": []},
            "recommended": None, "gsb_count": 0, "total_count": 0,
            "count_24": 0, "count_5": 0, "hotspot_count": 0, "lte_count": 0,
            "band24_note": "",
        }

    def _open_wlan_handle(self):
        if not self._wlanapi:
            return None, None
        negotiated, handle = wt.DWORD(), wt.HANDLE()
        if self._wlanapi.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle)) != 0:
            return None, None
        iface_list_ptr = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        if self._wlanapi.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list_ptr)) != 0 or not iface_list_ptr:
            self._wlanapi.WlanCloseHandle(handle, None)
            return None, None
        try:
            if iface_list_ptr.contents.dwNumberOfItems == 0:
                self._wlanapi.WlanCloseHandle(handle, None)
                return None, None
            guid = GUID()
            ctypes.memmove(ctypes.byref(guid), ctypes.byref(iface_list_ptr.contents.InterfaceInfo[0].InterfaceGuid), ctypes.sizeof(GUID))
            return handle, guid
        finally:
            self._wlanapi.WlanFreeMemory(iface_list_ptr)

    def _wait_for_scan_complete(self, handle, guid, ssid_bytes: bytes | None = None, timeout: float = 3.2) -> bool:
        """Triggers WlanScan and waits on Windows kernel scan_complete event for fast, complete band discovery."""
        import threading
        done_evt = threading.Event()

        class WLAN_NOTIFICATION_DATA(ctypes.Structure):
            _fields_ = [
                ("NotificationSource", wt.DWORD),
                ("NotificationCode", wt.DWORD),
                ("InterfaceGuid", GUID),
                ("dwDataSize", wt.DWORD),
                ("pData", ctypes.c_void_p),
            ]

        CALLBACK_TYPE = ctypes.WINFUNCTYPE(None, ctypes.POINTER(WLAN_NOTIFICATION_DATA), ctypes.c_void_p)

        def _cb(data_ptr, _ctx):
            try:
                if data_ptr and data_ptr.contents.NotificationCode in (7, 8):  # scan_complete=7, scan_fail=8
                    done_evt.set()
            except Exception:
                pass

        cb_ref = CALLBACK_TYPE(_cb)
        prev_src = wt.DWORD()
        reg_ok = False
        try:
            rc_reg = self._wlanapi.WlanRegisterNotification(handle, 0x00000008, True, cb_ref, None, None, ctypes.byref(prev_src))
            reg_ok = (rc_reg == 0)
            ssid_ptr = None
            if ssid_bytes:
                s = DOT11_SSID()
                b = ssid_bytes[:32]
                s.uSSIDLength = len(b)
                for i, ch in enumerate(b):
                    s.ucSSID[i] = ch
                ssid_ptr = ctypes.byref(s)
            rc_scan = self._wlanapi.WlanScan(handle, ctypes.byref(guid), ssid_ptr, None, None)
            if rc_scan != 0:
                return False
            if reg_ok:
                done_evt.wait(timeout=timeout)
            else:
                time.sleep(min(timeout, 2.0))
            return True
        except Exception:
            return False
        finally:
            if reg_ok:
                try:
                    self._wlanapi.WlanRegisterNotification(handle, 0, True, None, None, None, ctypes.byref(prev_src))
                except Exception:
                    pass

    def _run_winrt_deep_scan(self) -> dict[str, dict]:
        """WinRT WiFiAdapter.ScanAsync() deep pass — mirrors Windows' own Wi-Fi flyout to capture maximum distant 2.4/5 GHz APs."""
        ps = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
            "$opM = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
            "$acM = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]; "
            "[Windows.Devices.WiFi.WiFiAdapter, Windows.Devices.WiFi, ContentType=WindowsRuntime] | Out-Null; "
            "$t = $opM.MakeGenericMethod([System.Collections.Generic.IReadOnlyList[Windows.Devices.WiFi.WiFiAdapter]]).Invoke($null, @([Windows.Devices.WiFi.WiFiAdapter]::FindAllAdaptersAsync())); "
            "$t.Wait(4000) | Out-Null; $ads = $t.Result; "
            "if ($ads -and $ads.Count -gt 0) { "
            "$ad = $ads[0]; $ta = $acM.Invoke($null, @($ad.ScanAsync())); $ta.Wait(5000) | Out-Null; "
            "foreach ($n in $ad.NetworkReport.AvailableNetworks) { "
            "Write-Output \"$($n.Ssid)|$($n.Bssid)|$($n.ChannelCenterFrequencyInKilohertz)|$($n.NetworkRssiInDecibelMilliwatts)|$($n.PhyKind)\" } }"
        )
        rc, out = _run_hidden(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=9)
        found: dict[str, dict] = {}
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) < 5:
                    continue
                ssid, bssid, f_khz, rssi_s, phy = [p.strip() for p in parts[:5]]
                mac = bssid.lower()
                if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
                    continue
                try:
                    band, ch = _freq_to_channel(int(f_khz))
                    rssi = int(float(rssi_s))
                    sig = max(1, min(100, int((rssi + 100) * 2)))
                except Exception:
                    continue
                phy_str = {"Eht": "802.11be", "HE": "802.11ax", "Vht": "802.11ac", "HT": "802.11n", "Erp": "802.11g", "Ofdm": "802.11a"}.get(phy, phy)
                found[mac] = {
                    "ssid": ssid or "(Gizli Ağ)", "bssid": mac, "signal": sig, "rssi": rssi,
                    "band": band, "channel": ch, "freq_mhz": int(f_khz) // 1000, "radio": phy_str,
                }
        return found

    def trigger_active_scan(self, target_ssid: str = "GSBWIFI", deep: bool = False) -> dict[str, dict]:
        """Event-driven kernel WlanScan (+ optional WinRT deep building sweep for maximum range)."""
        handle, guid = self._open_wlan_handle()
        winrt_extra: dict[str, dict] = {}
        if handle:
            try:
                self._wait_for_scan_complete(handle, guid, None, timeout=3.0)
                if deep and target_ssid:
                    self._wait_for_scan_complete(handle, guid, target_ssid.encode("utf-8"), timeout=2.5)
            finally:
                self._wlanapi.WlanCloseHandle(handle, None)
        if deep:
            winrt_extra = self._run_winrt_deep_scan()
        return winrt_extra

    def _read_native_bss_list(self) -> dict[str, dict]:
        """Reads raw IEEE 802.11 BSS entries directly from wlanapi.dll WlanGetNetworkBssList."""
        found: dict[str, dict] = {}
        self._last_location_denied = False
        handle, guid = self._open_wlan_handle()
        if not handle:
            return found
        try:
            bss_ptr = ctypes.POINTER(WLAN_BSS_LIST)()
            rc = self._wlanapi.WlanGetNetworkBssList(handle, ctypes.byref(guid), None, 3, False, None, ctypes.byref(bss_ptr))
            if rc == 5:  # ERROR_ACCESS_DENIED (Windows 11 24H2+ Location Services disabled)
                self._last_location_denied = True
            elif rc == 0 and bss_ptr:
                n = bss_ptr.contents.dwNumberOfItems
                base = ctypes.addressof(bss_ptr.contents.wlanBssEntries)
                sz = ctypes.sizeof(WLAN_BSS_ENTRY)
                for i in range(n):
                    e = WLAN_BSS_ENTRY.from_address(base + i * sz)
                    mac = ":".join(f"{x:02x}" for x in e.dot11Bssid).lower()
                    ssid = bytes(e.dot11Ssid.ucSSID[:e.dot11Ssid.uSSIDLength]).decode("utf-8", errors="replace").strip()
                    band, ch = _freq_to_channel(int(e.ulChCenterFrequency))
                    sig = max(1, min(100, int(e.uLinkQuality)))
                    rssi = int(e.lRssi) if -110 <= int(e.lRssi) <= -10 else int((sig / 2) - 100)
                    found[mac] = {
                        "ssid": ssid or "(Gizli Ağ)",
                        "bssid": mac,
                        "signal": sig,
                        "rssi": rssi,
                        "band": band,
                        "channel": ch,
                        "freq_mhz": int(e.ulChCenterFrequency) // 1000,
                        "radio": PHY_MAP.get(int(e.dot11BssPhyType), "802.11"),
                    }
                self._wlanapi.WlanFreeMemory(bss_ptr)
        except Exception:
            pass
        finally:
            self._wlanapi.WlanCloseHandle(handle, None)
        return found

    def get_current_interface(self) -> dict:
        rc, out = _run_hidden(["netsh", "wlan", "show", "interfaces"])
        info = {
            "name": "Wi-Fi", "description": "", "guid": "", "state": "disconnected",
            "ssid": "", "bssid": "", "band": "", "channel": 0, "radio": "",
            "rx_rate": 0, "tx_rate": 0, "signal": 0, "rssi": -100, "profile": "",
        }
        if rc != 0:
            return info
        for line in out.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl, v = k.strip().lower(), v.strip()
            if kl in ("name", "ad") and not info["description"]:
                info["name"] = v
            elif kl in ("description", "açıklama"):
                info["description"] = v
            elif kl == "guid":
                info["guid"] = v
            elif kl in ("state", "durum"):
                info["state"] = "connected" if ("connect" in v.lower() or "bağl" in v.lower()) and "dis" not in v.lower() and "kesil" not in v.lower() else "disconnected"
            elif kl == "ssid":
                info["ssid"] = v
            elif kl in ("ap bssid", "bssid"):
                info["bssid"] = v.lower()
            elif kl in ("band", "bant"):
                info["band"] = v
            elif kl in ("channel", "kanal"):
                m = re.search(r"\d+", v)
                if m:
                    info["channel"] = int(m.group(0))
            elif kl in ("radio type", "radyo türü"):
                info["radio"] = v
            elif "receive rate" in kl or "alma hızı" in kl:
                m = re.search(r"[\d.]+", v)
                if m:
                    info["rx_rate"] = float(m.group(0))
            elif "transmit rate" in kl or "iletme hızı" in kl:
                m = re.search(r"[\d.]+", v)
                if m:
                    info["tx_rate"] = float(m.group(0))
            elif kl in ("signal", "sinyal"):
                m = re.search(r"\d+", v)
                if m:
                    info["signal"] = int(m.group(0))
            elif kl == "rssi":
                m = re.search(r"-?\d+", v)
                if m:
                    info["rssi"] = int(m.group(0))
            elif kl in ("profile", "profil"):
                info["profile"] = v
        if info["rssi"] == -100 and info["signal"] > 0:
            info["rssi"] = int((info["signal"] / 2) - 100)
        return info

    def _score_ap(self, ap: dict, channel_counts: Counter) -> int:
        sig = max(0, min(100, ap.get("signal", 0)))
        band = ap.get("band", "")
        radio = (ap.get("radio") or "").lower()
        util = ap.get("utilization")
        stations = ap.get("stations")
        ch = ap.get("channel", 0)

        score = (sig / 100.0) * 38.0
        if "6" in band:
            score += 24.0
        elif "5" in band:
            score += 22.0 if sig >= 30 else 12.0
        else:
            score += 6.0

        if "be" in radio:
            score += 12.0
        elif "ax" in radio:
            score += 11.0
        elif "ac" in radio:
            score += 10.0
        elif "n" in radio:
            score += 5.0
        else:
            score += 1.0

        if util is not None:
            score += max(0.0, (1.0 - (util / 100.0)) * 16.0)
        else:
            score += 9.0

        if stations is not None:
            score += max(0.0, 6.0 - min(6.0, stations * 0.45))
        else:
            score += 3.5

        same_ch = channel_counts.get((band, ch), 1)
        score += max(0.0, 4.0 - max(0, same_ch - 1) * 1.1)
        return max(1, min(100, int(round(score))))

    def scan(self, active: bool = False, target_ssid: str = "GSBWIFI", deep: bool = False) -> dict:
        winrt_map: dict[str, dict] = {}
        if active or deep:
            self.logger.info(
                "Maksimum Menzil 2-Pass Derin Bina RF Taraması başlatıldı (WlanScan x2 + Directed Probe + WinRT 2.4/5 GHz)..."
                if deep else "Aktif RF taraması başlatıldı (Event-Driven WlanScan)..."
            )
            winrt_map = self.trigger_active_scan(target_ssid, deep=deep)
            if deep:
                # 2nd long-range hardware RF sweep catches intermittent weak -88..-95 dBm beacons across floors/corridors
                time.sleep(0.45)
                extra_map = self._read_native_bss_list()
                for mac, ap_e in extra_map.items():
                    if mac not in winrt_map:
                        winrt_map[mac] = ap_e
                winrt_pass2 = self.trigger_active_scan(target_ssid, deep=False)
                for mac, ap_e in winrt_pass2.items():
                    if mac not in winrt_map:
                        winrt_map[mac] = ap_e

        now = time.time()
        iface = self.get_current_interface()

        # Source 1: Native wlanapi.dll raw BSS list (exact dBm RSSI + MHz center frequency)
        native_map = self._read_native_bss_list()
        for mac, wr in winrt_map.items():
            if mac not in native_map:
                native_map[mac] = wr

        # Source 2: netsh wlan show networks mode=bssid (BSS Load Stations, Channel Utilization %, Auth)
        rc, out = _run_hidden(["netsh", "wlan", "show", "networks", "mode=bssid"])
        out_low = (out or "").lower()
        location_denied = bool(getattr(self, "_last_location_denied", False)) or any(
            k in out_low for k in (
                "location permission", "konum izni", "ms-settings:privacy-location",
                "location services", "konum hizmetleri", "access is denied", "erişim engellendi",
            )
        )
        live_map: dict[str, dict] = {}
        if rc == 0:
            cur_ssid, cur_auth, cur_enc, cur_ap = "", "", "", None
            for raw_line in out.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                m_ssid = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line, re.I)
                if m_ssid:
                    if cur_ap:
                        live_map[cur_ap["bssid"]] = cur_ap
                        cur_ap = None
                    cur_ssid, cur_auth, cur_enc = m_ssid.group(1).strip(), "", ""
                    continue
                if line.lower().startswith(("authentication", "kimlik doğrulama")):
                    cur_auth = line.split(":", 1)[1].strip()
                    continue
                if line.lower().startswith(("encryption", "şifreleme")):
                    cur_enc = line.split(":", 1)[1].strip()
                    continue
                m_bssid = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-f:]{17})", line, re.I)
                if m_bssid:
                    if cur_ap:
                        live_map[cur_ap["bssid"]] = cur_ap
                    cur_ap = {
                        "ssid": cur_ssid or "(Gizli Ağ)",
                        "bssid": m_bssid.group(1).lower(),
                        "auth": cur_auth,
                        "encryption": cur_enc,
                        "signal": 0, "rssi": -100, "radio": "", "band": "", "channel": 0,
                        "stations": None, "utilization": None,
                    }
                    continue
                if cur_ap is None or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl, v = k.strip().lower(), v.strip()
                if kl in ("signal", "sinyal"):
                    m = re.search(r"\d+", v)
                    if m:
                        cur_ap["signal"] = int(m.group(0))
                        cur_ap["rssi"] = int((cur_ap["signal"] / 2) - 100)
                elif kl in ("radio type", "radyo türü"):
                    cur_ap["radio"] = v
                elif kl in ("band", "bant"):
                    cur_ap["band"] = v
                elif kl in ("channel", "kanal"):
                    m = re.search(r"\d+", v)
                    if m:
                        cur_ap["channel"] = int(m.group(0))
                elif "connected stations" in kl or "bağlı istasyon" in kl:
                    m = re.search(r"\d+", v)
                    if m:
                        cur_ap["stations"] = int(m.group(0))
                elif "channel utilization" in kl or "kanal kullanım" in kl:
                    m_pct = re.search(r"\((\d+)\s*%\)", v)
                    if m_pct:
                        cur_ap["utilization"] = int(m_pct.group(1))
                    else:
                        m_raw = re.search(r"\d+", v)
                        if m_raw:
                            cur_ap["utilization"] = min(100, int(round(int(m_raw.group(0)) * 100 / 255)))
            if cur_ap:
                live_map[cur_ap["bssid"]] = cur_ap

        # Merge Native BSS entries with netsh entries (native provides exact dBm RSSI and hidden 2.4/5 GHz beacons!)
        for mac, nat in native_map.items():
            if mac in live_map:
                live_map[mac]["rssi"] = nat["rssi"]
                if not live_map[mac]["band"]:
                    live_map[mac]["band"] = nat["band"]
                if not live_map[mac]["channel"]:
                    live_map[mac]["channel"] = nat["channel"]
                if not live_map[mac]["radio"]:
                    live_map[mac]["radio"] = nat["radio"]
            else:
                live_map[mac] = {
                    **nat,
                    "auth": "Open" if "gsb" in nat["ssid"].lower() else "WPA2/WPA3",
                    "encryption": "",
                    "stations": None,
                    "utilization": None,
                }

        # Update rolling 10-minute building RF map + track peak signal & frequency MHz
        for mac, ap in live_map.items():
            prev = self._bssid_cache.get(mac)
            ap["_seen_at"] = now
            ap["is_cached"] = False
            ap["peak_signal"] = max(ap.get("signal", 0), prev.get("peak_signal", 0) if prev else 0)
            self._bssid_cache[mac] = dict(ap)

        # Prune stale cache older than CACHE_TTL_SEC
        for mac in list(self._bssid_cache.keys()):
            if (now - self._bssid_cache[mac].get("_seen_at", 0)) > self.CACHE_TTL_SEC:
                del self._bssid_cache[mac]

        # Build final AP list combining live + recent cached APs
        aps: list[dict] = []
        for mac, raw_ap in self._bssid_cache.items():
            ap = dict(raw_ap)
            ap["is_cached"] = mac not in live_map
            ap["age_sec"] = int(max(0, now - ap.get("_seen_at", now)))
            ap.pop("_seen_at", None)
            if not ap.get("band"):
                ap["band"] = "5 GHz" if ap.get("channel", 0) > 14 else "2.4 GHz"
            ap["is_connected"] = bool(iface["bssid"] and ap["bssid"] == iface["bssid"])
            vendor, is_local_mac = _lookup_vendor(ap["bssid"], ap["ssid"])
            ap["vendor"] = vendor
            is_gsb, is_lte, is_hotspot = _classify_ap(ap["ssid"], is_local_mac, target_ssid)
            ap["is_gsb"] = is_gsb
            ap["is_lte_router"] = is_lte
            ap["is_hotspot"] = is_hotspot
            dist_m, dist_lbl = _estimate_distance_m(ap["rssi"], ap["band"])
            ap["distance_m"] = dist_m
            ap["range_label"] = dist_lbl
            ap["snr_db"] = max(0, int(ap["rssi"]) - (-95))  # Estimated SNR above -95 dBm indoor noise floor
            aps.append(ap)

        ch_counts = Counter((a["band"], a["channel"]) for a in aps)
        for ap in aps:
            ap["co_channel_aps"] = ch_counts[(ap["band"], ap["channel"])]
            ap["score"] = self._score_ap(ap, ch_counts)

        aps.sort(key=lambda x: (x["score"], x["signal"]), reverse=True)

        gsb_aps = [a for a in aps if a["is_gsb"]]
        aps_5 = [a for a in aps if "5" in a["band"] or "6" in a["band"]]
        aps_24 = [a for a in aps if "2.4" in a["band"]]
        hotspots = [a for a in aps if a["is_hotspot"]]
        lte_routers = [a for a in aps if a["is_lte_router"]]

        recommended = gsb_aps[0] if gsb_aps else (aps[0] if aps else None)
        for ap in aps:
            ap["is_recommended"] = bool(recommended and ap["bssid"] == recommended["bssid"])

        band24_note = ""
        if len(aps_24) == 0 and active and iface.get("state") == "connected" and "5" in (iface.get("band") or ""):
            band24_note = (
                "Aktif taramada 2.4 GHz sinyali raporlanmadı (Intel Wi-Fi kartı yoğun 5 GHz akışta 2.4 GHz taramasını erteleyebilir — birkaç saniye sonra tekrar Aktif RF Tara deneyin)."
            )

        ch_24_map: dict[int, dict] = {}
        ch_5_map: dict[int, dict] = {}
        for ap in aps:
            c = ap["channel"]
            if c <= 0:
                continue
            target_map = ch_5_map if ("5" in ap["band"] or "6" in ap["band"]) else ch_24_map
            entry = target_map.setdefault(c, {"channel": c, "count": 0, "max_signal": 0, "ssids": []})
            entry["count"] += 1
            entry["max_signal"] = max(entry["max_signal"], ap["signal"])
            if len(entry["ssids"]) < 4:
                entry["ssids"].append({"ssid": ap["ssid"], "signal": ap["signal"], "is_gsb": ap["is_gsb"], "is_connected": ap["is_connected"]})

        # Best least-congested non-overlapping channels — NEVER fabricate a channel when a band had 0 scanned APs!
        best_ch_24 = min((1, 6, 11), key=lambda c: sum(1 for a in aps_24 if abs(a["channel"] - c) <= 2)) if aps_24 else None
        best_ch_5 = min((36, 40, 44, 48, 149, 153, 157, 161), key=lambda c: sum(1 for a in aps_5 if a["channel"] == c)) if aps_5 else None

        location_note = ""
        if location_denied and len(aps) == 0:
            location_note = (
                "Windows 11 Konum İzni kapalı olduğu için Wi-Fi taraması engelleniyor. "
                "Ayarlar → Gizlilik ve güvenlik → Konum (ve 'Masaüstü uygulamalarının konumunuza erişmesine izin ver') seçeneğini açıp tekrar tarayın."
            )
            self.logger.warn("RF Radar engellendi: Windows Konum İzni kapalı (ms-settings:privacy-location).")
        no_wifi_adapter = (len(aps) == 0 and not location_denied and not iface.get("description") and not iface.get("guid"))

        ch24_txt = f"Ch {best_ch_24}" if best_ch_24 is not None else "veri yok"
        ch5_txt = f"Ch {best_ch_5}" if best_ch_5 is not None else "veri yok"
        self.logger.info(
            f"RF Tarama: {len(aps)} AP ({len(gsb_aps)} GSB • {len(aps_5)}x 5GHz • {len(aps_24)}x 2.4GHz • {len(lte_routers)}x 4.5G/5G Modem • {len(hotspots)}x Hotspot) | En Boş Kanal: 2.4G {ch24_txt} / 5G {ch5_txt}"
        )
        self.last_scan = {
            "interface": iface,
            "aps": aps,
            "gsb_count": len(gsb_aps),
            "total_count": len(aps),
            "count_5": len(aps_5),
            "count_24": len(aps_24),
            "hotspot_count": len(hotspots),
            "lte_count": len(lte_routers),
            "recommended": recommended,
            "best_ch_24": best_ch_24,
            "best_ch_5": best_ch_5,
            "band24_note": band24_note,
            "location_denied": bool(location_denied and len(aps) == 0),
            "location_note": location_note,
            "no_wifi_adapter": no_wifi_adapter,
            "channels": {
                "band_24": [ch_24_map[k] for k in sorted(ch_24_map.keys())],
                "band_5": [ch_5_map[k] for k in sorted(ch_5_map.keys())],
            },
        }
        return self.last_scan

    def connect_to_bssid(self, ssid: str, bssid: str) -> dict:
        bssid_clean = (bssid or "").strip().lower()
        ssid_clean = (ssid or "GSBWIFI").strip()
        if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", bssid_clean):
            return {"ok": False, "message": "Geçersiz BSSID formatı."}

        rc_prof, prof_out = _run_hidden(["netsh", "wlan", "show", "profiles"])
        if ssid_clean.lower() not in prof_out.lower():
            return {"ok": False, "message": f"'{ssid_clean}' için Windows Wi-Fi profili yok. Önce Windows Wi-Fi'dan şifresiyle 1 kez bağlanın."}

        handle, guid = self._open_wlan_handle()
        if not handle:
            rc, _ = _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}", f"ssid={ssid_clean}"])
            return {"ok": rc == 0, "message": "Standart SSID bağlantısı denendi."}

        try:
            mac_bytes = bytes(int(x, 16) for x in bssid_clean.split(":"))
            bssid_list = DOT11_BSSID_LIST()
            bssid_list.Header.Type = 0x80
            bssid_list.Header.Revision = 1
            bssid_list.Header.Size = ctypes.sizeof(DOT11_BSSID_LIST)
            bssid_list.uNumOfEntries = 1
            bssid_list.uTotalNumOfEntries = 1
            for i in range(6):
                bssid_list.BSSIDs[0][i] = mac_bytes[i]

            dot11_ssid = DOT11_SSID()
            ssid_bytes = ssid_clean.encode("utf-8")[:32]
            dot11_ssid.uSSIDLength = len(ssid_bytes)
            for i, b in enumerate(ssid_bytes):
                dot11_ssid.ucSSID[i] = b

            params = WLAN_CONNECTION_PARAMETERS()
            params.wlanConnectionMode = 0
            params.strProfile = ssid_clean
            params.pDot11Ssid = ctypes.pointer(dot11_ssid)
            params.pDesiredBssidList = ctypes.pointer(bssid_list)
            params.dot11BssType = 1
            params.dwFlags = 0

            self.logger.info(f"Hedef modeme bağlanılıyor: {ssid_clean} ({bssid_clean})...")
            res = self._wlanapi.WlanConnect(handle, ctypes.byref(guid), ctypes.byref(params), None)
            if res != 0:
                _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}"])
                return {"ok": False, "message": f"BSSID kilidi başarısız (kod {res}), standart profil denendi."}

            for _ in range(9):
                time.sleep(0.45)
                cur = self.get_current_interface()
                if cur["state"] == "connected" and cur["bssid"] == bssid_clean:
                    self.logger.success(f"Hedef modeme kilitlenildi: {ssid_clean} ({bssid_clean}, {cur['band']}, %{cur['signal']})")
                    return {"ok": True, "interface": cur, "message": f"{bssid_clean} modemine bağlanıldı."}

            cur = self.get_current_interface()
            if cur["state"] == "connected":
                return {"ok": True, "interface": cur, "message": f"Bağlandı: {cur['ssid']} ({cur['bssid']})"}
            return {"ok": False, "interface": cur, "message": "Bağlantı doğrulaması zaman aşımına uğradı."}
        finally:
            self._wlanapi.WlanCloseHandle(handle, None)

    def has_wlan_profile(self, ssid: str) -> bool:
        ssid_clean = (ssid or "").strip()
        if not ssid_clean:
            return False
        rc, out = _run_hidden(["netsh", "wlan", "show", "profiles"])
        if rc != 0:
            return False
        for line in out.splitlines():
            if ":" in line:
                val = line.split(":", 1)[1].strip()
                if val.lower() == ssid_clean.lower():
                    return True
        return False

    def ensure_open_gsb_profile(self, ssid: str = "GSBWIFI") -> bool:
        """Creates an Open (Captive-Portal) Windows WLAN profile for GSB Wi-Fi if missing."""
        ssid_clean = re.sub(r"[^A-Za-z0-9 _\-\.]", "", (ssid or "GSBWIFI").strip())
        if not ssid_clean or "gsb" not in ssid_clean.lower():
            return False
        if self.has_wlan_profile(ssid_clean):
            return True
        import tempfile
        xml = (
            '<?xml version="1.0"?>\n'
            '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
            f"  <name>{ssid_clean}</name>\n"
            "  <SSIDConfig><SSID>"
            f"<name>{ssid_clean}</name>"
            "</SSID></SSIDConfig>\n"
            "  <connectionType>ESS</connectionType>\n"
            "  <connectionMode>manual</connectionMode>\n"
            "  <MSM><security><authEncryption>"
            "<authentication>open</authentication>"
            "<encryption>none</encryption>"
            "<useOneX>false</useOneX>"
            "</authEncryption></security></MSM>\n"
            "</WLANProfile>\n"
        )
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as fh:
                fh.write(xml)
                tmp_path = Path(fh.name)
            rc, _ = _run_hidden(["netsh", "wlan", "add", "profile", f"filename={tmp_path}", "user=current"])
            return rc == 0
        except Exception:
            return False
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except Exception:
                    pass

    @staticmethod
    def _get_wifi_ipv4(iface_name: str = "Wi-Fi") -> str:
        """Returns active non-APIPA IPv4 address for the Wi-Fi adapter, or empty string."""
        import socket
        import psutil
        try:
            addrs_map = psutil.net_if_addrs()
            target_l = (iface_name or "Wi-Fi").lower()
            candidates = [k for k in addrs_map if k.lower() == target_l]
            if not candidates:
                candidates = [k for k in addrs_map if any(w in k.lower() for w in ("wi-fi", "wlan", "kablosuz"))]
            for cname in candidates:
                for a in addrs_map.get(cname, []):
                    if a.family == socket.AF_INET:
                        ip = str(a.address or "")
                        if ip and not ip.startswith("169.254.") and not ip.startswith("127."):
                            return ip
        except Exception:
            pass
        return ""

    def connect_ssid(self, ssid: str = "GSBWIFI") -> dict:
        ssid_clean = (ssid or "GSBWIFI").strip()
        if not self.has_wlan_profile(ssid_clean) and "gsb" in ssid_clean.lower():
            self.ensure_open_gsb_profile(ssid_clean)
        rc, out = _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}", f"ssid={ssid_clean}"])
        if rc != 0:
            rc, out = _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}"])
        if rc == 0:
            time.sleep(1.0)
            return {"ok": True, "interface": self.get_current_interface()}
        return {"ok": False, "message": out.strip()}

    def connect_and_wait_gsb(
        self,
        target_ssid: str = "GSBWIFI",
        pinned_bssid: str = "",
        timeout_sec: float = 15.0,
    ) -> dict:
        """
        One-click direct GSB Wi-Fi association + DHCP IP readiness verifier.
        Allows connecting straight from GSB APEX right after laptop boot without touching Windows Wi-Fi flyout!
        """
        ssid_clean = (target_ssid or "GSBWIFI").strip()
        cur = self.get_current_interface()
        if cur.get("state") == "connected" and cur.get("ssid", "").lower() == ssid_clean.lower():
            ip = self._get_wifi_ipv4(cur.get("name", "Wi-Fi"))
            if ip:
                return {"ok": True, "already_on_wifi": True, "wifi_switched": False, "ip": ip, "interface": cur}

        # Ensure Windows WLAN profile exists for GSB Wi-Fi (even on fresh PCs)
        if not self.has_wlan_profile(ssid_clean):
            if "gsb" in ssid_clean.lower():
                self.logger.info(f"'{ssid_clean}' Windows Wi-Fi profili oluşturuluyor...")
                self.ensure_open_gsb_profile(ssid_clean)
            else:
                return {
                    "ok": False,
                    "wifi_failed": True,
                    "message": f"'{ssid_clean}' Wi-Fi profili Windows'ta kayıtlı değil.",
                    "interface": cur,
                }

        self.logger.boost(f"Doğrudan Windows Wi-Fi bağlantısı başlatılıyor: {ssid_clean}...")
        connected_cmd_ok = False
        if pinned_bssid and re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", pinned_bssid.strip().lower()):
            res_pin = self.connect_to_bssid(ssid_clean, pinned_bssid.strip().lower())
            connected_cmd_ok = bool(res_pin.get("ok"))

        if not connected_cmd_ok:
            rc, out = _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}", f"ssid={ssid_clean}"])
            if rc != 0:
                rc, out = _run_hidden(["netsh", "wlan", "connect", f"name={ssid_clean}"])
            if rc != 0:
                return {
                    "ok": False,
                    "wifi_failed": True,
                    "message": f"{ssid_clean} ağına bağlanılamadı (Wi-Fi kapalı veya menzil dışı olabilir): {out.strip()[:120]}",
                    "interface": cur,
                }

        deadline = time.monotonic() + max(5.0, float(timeout_sec))
        wifi_linked = False
        assigned_ip = ""
        last_iface = cur

        while time.monotonic() < deadline:
            time.sleep(0.45)
            last_iface = self.get_current_interface()
            if last_iface.get("state") == "connected" and last_iface.get("ssid", "").lower() == ssid_clean.lower():
                if not wifi_linked:
                    wifi_linked = True
                    self.logger.info(
                        f"{ssid_clean} Wi-Fi bağlantısı kuruldu ({last_iface.get('band') or '?'} • %{last_iface.get('signal', 0)}) — DHCP IP bekleniyor..."
                    )
                assigned_ip = self._get_wifi_ipv4(last_iface.get("name", "Wi-Fi"))
                if assigned_ip:
                    self.logger.success(f"{ssid_clean} hazır! IP alındı: {assigned_ip}")
                    return {
                        "ok": True,
                        "already_on_wifi": False,
                        "wifi_switched": True,
                        "ip": assigned_ip,
                        "interface": last_iface,
                    }

        if wifi_linked:
            return {
                "ok": False,
                "wifi_failed": True,
                "message": f"{ssid_clean} ağına bağlanıldı ancak yurt DHCP sunucusu IP adresi vermedi. 'Turbo Kurtar' butonunu deneyin.",
                "interface": last_iface,
            }
        return {
            "ok": False,
            "wifi_failed": True,
            "message": f"{ssid_clean} ağına zamanında bağlanılamadı. Wi-Fi'ın açık ve GSB menzilinde olduğunu kontrol edin.",
            "interface": last_iface,
        }
