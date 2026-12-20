"""
GSB APEX — Centralized Presentation-Layer Privacy / Demo Masking Helper.
- Pure, non-mutating transforms applied ONLY at UI / report output boundaries when Demo/Anonymous Mode is ON.
- Never modifies real vault credentials, active network connections, or OS settings.
"""
import copy
import re

_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"'<>|,]+", re.I)
_PRIV_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
_MAC_RE = re.compile(
    r"\b([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}\b"
)


def mask_name(name: str) -> str:
    return "Örnek Kullanıcı" if (name or "").strip() else ""


def mask_tc_strict(tc: str) -> str:
    return "***********" if (tc or "").strip() else ""


def mask_bssid(mac: str) -> str:
    s = (mac or "").strip()
    if not s:
        return ""
    return _MAC_RE.sub(r"\1:**:**:**", s)


def mask_ip(ip: str) -> str:
    s = (ip or "").strip()
    if not s:
        return ""
    return _PRIV_IP_RE.sub("10.x.x.x", s)


def mask_path(path: str) -> str:
    s = str(path or "")
    return _USER_PATH_RE.sub("%USERPROFILE%", s)


def mask_ssid(ssid: str) -> str:
    s = (ssid or "").strip()
    if not s:
        return ""
    if "gsb" in s.lower():
        return "GSBWIFI"
    return "Kişisel Ağ (Gizli)"


def mask_adapter_label(label: str, kind: str = "") -> str:
    k = (kind or "").lower()
    if k == "gsb_wifi":
        return "GSB Wi-Fi (GSBWIFI)"
    if k in ("mobile_hotspot", "mobile_usb"):
        return "Mobil Hotspot (Gizli)"
    if k == "lte_router":
        return "4.5G/5G Modem (Gizli)"
    if k == "home_wifi":
        return "Wi-Fi (Gizli)"
    if k == "ethernet":
        return "Kablolu Ethernet"
    return "Ağ Bağlantısı (Gizli)" if label else ""


def mask_dorm(dorm: str) -> str:
    return "Örnek KYK Yurdu" if (dorm or "").strip() else ""


def mask_accounts_public(pub: dict) -> dict:
    out = copy.deepcopy(pub)
    for idx, acc in enumerate(out.get("accounts", []), 1):
        acc["label"] = f"Demo Hesap {idx}"
        acc["masked_tc"] = mask_tc_strict(acc.get("masked_tc", "***"))
        if acc.get("full_name"):
            acc["full_name"] = f"Örnek Kullanıcı {idx}"
    return out


def mask_dashboard_state(dash: dict) -> dict:
    out = copy.deepcopy(dash)
    p = out.get("portal") or {}
    if p.get("user_name"):
        p["user_name"] = mask_name(p["user_name"])
    if p.get("portal_ip"):
        p["portal_ip"] = mask_ip(p["portal_ip"])

    iface = out.get("interface") or {}
    if iface.get("ssid"):
        iface["ssid"] = mask_ssid(iface["ssid"])
    if iface.get("bssid"):
        iface["bssid"] = mask_bssid(iface["bssid"])
    if iface.get("profile"):
        iface["profile"] = mask_ssid(iface["profile"])

    ad = out.get("active_adapter") or {}
    ad["label"] = mask_adapter_label(ad.get("label", ""), ad.get("kind", ""))
    if ad.get("ip"):
        ad["ip"] = mask_ip(ad["ip"])
    if ad.get("gateway"):
        ad["gateway"] = mask_ip(ad["gateway"])
    if ad.get("ssid"):
        ad["ssid"] = mask_ssid(ad["ssid"])

    if out.get("accounts"):
        out["accounts"] = mask_accounts_public(out["accounts"])

    st = out.get("settings") or {}
    if st.get("pinned_bssid"):
        st["pinned_bssid"] = mask_bssid(st["pinned_bssid"])
    return out


def mask_radar_scan(scan: dict) -> dict:
    out = copy.deepcopy(scan)
    if out.get("pinned_bssid"):
        out["pinned_bssid"] = mask_bssid(out["pinned_bssid"])
    iface = out.get("interface") or {}
    if iface.get("ssid"):
        iface["ssid"] = mask_ssid(iface["ssid"])
    if iface.get("bssid"):
        iface["bssid"] = mask_bssid(iface["bssid"])
    for idx, ap in enumerate(out.get("aps", []), 1):
        if not ap.get("is_gsb"):
            ap["ssid"] = f"Ağ #{idx} (Gizli)"
        else:
            ap["ssid"] = "GSBWIFI"
        ap["bssid"] = mask_bssid(ap.get("bssid", ""))
    rec = out.get("recommended")
    if isinstance(rec, dict):
        rec["ssid"] = "GSBWIFI" if rec.get("is_gsb") else "Önerilen Ağ (Gizli)"
        rec["bssid"] = mask_bssid(rec.get("bssid", ""))
    for band_key in ("band_24", "band_5"):
        for ch_entry in (out.get("channels") or {}).get(band_key, []):
            for s_item in ch_entry.get("ssids", []):
                s_item["ssid"] = "GSBWIFI" if s_item.get("is_gsb") else "Ağ (Gizli)"
    return out


def mask_last_actions(res: dict) -> dict:
    out = copy.deepcopy(res)
    for row in out.get("rows", []):
        if row.get("dormitory"):
            row["dormitory"] = mask_dorm(row["dormitory"])
    return out


def mask_security_report(rep: dict) -> dict:
    out = copy.deepcopy(rep)
    if out.get("data_dir"):
        out["data_dir"] = mask_path(out["data_dir"])
    if out.get("app_dir"):
        out["app_dir"] = mask_path(out["app_dir"])
    arp = out.get("arp_audit") or {}
    if arp.get("gateway_ip"):
        arp["gateway_ip"] = mask_ip(arp["gateway_ip"])
    if arp.get("gateway_mac") and arp["gateway_mac"] != "--":
        arp["gateway_mac"] = mask_bssid(arp["gateway_mac"])
    for f in out.get("files", []):
        if f.get("path"):
            f["path"] = mask_path(f["path"])
    for s in out.get("self_sockets", []):
        if s.get("remote_ip"):
            s["remote_ip"] = mask_ip(s["remote_ip"])
    return out


def mask_booster_state(res: dict) -> dict:
    out = copy.deepcopy(res)
    st = out.get("state") or {}
    st["adapter_label"] = mask_adapter_label(st.get("adapter_label", ""), st.get("adapter_kind", ""))
    if st.get("adapter_ip"):
        st["adapter_ip"] = mask_ip(st["adapter_ip"])
    if st.get("gateway_ip"):
        st["gateway_ip"] = mask_ip(st["gateway_ip"])
    if st.get("active_ssid"):
        st["active_ssid"] = mask_ssid(st["active_ssid"])
    for ad in st.get("adapters", []):
        ad["label"] = mask_adapter_label(ad.get("label", ""), ad.get("kind", ""))
        if ad.get("ip"):
            ad["ip"] = mask_ip(ad["ip"])
        if ad.get("gateway"):
            ad["gateway"] = mask_ip(ad["gateway"])
        if ad.get("ssid"):
            ad["ssid"] = mask_ssid(ad["ssid"])
    return out


def mask_dns_state(st: dict) -> dict:
    out = copy.deepcopy(st)
    if out.get("adapter_label"):
        out["adapter_label"] = mask_adapter_label(out["adapter_label"], "gsb_wifi" if "gsb" in out["adapter_label"].lower() else "home_wifi")
    if out.get("portal_ip"):
        out["portal_ip"] = mask_ip(out["portal_ip"])
    out["servers"] = [mask_ip(s) for s in out.get("servers", [])]
    return out
