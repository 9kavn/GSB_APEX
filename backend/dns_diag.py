import ctypes
import os
import re
import socket
import statistics
import struct
import subprocess
import threading
import time
from pathlib import Path
import psutil
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


DNS_PRESETS = [
    {
        "id": "auto",
        "name": "Otomatik (Yurt / Modem DHCP)",
        "badge": "Portal Dostu",
        "primary": "",
        "secondary": "",
        "desc": "Ağın kendi DHCP DNS sunucusunu kullanır. GSB portalı ve yerel modem yönlendirmesi için en uyumlu mod.",
    },
    {
        "id": "adguard",
        "name": "AdGuard DNS (Reklamsız + Kota)",
        "badge": "Film & Mobil",
        "primary": "94.140.14.14",
        "secondary": "94.140.15.15",
        "desc": "Film/dizi reklamlarını ve izleyicileri ağ düzeyinde engelleyerek hem akışı hızlandırır hem mobil/GSB kotanı korur!",
    },
    {
        "id": "cloudflare",
        "name": "Cloudflare DNS (1.1.1.1)",
        "badge": "En Hızlı / Oyun",
        "primary": "1.1.1.1",
        "secondary": "1.0.0.1",
        "desc": "Çok düşük gecikme ve gizlilik odaklı küresel DNS — rekabetçi oyun ve hızlı gezinme için ideal.",
    },
    {
        "id": "cloudflare_sec",
        "name": "Cloudflare Güvenlik (1.1.1.2)",
        "badge": "Hız + Anti-Malware",
        "primary": "1.1.1.2",
        "secondary": "1.0.0.2",
        "desc": "1.1.1.1 hızında zararlı yazılım, RAT C2 ve oltalama sitelerini DNS seviyesinde engeller.",
    },
    {
        "id": "controld",
        "name": "ControlD Reklamsız (76.76.2.2)",
        "badge": "Düşük Ping + Reklamsız",
        "primary": "76.76.2.2",
        "secondary": "76.76.10.2",
        "desc": "Anycast Avrupa/İstanbul uç sunucularıyla reklam + zararlı yazılım engelleyen modern hızlı DNS.",
    },
    {
        "id": "google",
        "name": "Google Public DNS",
        "badge": "Kararlı",
        "primary": "8.8.8.8",
        "secondary": "8.8.4.4",
        "desc": "YouTube ve GoogleVideo CDN yönlendirmesi için yüksek kararlılık.",
    },
    {
        "id": "quad9",
        "name": "Quad9 Güvenlik",
        "badge": "Siber Güvenli",
        "primary": "9.9.9.9",
        "secondary": "149.112.112.112",
        "desc": "Zararlı yazılım, RAT C2 ve oltalama alan adlarını DNS katmanında engeller.",
    },
    {
        "id": "opendns",
        "name": "Cisco OpenDNS",
        "badge": "Alternatif",
        "primary": "208.67.222.222",
        "secondary": "208.67.220.220",
        "desc": "Güvenilir alternatif kurumsal DNS çözümleyici.",
    },
]


def _resolve_sys_bin(cmd: list[str]) -> list[str]:
    if not cmd:
        return cmd
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    mapping = {
        "netsh": sys32 / "netsh.exe",
        "ipconfig": sys32 / "ipconfig.exe",
        "ping": sys32 / "PING.EXE",
    }
    target = mapping.get(str(cmd[0]).lower())
    return [str(target), *cmd[1:]] if (target and target.exists()) else cmd


def _decode_win_output(raw: bytes | None) -> str:
    """Decodes Windows CLI output cleanly across UTF-8 and OEM Turkish/local codepages (e.g. CP857 / CP1254)."""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        oem_cp = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        return raw.decode(oem_cp, errors="replace")
    except Exception:
        return raw.decode("cp1254", errors="replace")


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


def _classify_load_error(exc: Exception) -> str:
    """Returns a concise, masked Turkish diagnostic reason for load-stream failures (no query secrets/paths)."""
    name = type(exc).__name__
    msg = re.sub(r"\?[^\s\"'<>|]+", "", str(exc or ""))
    msg = re.sub(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"'<>|,]+", "%USERPROFILE%", msg, flags=re.I)
    low = (name + " " + msg).lower()
    if "ssl" in low or "certificate" in low:
        return f"SSL/TLS sertifika doğrulama hatası ({name})"
    if "timeout" in low or "timed out" in low:
        return f"Bağlantı zaman aşımı ({name})"
    if "name or service" in low or "getaddrinfo" in low or "dns" in low or "nameresolution" in low:
        return f"DNS çözümleme hatası ({name})"
    if "proxy" in low:
        return f"Proxy bağlantı hatası ({name})"
    if "connection" in low or "refused" in low or "reset" in low:
        return f"Ağ/sunucu bağlantı kesintisi ({name})"
    return f"{name}: {msg[:90]}".strip(": ")


def _valid_ipv4(ip: str) -> bool:
    if not ip:
        return False
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


class DnsDiagEngine:
    """
    Universal Multi-Adapter DNS manager, UDP 53 benchmark, Full-Duplex Gaming + Cinema Bufferbloat Lab,
    Game Server Latency Matrix, Gateway vs ISP Bottleneck Split, and quota-friendly speed test.
    """

    def __init__(self, logger):
        self.logger = logger
        self.last_hijack_info: dict | None = None

    _PING_PROBE_TARGETS = (("1.1.1.1", 443), ("cloudflare.com", 443), ("8.8.8.8", 443))

    def _resolve_adapter_name(self, adapter_name: str = "") -> str:
        if adapter_name:
            return adapter_name
        rc, out = _run(["netsh", "wlan", "show", "interfaces"])
        if rc == 0:
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip().lower() in ("name", "ad"):
                        val = v.strip()
                        if val:
                            return val
        # Safe fallback for Ethernet-only PCs or non-standard adapter names (e.g. Kablosuz Ağ Bağlantısı)
        try:
            stats = psutil.net_if_stats()
            addrs = psutil.net_if_addrs()
            active_names: list[str] = []
            for cname, st in stats.items():
                if not st.isup or "loopback" in cname.lower():
                    continue
                has_v4 = any(
                    a.family == socket.AF_INET and str(a.address or "")
                    and not str(a.address).startswith(("127.", "169.254."))
                    for a in addrs.get(cname, [])
                )
                if has_v4:
                    active_names.append(cname)
            for cname in active_names:
                low = cname.lower()
                if any(w in low for w in ("wi-fi", "wlan", "kablosuz")):
                    return cname
            if active_names:
                return active_names[0]
        except Exception:
            pass
        return "Wi-Fi"

    def _select_ping_target(self) -> tuple[str, int]:
        for host, port in self._PING_PROBE_TARGETS:
            if self._tcp_ping(host, port, timeout=1.6) is not None:
                return (host, port)
        return self._PING_PROBE_TARGETS[0]

    def get_dns_status(self, adapter_name: str = "") -> dict:
        adapter = self._resolve_adapter_name(adapter_name)
        rc, out = _run(["netsh", "interface", "ipv4", "show", "dnsservers", f"name={adapter}"])
        is_dhcp = True
        servers: list[str] = []
        if rc == 0:
            low = out.lower()
            if "statik" in low or "statically" in low:
                is_dhcp = False
            for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", out):
                if ip not in servers:
                    servers.append(ip)

        portal_ip = ""
        try:
            portal_ip = socket.gethostbyname("wifi.gsb.gov.tr")
        except Exception:
            portal_ip = ""

        active_preset = "auto" if is_dhcp else "custom"
        if not is_dhcp and servers:
            for p in DNS_PRESETS:
                if p["primary"] and p["primary"] == servers[0]:
                    active_preset = p["id"]
                    break

        return {
            "adapter": adapter,
            "is_dhcp": is_dhcp,
            "custom_dns_enabled": not is_dhcp,
            "servers": servers,
            "active_preset": active_preset,
            "portal_ip": portal_ip,
            "portal_resolved": bool(portal_ip),
            "presets": DNS_PRESETS,
            "udp53_hijack": self.last_hijack_info,
        }

    def apply_dns(self, preset_id: str = "auto", primary: str = "", secondary: str = "", adapter_name: str = "") -> dict:
        adapter = self._resolve_adapter_name(adapter_name)
        if preset_id == "auto":
            rc, out = _run(["netsh", "interface", "ipv4", "set", "dnsservers", f"name={adapter}", "source=dhcp"])
            _run(["ipconfig", "/flushdns"])
            if rc == 0:
                self.logger.success(f"[{adapter}] DNS ayarı Otomatik (DHCP) olarak ayarlandı.")
                return {"ok": True, "status": self.get_dns_status(adapter)}
            return {"ok": False, "message": out or "DNS değiştirilemedi (Yönetici izni gerekir)."}

        if preset_id != "custom":
            match = next((p for p in DNS_PRESETS if p["id"] == preset_id), None)
            if not match:
                return {"ok": False, "message": "Geçersiz DNS profili."}
            primary = match["primary"]
            secondary = match["secondary"]

        primary = (primary or "").strip()
        secondary = (secondary or "").strip()
        if not _valid_ipv4(primary):
            return {"ok": False, "message": "Geçerli bir Birincil IPv4 DNS adresi girin."}
        if secondary and not _valid_ipv4(secondary):
            return {"ok": False, "message": "Geçerli bir İkincil IPv4 DNS adresi girin."}

        rc, out = _run(["netsh", "interface", "ipv4", "set", "dnsservers", f"name={adapter}", "static", primary, "primary"])
        if rc != 0:
            self.logger.error(f"DNS uygulanamadı: {out}")
            return {"ok": False, "message": out or "DNS uygulanamadı (Yönetici izni gerekir)."}

        if secondary:
            _run(["netsh", "interface", "ipv4", "add", "dnsservers", f"name={adapter}", secondary, "index=2"])

        _run(["ipconfig", "/flushdns"])
        self.logger.success(f"[{adapter}] Özel DNS uygulandı: {primary}" + (f" / {secondary}" if secondary else ""))
        return {"ok": True, "status": self.get_dns_status(adapter)}

    def flush_dns(self) -> dict:
        rc, out = _run(["ipconfig", "/flushdns"])
        if rc == 0:
            self.logger.success("Windows DNS önbelleği temizlendi.")
            return {"ok": True}
        return {"ok": False, "message": out}

    def _dns_udp_query_ms(self, server_ip: str, domain: str = "google.com", timeout: float = 0.95) -> float | None:
        txid = os.urandom(2)
        header = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        packet = header + qname + struct.pack(">HH", 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t0 = time.perf_counter()
            sock.sendto(packet, (server_ip, 53))
            data, _ = sock.recvfrom(512)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if data[:2] == txid:
                return round(elapsed, 1)
            return None
        except Exception:
            return None
        finally:
            sock.close()

    def _dns_udp_probe_a(self, server_ip: str, domain: str = "google.com", timeout: float = 0.9) -> dict:
        """Lightweight UDP 53 A-record probe returning latency and resolved IPv4 answers."""
        txid = os.urandom(2)
        header = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        packet = header + qname + struct.pack(">HH", 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t0 = time.perf_counter()
            sock.sendto(packet, (server_ip, 53))
            data, _ = sock.recvfrom(512)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            if len(data) < 12 or data[:2] != txid:
                return {"ok": False}
            qd, an = struct.unpack(">HH", data[4:8])
            pos = 12
            for _ in range(qd):
                while pos < len(data) and data[pos] != 0:
                    if (data[pos] & 0xC0) == 0xC0:
                        pos += 2
                        break
                    pos += 1 + data[pos]
                else:
                    pos += 1
                pos += 4
            a_ips: list[str] = []
            for _ in range(an):
                if pos >= len(data):
                    break
                if (data[pos] & 0xC0) == 0xC0:
                    pos += 2
                else:
                    while pos < len(data) and data[pos] != 0:
                        pos += 1 + data[pos]
                    pos += 1
                if pos + 10 > len(data):
                    break
                rtype, _rcls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
                pos += 10
                rdata = data[pos:pos + rdlen]
                pos += rdlen
                if rtype == 1 and rdlen == 4:
                    a_ips.append(".".join(str(b) for b in rdata))
            return {"ok": True, "ms": elapsed, "a_ips": a_ips}
        except Exception:
            return {"ok": False}
        finally:
            sock.close()

    def detect_udp53_hijack(self) -> dict:
        """
        Detects Transparent UDP 53 Proxy / DNS Hijacking (common on KYK/dorm firewalls) using
        RFC 5737 TEST-NET-2 canary (198.51.100.1) + non-DNS canary (93.184.216.34).
        On clean networks (Home Wi-Fi / Mobile Hotspot), neither IP answers UDP 53 -> hijacked=False.
        """
        from concurrent.futures import ThreadPoolExecutor
        canaries = ("198.51.100.1", "93.184.216.34")
        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = [(ip, ex.submit(self._dns_udp_probe_a, ip, "google.com", 0.9)) for ip in canaries]
            for ip, fut in futs:
                try:
                    res = fut.result(timeout=1.4)
                    if res.get("ok") and res.get("a_ips"):
                        info = {
                            "hijacked": True,
                            "canary_ip": ip,
                            "canary_ms": res.get("ms"),
                            "canary_answers": res.get("a_ips", []),
                            "reason": f"Canary {ip}:53 yanıt verdi ({res.get('ms')} ms -> {', '.join(res.get('a_ips', []))})",
                            "warning": "Yurt ağı UDP 53 trafiğini yönlendiriyor — sonuçlar yerel proxy'yi yansıtır; gerçek özel DNS için DoH gerekir.",
                        }
                        self.last_hijack_info = info
                        return info
                except Exception:
                    continue
        info = {"hijacked": False, "canary_ip": "", "canary_ms": None, "canary_answers": [], "reason": "", "warning": ""}
        self.last_hijack_info = info
        return info

    def benchmark_dns(self, adapter_name: str = "") -> list[dict]:
        self.logger.info("Canlı DNS hız testi (UDP 53 benchmark + Hijack kontrolü) başlatıldı...")
        cur = self.get_dns_status(adapter_name)
        targets = []
        if cur["is_dhcp"] and cur["servers"]:
            targets.append({"id": "auto", "name": f"Mevcut DHCP ({cur['servers'][0]})", "ip": cur["servers"][0]})
        for p in DNS_PRESETS:
            if p["primary"]:
                targets.append({"id": p["id"], "name": p["name"], "ip": p["primary"]})

        from concurrent.futures import ThreadPoolExecutor
        def _bench_one(t):
            # Fast-fail probe: if 1st UDP-53 query times out (blocked/unreachable), do 1 quick confirm instead of 4 slow timeouts
            first = self._dns_udp_query_ms(t["ip"], timeout=0.9)
            if first is None:
                second = self._dns_udp_query_ms(t["ip"], timeout=0.8)
                if second is None:
                    return {"id": t["id"], "name": t["name"], "ip": t["ip"], "avg_ms": None, "jitter_ms": 0.0, "loss_pct": 100, "reachable": False}
                samples = [second]
            else:
                samples = [first]
            for _ in range(3):
                ms = self._dns_udp_query_ms(t["ip"], timeout=0.9)
                if ms is not None:
                    samples.append(ms)
                time.sleep(0.015)
            avg = round(statistics.mean(samples), 1)
            jit = round(statistics.stdev(samples), 1) if len(samples) >= 2 else 0.0
            return {
                "id": t["id"], "name": t["name"], "ip": t["ip"],
                "avg_ms": avg, "jitter_ms": jit,
                "loss_pct": int(round((4 - len(samples)) / 4 * 100)),
                "reachable": True,
            }
        with ThreadPoolExecutor(max_workers=max(5, len(targets) + 1)) as ex:
            f_hj = ex.submit(self.detect_udp53_hijack)
            results = list(ex.map(_bench_one, targets))
            hijack = f_hj.result()

        for r in results:
            r["udp53_hijacked"] = bool(hijack.get("hijacked"))
            r["udp53_warning"] = hijack.get("warning", "")
            r["udp53_reason"] = hijack.get("reason", "")

        if hijack.get("hijacked"):
            self.logger.warn(f"UDP 53 Transparent Proxy tespit edildi ({hijack['reason']}) — {hijack['warning']}")

        valid = [r for r in results if r["avg_ms"] is not None]
        if valid:
            best = min(valid, key=lambda x: x["avg_ms"])
            best["fastest"] = True
            if hijack.get("hijacked"):
                self.logger.info(f"DNS testi tamamlandı (Yurt UDP 53 proxy aktif — ölçülen en düşük proxy yanıtı: {best['avg_ms']} ms)")
            else:
                self.logger.success(f"DNS testi tamamlandı — En hızlı: {best['name']} ({best['avg_ms']} ms)")
        else:
            self.logger.warn("DNS testinde hiçbir sunucuya ulaşılamadı.")
        return results

    def _tcp_ping(self, host: str, port: int = 443, timeout: float = 2.2) -> float | None:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return round((time.perf_counter() - t0) * 1000.0, 1)
        except Exception:
            return None

    def ping_gateway_vs_internet(self, gateway_ip: str = "") -> dict:
        """Separates local Wi-Fi/Hotspot/Router lag from external ISP/GSB backbone lag (with TCP fallback when ICMP is filtered)."""
        gw_ms = None
        gw_note = ""
        if gateway_ip and _valid_ipv4(gateway_ip):
            rc, out = _run(["ping", "-n", "2", "-w", "600", gateway_ip], timeout=3)
            if rc == 0:
                times = [float(m) for m in re.findall(r"(?:time|süre)[=<](\d+(?:\.\d+)?)\s*ms", out, re.I)]
                if times:
                    gw_ms = round(statistics.mean(times), 1)
            # Fallback to TCP probe on gateway ports 53/80/443 if dorm router blocks ICMP echo
            if gw_ms is None:
                for gp in (53, 80, 443):
                    t_gw = self._tcp_ping(gateway_ip, gp, timeout=0.6)
                    if t_gw is not None:
                        gw_ms = t_gw
                        break
            if gw_ms is None:
                gw_note = "Yurt yönlendiricisi ICMP korumalı"
        inet_samples = [m for m in (self._tcp_ping("1.1.1.1", 443, 1.5) for _ in range(3)) if m is not None]
        inet_ms = round(statistics.mean(inet_samples), 1) if inet_samples else None

        verdict = "Ölçüm tamamlandı."
        if gw_ms is not None and inet_ms is not None:
            if gw_ms > 25:
                verdict = f"Yerel Wi-Fi/Modem gecikmesi yüksek ({gw_ms} ms)! Daha yakın/boş 5 GHz modeme geçin."
            elif inet_ms - gw_ms > 90:
                verdict = f"Yerel Wi-Fi sağlıklı ({gw_ms} ms), gecikme dış ISS/GSB omurgasından kaynaklı ({inet_ms} ms)."
            else:
                verdict = f"Hem yerel modem ({gw_ms} ms) hem dış internet ({inet_ms} ms) çok sağlıklı!"
        elif inet_ms is not None:
            verdict = f"Dış internet gecikmesi çok iyi ({inet_ms} ms)" + (f" • {gw_note}" if gw_note else ".")
        return {"gateway_ip": gateway_ip, "gateway_ms": gw_ms, "gateway_note": gw_note, "internet_ms": inet_ms, "verdict": verdict}

    def run_ping_diagnostics(self) -> list[dict]:
        targets = [
            ("GSB Portal", "wifi.gsb.gov.tr", 443),
            ("Cloudflare İstanbul Edge", "1.1.1.1", 443),
            ("Riot / Valorant Edge", "auth.riotgames.com", 443),
            ("Valve / CS2 Steam Edge", "api.steampowered.com", 443),
            ("AWS Milano (Güney Avrupa)", "dynamodb.eu-south-1.amazonaws.com", 443),
            ("AWS Frankfurt (EU-Central)", "ec2.eu-central-1.amazonaws.com", 443),
            ("YouTube / Video", "youtube.com", 443),
            ("Netflix CDN", "netflix.com", 443),
            ("Twitch Akış", "twitch.tv", 443),
        ]
        from concurrent.futures import ThreadPoolExecutor
        def _ping_one(item):
            label, host, port = item
            first = self._tcp_ping(host, port, timeout=1.2)
            if first is None:
                return {"label": label, "host": host, "avg_ms": None, "jitter_ms": None, "ok": False}
            samples = [first]
            for _ in range(2):
                m = self._tcp_ping(host, port, timeout=1.2)
                if m is not None:
                    samples.append(m)
            avg = round(statistics.mean(samples), 1)
            jitter = round(max(samples) - min(samples), 1) if len(samples) > 1 else 0.0
            return {"label": label, "host": host, "avg_ms": avg, "jitter_ms": jitter, "ok": True}
        with ThreadPoolExecutor(max_workers=len(targets)) as ex:
            return list(ex.map(_ping_one, targets))

    def _grade_bloat(
        self,
        delta_ms: float,
        p95_delta_ms: float | None = None,
        loss_pct: float = 0.0,
        jitter_ms: float = 0.0,
    ) -> str:
        """
        Strict Waveform-aligned Bufferbloat grading:
        Combines mean/median loaded latency increase + P95 spike + packet loss + jitter
        so high spikes, packet loss, or jitter NEVER receive a false A+!
        """
        d = max(0.0, float(delta_ms))
        p95 = max(d, float(p95_delta_ms)) if p95_delta_ms is not None else d
        loss = max(0.0, float(loss_pct))
        jit = max(0.0, float(jitter_ms))

        if d < 5.0 and p95 < 15.0 and loss == 0.0 and jit < 10.0:
            return "A+"
        if d < 20.0 and p95 < 45.0 and loss <= 1.0 and jit < 22.0:
            return "A"
        if d < 50.0 and p95 < 95.0 and loss <= 2.5:
            return "B"
        if d < 100.0 and p95 < 180.0 and loss <= 5.0:
            return "C"
        if d < 200.0 and p95 < 320.0 and loss <= 10.0:
            return "D"
        return "F"

    @staticmethod
    def _cap_cinema_grade(bloat_grade: str, dl_mbps: float, stability_pct: int | None) -> str:
        """Prevents low-bitrate or unstable lines (e.g. 0.76 Mbps policed dorm links) from getting a misleading A+."""
        order = ["A+", "A", "B", "C", "D", "F"]
        idx = order.index(bloat_grade) if bloat_grade in order else 5
        if dl_mbps < 1.0:
            idx = max(idx, order.index("F"))
        elif dl_mbps < 1.5:
            idx = max(idx, order.index("D"))
        elif dl_mbps < 3.0:
            idx = max(idx, order.index("C"))
        elif dl_mbps < 6.5:
            idx = max(idx, order.index("B"))
        if stability_pct is not None and stability_pct < 60:
            idx = max(idx, order.index("C"))
        return order[idx]

    @staticmethod
    def _percentile(sorted_vals: list[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, int(round((len(sorted_vals) - 1) * pct))))
        return float(sorted_vals[idx])

    def _run_sustained_upload_load(
        self,
        duration_sec: float = 4.0,
        max_bytes: int = 6_000_000,
        streams: int = 3,
        probe_target: tuple[str, int] = ("1.1.1.1", 443),
    ) -> dict:
        """
        Saturates the uplink with parallel HTTP keep-alive streams for `duration_sec`,
        adapting to both slow dorm links (respecting `max_bytes`) and fast fiber/5G links
        (extending up to a bounded mobile-safe ceiling only until >= 3 loaded ping samples are collected).
        """
        stop_evt = threading.Event()
        load_started = threading.Event()
        bytes_lock = threading.Lock()
        total_bytes = [0]
        ul_samples: list[float] = []
        lost_ul = [0]
        t_start_holder = [0.0]
        first_error = [""]
        hard_cap = max(max_bytes, 24_000_000)
        min_samples = 3
        p_host, p_port = probe_target

        def _cap_reached() -> bool:
            b = total_bytes[0]
            if b >= hard_cap:
                return True
            if b >= max_bytes and (len(ul_samples) + lost_ul[0]) >= min_samples:
                return True
            return False

        def _up_worker():
            sess = requests.Session()
            chunk = b"0" * 262_144  # 256 KB blocks over persistent TLS keep-alive
            try:
                while not stop_evt.is_set():
                    with bytes_lock:
                        if _cap_reached():
                            stop_evt.set()
                            break
                    try:
                        if not load_started.is_set():
                            t_start_holder[0] = time.perf_counter()
                            load_started.set()
                        r = sess.post(
                            "https://speed.cloudflare.com/__up",
                            data=chunk,
                            timeout=6.0,
                            verify=True,
                        )
                        if r.status_code < 400:
                            with bytes_lock:
                                total_bytes[0] += len(chunk)
                                if _cap_reached():
                                    stop_evt.set()
                        else:
                            with bytes_lock:
                                if not first_error[0]:
                                    first_error[0] = f"HTTP {r.status_code} (speed.cloudflare.com)"
                            break
                    except Exception as exc:
                        with bytes_lock:
                            if not first_error[0]:
                                first_error[0] = _classify_load_error(exc)
                        break
            finally:
                sess.close()

        def _ping_worker():
            # Wait for real upload traffic (tolerant to slow TLS handshakes, bounded at 5.5s)
            if not load_started.wait(timeout=min(5.5, max(4.0, duration_sec))):
                return
            warmup_end = time.perf_counter() + 0.15
            while not stop_evt.is_set() and time.perf_counter() < warmup_end:
                time.sleep(0.03)
            while not stop_evt.is_set():
                ms = self._tcp_ping(p_host, p_port, timeout=1.8)
                if ms is not None:
                    ul_samples.append(ms)
                else:
                    lost_ul[0] += 1
                time.sleep(0.10)
            # If a very fast link completed transfer before 2 pings finished, capture quick immediate samples
            while len(ul_samples) + lost_ul[0] < 2 and total_bytes[0] >= 64_000:
                ms = self._tcp_ping(p_host, p_port, timeout=1.5)
                if ms is not None:
                    ul_samples.append(ms)
                else:
                    lost_ul[0] += 1

        t_ping = threading.Thread(target=_ping_worker, daemon=True)
        workers = [threading.Thread(target=_up_worker, daemon=True) for _ in range(max(1, streams))]
        t_ping.start()
        for w in workers:
            w.start()

        t_launch = time.perf_counter()
        max_wall = t_launch + duration_sec + 4.0
        while not stop_evt.is_set():
            now = time.perf_counter()
            if now >= max_wall:
                break
            if load_started.is_set() and (now - t_start_holder[0]) >= duration_sec:
                break
            if all(not w.is_alive() for w in workers):
                break
            time.sleep(0.06)
        stop_evt.set()
        for w in workers:
            w.join(timeout=2.0)
        t_ping.join(timeout=2.5)

        if first_error[0] and total_bytes[0] < 64_000:
            self.logger.warn(f"Oyun Bufferbloat yük akışı hatası: {first_error[0]}")

        elapsed = max(0.2, time.perf_counter() - (t_start_holder[0] or t_launch))
        sent = total_bytes[0]
        mbps = round((sent * 8) / (elapsed * 1_000_000), 2) if sent > 0 else 0.0
        return {
            "bytes": sent,
            "mbps": mbps,
            "samples": ul_samples,
            "lost": lost_ul[0],
            "elapsed": elapsed,
            "error": first_error[0],
        }

    def _run_sustained_download_load(
        self,
        duration_sec: float = 4.2,
        max_bytes: int = 8_000_000,
        streams: int = 3,
        probe_target: tuple[str, int] = ("1.1.1.1", 443),
    ) -> dict:
        """
        Saturates the downlink with parallel streaming GET connections,
        adapting to both slow dorm links (respecting `max_bytes`) and fast fiber/5G links
        (extending up to a bounded mobile-safe ceiling only until >= 3 loaded ping samples are collected).
        """
        stop_evt = threading.Event()
        load_started = threading.Event()
        bytes_lock = threading.Lock()
        total_bytes = [0]
        dl_samples: list[float] = []
        lost_dl = [0]
        chunk_speeds: list[float] = []
        t_start_holder = [0.0]
        first_error = [""]
        hard_cap = max(max_bytes, 32_000_000)
        min_samples = 3
        p_host, p_port = probe_target

        def _cap_reached() -> bool:
            b = total_bytes[0]
            if b >= hard_cap:
                return True
            if b >= max_bytes and (len(dl_samples) + lost_dl[0]) >= min_samples:
                return True
            return False

        def _dl_worker():
            sess = requests.Session()
            per_req = max(1_500_000, max_bytes // max(1, streams))
            try:
                while not stop_evt.is_set():
                    with bytes_lock:
                        if _cap_reached():
                            stop_evt.set()
                            break
                    try:
                        with sess.get(
                            f"https://speed.cloudflare.com/__down?bytes={per_req}",
                            stream=True,
                            timeout=6.0,
                            verify=True,
                        ) as r:
                            r.raise_for_status()
                            for chunk in r.iter_content(chunk_size=65536):
                                if stop_evt.is_set():
                                    break
                                if chunk:
                                    if not load_started.is_set():
                                        t_start_holder[0] = time.perf_counter()
                                        load_started.set()
                                    with bytes_lock:
                                        total_bytes[0] += len(chunk)
                                        if _cap_reached():
                                            stop_evt.set()
                                            break
                    except Exception as exc:
                        with bytes_lock:
                            if not first_error[0]:
                                first_error[0] = _classify_load_error(exc)
                        break
            finally:
                sess.close()

        def _ping_worker():
            # Wait for first downloaded bytes (tolerant to slow TLS/AV handshakes, bounded at 5.5s)
            if not load_started.wait(timeout=min(5.5, max(4.2, duration_sec))):
                return
            warmup_end = time.perf_counter() + 0.15
            while not stop_evt.is_set() and time.perf_counter() < warmup_end:
                time.sleep(0.03)
            while not stop_evt.is_set():
                ms = self._tcp_ping(p_host, p_port, timeout=1.8)
                if ms is not None:
                    dl_samples.append(ms)
                else:
                    lost_dl[0] += 1
                time.sleep(0.10)
            # If a fast fiber/5G link finished all bytes before 2 probes completed, grab immediate samples
            while len(dl_samples) + lost_dl[0] < 2 and total_bytes[0] >= 100_000:
                ms = self._tcp_ping(p_host, p_port, timeout=1.5)
                if ms is not None:
                    dl_samples.append(ms)
                else:
                    lost_dl[0] += 1

        t_ping = threading.Thread(target=_ping_worker, daemon=True)
        workers = [threading.Thread(target=_dl_worker, daemon=True) for _ in range(max(1, streams))]
        t_ping.start()
        for w in workers:
            w.start()

        t_launch = time.perf_counter()
        max_wall = t_launch + duration_sec + 4.0
        last_sample_t = t_launch
        last_sample_b = 0
        while not stop_evt.is_set():
            now = time.perf_counter()
            if now >= max_wall:
                break
            if load_started.is_set() and (now - t_start_holder[0]) >= duration_sec:
                break
            if all(not w.is_alive() for w in workers):
                break
            if load_started.is_set() and (now - last_sample_t) >= 0.35:
                with bytes_lock:
                    cur_b = total_bytes[0]
                delta_b = cur_b - last_sample_b
                if delta_b > 0:
                    chunk_speeds.append((delta_b * 8) / ((now - last_sample_t) * 1_000_000))
                last_sample_t, last_sample_b = now, cur_b
            time.sleep(0.06)
        stop_evt.set()
        for w in workers:
            w.join(timeout=2.0)
        t_ping.join(timeout=2.5)

        if first_error[0] and total_bytes[0] < 100_000:
            self.logger.warn(f"Film Bufferbloat yük akışı hatası: {first_error[0]}")

        elapsed = max(0.2, time.perf_counter() - (t_start_holder[0] or t_launch))
        recv = total_bytes[0]
        mbps = round((recv * 8) / (elapsed * 1_000_000), 2) if recv > 0 else 0.0
        return {
            "bytes": recv,
            "mbps": mbps,
            "samples": dl_samples,
            "lost": lost_dl[0],
            "chunk_speeds": chunk_speeds,
            "elapsed": elapsed,
            "error": first_error[0],
        }

    def _parallel_ping_hosts(self, items: list[tuple[str, str]]) -> list[dict]:
        from concurrent.futures import ThreadPoolExecutor
        def _probe(pair):
            name, host = pair
            samples = [m for m in (self._tcp_ping(host, 443, 1.8) for _ in range(2)) if m is not None]
            avg = round(statistics.mean(samples), 1) if samples else None
            jit = round(abs(samples[0] - samples[1]), 1) if len(samples) == 2 else 0.0
            return {"name": name, "host": host, "ms": avg, "jitter": jit}
        with ThreadPoolExecutor(max_workers=len(items) or 4) as ex:
            return list(ex.map(_probe, items))

    def run_gaming_bufferbloat_test(self, gateway_ip: str = "") -> dict:
        """
        Dedicated Waveform-Grade Gaming Bufferbloat Lab:
        Idle Median Ping + Sustained 3-Stream Upload Saturation (skips 0.55s slow-start)
        + True Loaded Mean/P95/Peak Bloat + Packet Loss + 6 Game Servers.
        """
        self.logger.boost("🎯 Oyun Bufferbloat Testi başlatıldı (3 paralel sürekli yük akışı, Waveform standardı)...")
        p_host, p_port = self._select_ping_target()
        idle_samples, lost_idle = [], 0
        for _ in range(7):
            ms = self._tcp_ping(p_host, p_port, timeout=1.8)
            if ms is not None:
                idle_samples.append(ms)
            else:
                lost_idle += 1
            time.sleep(0.05)

        if len(idle_samples) < 3:
            self.logger.warn("Oyun Bufferbloat testi: Boşta ping hedeflerine (1.1.1.1 / cloudflare.com / 8.8.8.8) ulaşılamadı.")
            return {"ok": False, "message": "İnternet erişimi doğrulanamadı (boşta ping alınamadı)."}

        idle_ms = round(statistics.median(idle_samples), 1)
        idle_jitter = round(statistics.stdev(idle_samples), 1) if len(idle_samples) >= 2 else 0.0

        ul = self._run_sustained_upload_load(duration_sec=4.0, max_bytes=6_000_000, streams=3, probe_target=(p_host, p_port))
        ul_samples = ul["samples"]
        lost_ul = ul["lost"]
        ul_mbps = ul["mbps"]
        ul_bytes = ul["bytes"]
        ul_err = ul.get("error", "")

        # Never fabricate a fake A+ if upload load didn't actually run!
        if ul_bytes < 64_000 or (len(ul_samples) < 1 and lost_ul == 0):
            reason = f" ({ul_err})" if ul_err else ""
            self.logger.warn(f"Oyun Bufferbloat testi: Yük sunucusu (speed.cloudflare.com) yeterince veri aktaramadı{reason}.")
            return {
                "ok": False,
                "message": f"Upload yük testi tamamlanamadı{reason} — sahte A+ üretilmedi, tekrar deneyin.",
            }

        ul_loaded_ms = round(statistics.mean(ul_samples), 1) if ul_samples else round(idle_ms + 400.0, 1)
        ul_sorted = sorted(ul_samples) if ul_samples else [ul_loaded_ms]
        ul_p95_ms = round(self._percentile(ul_sorted, 0.95), 1)
        ul_max_ms = round(max(ul_sorted), 1)
        ul_bloat = round(max(0.0, ul_loaded_ms - idle_ms), 1)
        ul_p95_bloat = round(max(0.0, ul_p95_ms - idle_ms), 1)

        total_probes = 7 + len(ul_samples) + lost_ul
        loss_pct = round(((lost_idle + lost_ul) / max(1, total_probes)) * 100.0, 1)

        grade = self._grade_bloat(ul_bloat, p95_delta_ms=ul_p95_bloat, loss_pct=loss_pct, jitter_ms=idle_jitter)

        # Gaming score tightly aligned with grade + idle ping + P95 spikes + jitter + loss
        score = 100
        if idle_ms > 35:
            score -= min(24, int((idle_ms - 35) * 0.40))
        score -= min(34, int(ul_bloat * 0.35))
        score -= min(26, int(ul_p95_bloat * 0.14))
        score -= min(14, int(idle_jitter * 0.9))
        score -= min(25, int(loss_pct * 4.5))
        # Ensure score ceiling respects the strict bufferbloat grade
        grade_caps = {"A+": 100, "A": 92, "B": 79, "C": 64, "D": 48, "F": 32}
        score = max(10, min(grade_caps.get(grade, 100), score))

        if grade in ("A+", "A") and score >= 82:
            verdict = "🏆 Rekabetçi FPS/MOBA Mükemmel (Sıfır Spike)"
            advice = "Oyun için harika değerler! Düşük pingi korumak için Oyun Profili + BSSID Sabitleme açık tut."
        elif grade in ("A", "B") and score >= 62:
            verdict = "⚡ Akıcı Oyun (Hafif Upload Dalgalanması)"
            advice = "Oynanabilir düzeyde. Nagle Kapalı + Throughput Booster Kapalı (Oyun Profili) ping dalgalanmasını daha da azaltır."
        elif grade in ("C",) or score >= 42:
            verdict = "⚠ Orta-Yüksek Ping Spike Riski"
            advice = f"Yük altında P95 gecikme {ul_p95_ms} ms (+{ul_p95_bloat} ms) seviyesine çıkıyor! Arka planda OneDrive/Steam/Discord yayınını kapatıp Oyun Profilini etkinleştir."
        else:
            verdict = "🔴 Yüksek Oyun Gecikmesi / Bufferbloat"
            advice = f"Upload Bufferbloat çok yüksek (Ort. +{ul_bloat} ms, Pik {ul_max_ms} ms)! 5 GHz daha boş bir modeme geç veya Mobil Hotspot (1420 MTU) kullan."

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_srv = ex.submit(self._parallel_ping_hosts, [
                ("Cloudflare İstanbul Edge", "1.1.1.1"),
                ("Valve / CS2 Steam Edge", "api.steampowered.com"),
                ("Riot Games / Valorant Edge", "auth.riotgames.com"),
                ("AWS Milano (Güney Avrupa)", "dynamodb.eu-south-1.amazonaws.com"),
                ("AWS Frankfurt (LoL/Fortnite EU)", "ec2.eu-central-1.amazonaws.com"),
                ("AWS İrlanda (EU-West Oyun)", "ec2.eu-west-1.amazonaws.com"),
            ])
            f_gw = ex.submit(self.ping_gateway_vs_internet, gateway_ip)
            game_servers = f_srv.result()
            gw_split = f_gw.result()
        self.logger.success(
            f"🎯 Oyun Bufferbloat: Not {grade} (UL +{ul_bloat}ms, P95 +{ul_p95_bloat}ms [{ul_p95_ms}ms], Pik {ul_max_ms}ms, Kayıp %{loss_pct}) • Skor {score}/100 • ↑{ul_mbps} Mbps"
        )
        return {
            "ok": True,
            "kind": "gaming",
            "grade": grade,
            "score": score,
            "idle_ms": idle_ms,
            "idle_jitter": idle_jitter,
            "ul_loaded_ms": ul_loaded_ms,
            "ul_p95_ms": ul_p95_ms,
            "ul_max_ms": ul_max_ms,
            "ul_bloat_ms": ul_bloat,
            "ul_p95_bloat_ms": ul_p95_bloat,
            "upload_mbps": ul_mbps,
            "loss_pct": loss_pct,
            "probe_count": len(ul_samples),
            "verdict": verdict,
            "advice": advice,
            "servers": game_servers,
            "gateway_split": gw_split,
            "data_used_mb": round(ul_bytes / (1024 * 1024), 2),
        }

    def run_cinema_bufferbloat_test(self, gateway_ip: str = "") -> dict:
        """
        Dedicated Waveform-Grade Cinema / Streaming Bufferbloat Lab:
        Idle Median Ping + Sustained 3-Stream Video Download Saturation (skips 0.55s slow-start)
        + True Download Mean/P95 Bloat + Stability % + Max Video Quality + 6 Video CDNs.
        """
        self.logger.boost("🎬 Film & Dizi Akış Bufferbloat Testi başlatıldı (3 paralel video akış yükü)...")
        p_host, p_port = self._select_ping_target()
        idle_samples, lost_idle = [], 0
        for _ in range(6):
            ms = self._tcp_ping(p_host, p_port, timeout=1.8)
            if ms is not None:
                idle_samples.append(ms)
            else:
                lost_idle += 1
            time.sleep(0.05)

        if len(idle_samples) < 3:
            self.logger.warn("Film Bufferbloat testi: Boşta ping hedeflerine (1.1.1.1 / cloudflare.com / 8.8.8.8) ulaşılamadı.")
            return {"ok": False, "message": "İnternet erişimi doğrulanamadı (boşta ping alınamadı)."}

        idle_ms = round(statistics.median(idle_samples), 1)
        idle_jitter = round(statistics.stdev(idle_samples), 1) if len(idle_samples) >= 2 else 0.0

        dl = self._run_sustained_download_load(duration_sec=4.2, max_bytes=8_000_000, streams=3, probe_target=(p_host, p_port))
        dl_samples = dl["samples"]
        lost_dl = dl["lost"]
        dl_mbps = dl["mbps"]
        dl_bytes = dl["bytes"]
        chunk_speeds = dl["chunk_speeds"]
        dl_err = dl.get("error", "")

        if dl_bytes < 100_000 or (len(dl_samples) < 1 and lost_dl == 0):
            reason = f" ({dl_err})" if dl_err else ""
            self.logger.warn(f"Film Bufferbloat testi: İndirme yükü ölçülemedi{reason}.")
            return {
                "ok": False,
                "message": f"İndirme yük testi tamamlanamadı{reason} — sahte A+ üretilmedi, tekrar deneyin.",
            }

        dl_loaded_ms = round(statistics.mean(dl_samples), 1) if dl_samples else round(idle_ms + 400.0, 1)
        dl_sorted = sorted(dl_samples) if dl_samples else [dl_loaded_ms]
        dl_p95_ms = round(self._percentile(dl_sorted, 0.95), 1)
        dl_bloat = round(max(0.0, dl_loaded_ms - idle_ms), 1)
        dl_p95_bloat = round(max(0.0, dl_p95_ms - idle_ms), 1)

        total_probes = 6 + len(dl_samples) + lost_dl
        loss_pct = round(((lost_idle + lost_dl) / max(1, total_probes)) * 100.0, 1)

        bloat_grade = self._grade_bloat(dl_bloat, p95_delta_ms=dl_p95_bloat, loss_pct=loss_pct, jitter_ms=idle_jitter)

        stability_pct: int | None = None
        if len(chunk_speeds) >= 2 and statistics.mean(chunk_speeds) > 0:
            cv = statistics.stdev(chunk_speeds) / statistics.mean(chunk_speeds)
            stability_pct = max(20, min(99, int(round(100 - cv * 48))))

        grade = self._cap_cinema_grade(bloat_grade, dl_mbps, stability_pct)
        stab_ok_4k = (stability_pct is None) or (stability_pct >= 70)
        stab_ok_1080 = (stability_pct is None) or (stability_pct >= 55)

        if dl_mbps >= 20 and dl_bloat < 75 and stab_ok_4k:
            max_res = "4K Ultra HD (2160p)"
            freeze_risk = "Çok Düşük (Donmasız)"
        elif dl_mbps >= 6.5 and stab_ok_1080:
            max_res = "Full HD (1080p)"
            freeze_risk = "Düşük (Akıcı)" if dl_bloat < 80 else "Orta (Önbellek Dalgalı)"
        elif dl_mbps >= 3.0:
            max_res = "HD (720p)"
            freeze_risk = "Orta (720p Önerilir)"
        elif dl_mbps >= 1.2:
            max_res = "Standart (480p)"
            freeze_risk = "Yüksek (480p / Önbellek Bekleyin)"
        else:
            max_res = "Düşük (360p — Kota / Yoğunluk)"
            freeze_risk = "Çok Yüksek"

        if dl_bloat > 75 or dl_p95_bloat > 150 or (stability_pct is not None and stability_pct < 65):
            advice = f"Akışta dalgalanma/bloat var (Ort. +{dl_bloat} ms, P95 +{dl_p95_bloat} ms)! Sinema Profilini (BBR2) aç, AdGuard DNS uygula ve en boş 5 GHz modeme sabitle."
        elif dl_mbps < 5:
            advice = f"Bant genişliği çok sınırlı ({dl_mbps} Mbps). Sinema Profilini açıp arka plandaki DoSvc/OneDrive/Steam uygulamalarını durdurarak tüm hızı videoya ver."
        else:
            advice = f"Sinema akışı için dengeli! {max_res} çözünürlükte donmadan izleyebilirsin."

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_cdn = ex.submit(self._parallel_ping_hosts, [
                ("YouTube / Video", "youtube.com"),
                ("Netflix CDN", "netflix.com"),
                ("Twitch Akış", "twitch.tv"),
                ("Fastly / Disney+", "fastly.com"),
                ("Cloudflare CDN", "cloudflare.com"),
            ])
            f_gw = ex.submit(self.ping_gateway_vs_internet, gateway_ip)
            video_cdns = f_cdn.result()
            gw_split = f_gw.result()
        stab_log = f"%{stability_pct}" if stability_pct is not None else "Veri yok"
        self.logger.success(
            f"🎬 Sinema Bufferbloat: Not {grade} (Saf Bloat {bloat_grade}: +{dl_bloat}ms, P95 +{dl_p95_bloat}ms) • ↓{dl_mbps} Mbps • Kararlılık {stab_log} • {max_res}"
        )
        return {
            "ok": True,
            "kind": "cinema",
            "grade": grade,
            "bloat_only_grade": bloat_grade,
            "idle_ms": idle_ms,
            "idle_jitter": idle_jitter,
            "dl_loaded_ms": dl_loaded_ms,
            "dl_p95_ms": dl_p95_ms,
            "dl_bloat_ms": dl_bloat,
            "dl_p95_bloat_ms": dl_p95_bloat,
            "download_mbps": dl_mbps,
            "stability_pct": stability_pct,
            "loss_pct": loss_pct,
            "probe_count": len(dl_samples),
            "max_video_quality": max_res,
            "freeze_risk": freeze_risk,
            "advice": advice,
            "servers": video_cdns,
            "gateway_split": gw_split,
            "data_used_mb": round(dl_bytes / (1024 * 1024), 2),
        }

    def run_full_bufferbloat_lab(self, focus: str = "both", gateway_ip: str = "") -> dict:
        """
        Full-Duplex Gaming & Cinema Bufferbloat Lab (Waveform-grade):
        Measures Idle Median Ping -> Sustained 3-Stream Download Bloat -> Sustained 3-Stream Upload Bloat -> Servers & Gateway Split.
        """
        self.logger.boost(f"Full-Duplex Oyun & Sinema Bufferbloat Testi başlatıldı (odak: {focus})...")

        idle_samples, lost_idle = [], 0
        for _ in range(7):
            ms = self._tcp_ping("1.1.1.1", 443, timeout=1.8)
            if ms is not None:
                idle_samples.append(ms)
            else:
                lost_idle += 1
            time.sleep(0.05)

        if len(idle_samples) < 3:
            self.logger.error("Bufferbloat testi başarısız: İnternet erişimi yok.")
            return {"ok": False, "message": "İnternet erişimi doğrulanamadı."}

        idle_ms = round(statistics.median(idle_samples), 1)
        idle_jitter = round(statistics.stdev(idle_samples), 1) if len(idle_samples) >= 2 else 0.0

        dl = self._run_sustained_download_load(duration_sec=4.0, max_bytes=7_000_000, streams=3)
        ul = self._run_sustained_upload_load(duration_sec=3.8, max_bytes=5_500_000, streams=3)

        if dl["bytes"] < 100_000 and ul["bytes"] < 64_000:
            return {"ok": False, "message": "Yük testi sunucusu yanıt vermedi."}

        dl_samples = dl["samples"]
        dl_loaded_ms = round(statistics.mean(dl_samples), 1) if dl_samples else round(idle_ms + 300.0, 1)
        dl_p95_ms = round(self._percentile(sorted(dl_samples), 0.95), 1) if dl_samples else dl_loaded_ms
        dl_bloat = round(max(0.0, dl_loaded_ms - idle_ms), 1)
        dl_p95_bloat = round(max(0.0, dl_p95_ms - idle_ms), 1)
        dl_loss = round((dl["lost"] / max(1, len(dl_samples) + dl["lost"])) * 100.0, 1)
        dl_mbps = dl["mbps"]
        dl_bytes = dl["bytes"]
        chunk_speeds = dl["chunk_speeds"]

        ul_samples = ul["samples"]
        ul_loaded_ms = round(statistics.mean(ul_samples), 1) if ul_samples else round(idle_ms + 300.0, 1)
        ul_p95_ms = round(self._percentile(sorted(ul_samples), 0.95), 1) if ul_samples else ul_loaded_ms
        ul_bloat = round(max(0.0, ul_loaded_ms - idle_ms), 1)
        ul_p95_bloat = round(max(0.0, ul_p95_ms - idle_ms), 1)
        ul_loss = round((ul["lost"] / max(1, len(ul_samples) + ul["lost"])) * 100.0, 1)
        ul_mbps = ul["mbps"]
        ul_bytes = ul["bytes"]

        stability_pct: int | None = None
        if len(chunk_speeds) >= 2 and statistics.mean(chunk_speeds) > 0:
            cv = statistics.stdev(chunk_speeds) / statistics.mean(chunk_speeds)
            stability_pct = max(20, min(99, int(round(100 - cv * 48))))

        dl_bloat_grade = self._grade_bloat(dl_bloat, p95_delta_ms=dl_p95_bloat, loss_pct=dl_loss, jitter_ms=idle_jitter)
        dl_grade = self._cap_cinema_grade(dl_bloat_grade, dl_mbps, stability_pct)
        ul_grade = self._grade_bloat(ul_bloat, p95_delta_ms=ul_p95_bloat, loss_pct=ul_loss, jitter_ms=idle_jitter)
        if focus == "gaming":
            overall_grade = ul_grade
        elif focus == "cinema":
            overall_grade = dl_grade
        else:
            raw_overall = self._grade_bloat(
                max(dl_bloat, ul_bloat),
                p95_delta_ms=max(dl_p95_bloat, ul_p95_bloat),
                loss_pct=max(dl_loss, ul_loss),
                jitter_ms=idle_jitter,
            )
            overall_grade = self._cap_cinema_grade(raw_overall, dl_mbps, stability_pct)

        if ul_grade in ("A+", "A") and idle_ms <= 55 and idle_jitter < 12:
            gaming_verdict = "🏆 Rekabetçi FPS/MOBA Hazır (Sıfır Spike)"
            gaming_score = 94
        elif ul_grade in ("A", "B") and idle_ms <= 90:
            gaming_verdict = "⚡ Akıcı Oyun (Hafif Yük Dalgalanması)"
            gaming_score = 76
        elif ul_grade == "C":
            gaming_verdict = "⚠ Orta Ping Spike Riski — Oyun Profili + Nagle Kapalı Önerilir"
            gaming_score = 54
        else:
            gaming_verdict = "🔴 Yüksek Upload Bufferbloat — Arka Plan Yüklemeleri Kapatın!"
            gaming_score = 32

        if dl_mbps >= 20 and dl_bloat < 75 and (stability_pct is None or stability_pct >= 70):
            max_res = "4K Ultra HD (2160p)"
        elif dl_mbps >= 6.5:
            max_res = "Full HD (1080p • Donmasız)"
        elif dl_mbps >= 3.0:
            max_res = "HD (720p • Akıcı)"
        elif dl_mbps >= 1.2:
            max_res = "Standart (480p)"
        else:
            max_res = "Düşük (360p — Yoğunluk/Kota)"

        if ul_bloat > dl_bloat + 35 or ul_p95_bloat > 150:
            advice = "Upload Bufferbloat çok baskın! Oyunlarda ping fırlamasını kesmek için Oyun Profilini açın ve OneDrive/Steam gibi arka plan yüklemelerini durdurun."
        elif dl_bloat > 75 or dl_p95_bloat > 150:
            advice = "İndirme yükü altında gecikme artıyor! Dizi/Film için Sinema Profilini (Windows 11 BBR2) açıp 5 GHz modeme sabitleyin."
        elif idle_ms > 90:
            advice = "Boşta temel ping yüksek. Modem & Radar'dan daha boş bir 5 GHz modeme geçin veya Mobil Hotspot + 1420 MTU deneyin."
        else:
            advice = "Hattınız hem rekabetçi oyun hem de donmasız HD/4K film akışı için oldukça dengeli!"

        servers = self._parallel_ping_hosts([
            ("Cloudflare İstanbul Edge", "1.1.1.1"),
            ("Valve / CS2 Steam Edge", "api.steampowered.com"),
            ("Riot / Valorant Edge", "auth.riotgames.com"),
            ("AWS Frankfurt (EU-Central)", "ec2.eu-central-1.amazonaws.com"),
            ("YouTube / Video", "youtube.com"),
            ("Netflix CDN", "netflix.com"),
            ("Twitch Akış", "twitch.tv"),
            ("Cloudflare CDN", "cloudflare.com"),
        ])
        for idx, s in enumerate(servers):
            s["category"] = "game" if idx < 4 else "video"

        gw_split = self.ping_gateway_vs_internet(gateway_ip)
        used_mb = round((dl_bytes + ul_bytes) / (1024 * 1024), 2)

        self.logger.success(
            f"Full-Duplex Bufferbloat: Genel {overall_grade} (DL +{dl_bloat}ms [{dl_grade}] / UL +{ul_bloat}ms [{ul_grade}]) • ↓{dl_mbps} ↑{ul_mbps} Mbps"
        )
        return {
            "ok": True,
            "focus": focus,
            "idle_ms": idle_ms,
            "idle_jitter": idle_jitter,
            "dl_loaded_ms": dl_loaded_ms,
            "dl_p95_ms": dl_p95_ms,
            "dl_bloat_ms": dl_bloat,
            "dl_grade": dl_grade,
            "ul_loaded_ms": ul_loaded_ms,
            "ul_p95_ms": ul_p95_ms,
            "ul_bloat_ms": ul_bloat,
            "ul_grade": ul_grade,
            "grade": overall_grade,
            "download_mbps": dl_mbps,
            "upload_mbps": ul_mbps,
            "stability_pct": stability_pct,
            "gaming_verdict": gaming_verdict,
            "gaming_score": gaming_score,
            "max_video_quality": max_res,
            "advice": advice,
            "servers": servers,
            "gateway_split": gw_split,
            "data_used_mb": used_mb,
        }

    def run_speed_test(self) -> dict:
        self.logger.info("Hız testi başlatıldı (Kota dostu: ~5 MB toplam veri)...")
        pings = []
        for _ in range(4):
            ms = self._tcp_ping("1.1.1.1", 443, timeout=2.5)
            if ms is not None:
                pings.append(ms)
            time.sleep(0.05)

        if not pings:
            self.logger.error("Hız testi başarısız: İnternet erişimi yok.")
            return {"ok": False, "message": "İnternet erişimi doğrulanamadı."}

        ping_ms = int(round(statistics.mean(pings)))
        jitter_ms = int(round(max(pings) - min(pings))) if len(pings) > 1 else 0

        dl_mbps = 0.0
        dl_bytes = 0
        for url in [
            "https://speed.cloudflare.com/__down?bytes=4000000",
            "https://proof.ovh.net/files/1Mb.dat",
        ]:
            try:
                t0 = time.perf_counter()
                with requests.get(url, stream=True, timeout=14, verify=True) as r:
                    r.raise_for_status()
                    for chunk in r.iter_content(chunk_size=65536):
                        if chunk:
                            dl_bytes += len(chunk)
                        if time.perf_counter() - t0 > 9.0:
                            break
                elapsed = max(0.05, time.perf_counter() - t0)
                if dl_bytes > 50_000:
                    dl_mbps = round((dl_bytes * 8) / (elapsed * 1_000_000), 2)
                    break
            except Exception:
                continue

        ul_mbps = 0.0
        ul_bytes = 1_000_000
        try:
            payload = b"0" * ul_bytes
            t0 = time.perf_counter()
            r = requests.post("https://speed.cloudflare.com/__up", data=payload, timeout=12, verify=True)
            elapsed = max(0.05, time.perf_counter() - t0)
            if r.status_code < 400:
                ul_mbps = round((ul_bytes * 8) / (elapsed * 1_000_000), 2)
        except Exception:
            ul_mbps = 0.0

        used_mb = round((dl_bytes + (ul_bytes if ul_mbps > 0 else 0)) / (1024 * 1024), 2)
        self.logger.success(f"Hız testi tamamlandı: ↓ {dl_mbps} Mbps • ↑ {ul_mbps} Mbps • {ping_ms} ms (±{jitter_ms} ms)")
        return {
            "ok": True,
            "download_mbps": dl_mbps,
            "upload_mbps": ul_mbps,
            "ping_ms": ping_ms,
            "jitter_ms": jitter_ms,
            "data_used_mb": used_mb,
        }
