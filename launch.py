import ctypes
import os
import sys
import threading
import traceback
from datetime import datetime
from pathlib import Path

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    APP_DIR = Path(sys._MEIPASS).resolve()
else:
    APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from PIL import Image
import pystray
import webview

from assets.generate_icons import generate_all
from backend.api_bridge import GsbApexApi
from backend.updater import cleanup_old_update_artifacts


APP_ID = "Kaan.GSB.APEX.Ultimate.10"


def check_webview2_runtime() -> bool:
    """Checks whether Microsoft Edge WebView2 Runtime is installed (pre-installed on Win 11; guides Win 10 users cleanly)."""
    import winreg
    wv2_guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{wv2_guid}"),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{wv2_guid}"),
        (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{wv2_guid}"),
    ]
    for hive, sub in roots:
        try:
            with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ) as k:
                pv, _ = winreg.QueryValueEx(k, "pv")
                if pv and str(pv) != "0.0.0.0":
                    return True
        except OSError:
            continue
    return False


_CRASH_MAX_BYTES = 256 * 1024
_CRASH_KEEP_BYTES = 128 * 1024


def _write_crash_entry(crash_dir: Path, prefix: str, tb_txt: str) -> None:
    """Appends a PII-masked crash entry and rotates crash.log to the last 128 KB if it exceeds 256 KB."""
    import re
    crash_dir.mkdir(parents=True, exist_ok=True)
    cleaned = re.sub(r"\b[1-9]\d{10}\b", "***TC***", tb_txt or "")
    cleaned = re.sub(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"'<>|,]+", "%USERPROFILE%", cleaned, flags=re.I)
    line = f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {prefix}\n{cleaned}\n"[-4000:]
    log_path = crash_dir / "crash.log"
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(line)
    if log_path.stat().st_size > _CRASH_MAX_BYTES:
        raw = log_path.read_bytes()[-_CRASH_KEEP_BYTES:]
        tmp = log_path.with_suffix(".log.tmp")
        tmp.write_bytes(raw)
        tmp.replace(log_path)


def _install_crash_guard():
    """Captures unhandled exceptions into %APPDATA%\\GSB_APEX\\crash.log without ever leaking credentials or user paths."""
    crash_dir = Path(os.environ.get("APPDATA") or str(Path.home())) / "GSB_APEX"

    def _write_crash(prefix: str, exc_type, exc_value, exc_tb):
        try:
            tb_txt = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
            _write_crash_entry(crash_dir, prefix, tb_txt)
        except Exception:
            pass

    sys.excepthook = lambda et, ev, tb: _write_crash("MAIN", et, ev, tb)
    threading.excepthook = lambda args: _write_crash(f"THREAD:{getattr(args.thread, 'name', '?')}", args.exc_type, args.exc_value, args.exc_traceback)


def set_windows_app_id():
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except Exception:
        pass


def acquire_single_instance():
    try:
        mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\GSB_APEX_SINGLE_INSTANCE")
        if not mutex:
            mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\GSB_APEX_SINGLE_INSTANCE")
        last_err = ctypes.windll.kernel32.GetLastError()
        if last_err == 183:
            for title in ("GSB APEX ULTIMATE", "GSB APEX PRO", "GSB APEX"):
                hwnd = ctypes.windll.user32.FindWindowW(None, title)
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 9)
                    ctypes.windll.user32.SetForegroundWindow(hwnd)
                    break
            return None
        return mutex
    except Exception:
        return True


def main():
    _install_crash_guard()
    cleanup_old_update_artifacts()
    set_windows_app_id()
    if not check_webview2_runtime():
        import webbrowser
        res = ctypes.windll.user32.MessageBoxW(
            0,
            "GSB APEX arayüzü için Microsoft Edge WebView2 Runtime gereklidir.\n\n"
            "Windows 10 sistemlerde eksik olabilir. Resmi Microsoft indirme sayfasını şimdi açmak ister misiniz?",
            "GSB APEX — WebView2 Gerekli",
            0x04 | 0x30,  # MB_YESNO | MB_ICONWARNING
        )
        if res == 6:  # IDYES
            webbrowser.open("https://developer.microsoft.com/en-us/microsoft-edge/webview2/#download-section")
        return
    mutex = acquire_single_instance()
    if mutex is None:
        return

    assets_dir = APP_DIR / "assets"
    ico_path = assets_dir / "app.ico"
    if not ico_path.exists():
        generate_all(assets_dir)

    tray_icon_ref = {"icon": None}
    window_ref = {"win": None}
    force_exit = {"flag": False}

    def on_status_change(connected: bool):
        ic = tray_icon_ref.get("icon")
        if ic:
            try:
                img_path = assets_dir / ("tray_connected.png" if connected else "tray_idle.png")
                ic.icon = Image.open(img_path)
                gq = (api.portal.last_status or {}).get("general_quota")
                qtxt = f" • {gq['remaining_gb']:.2f} GB" if gq else ""
                ic.title = f"GSB APEX v10.0.10 — Bağlı{qtxt}" if connected else "GSB APEX v10.0.10 — Hazır"
            except Exception:
                pass

    def on_notify(title: str, msg: str):
        ic = tray_icon_ref.get("icon")
        if ic:
            try:
                ic.notify(msg, title)
            except Exception:
                pass

    demo_mode = "--demo" in sys.argv
    api = GsbApexApi(APP_DIR, on_status_change=on_status_change, on_notify=on_notify, demo_mode=demo_mode)
    ui_index = (APP_DIR / "ui" / "index.html").resolve()

    window = webview.create_window(
        title="GSB APEX",
        url=ui_index.as_uri(),
        js_api=api,
        width=1390,
        height=880,
        min_size=(1060, 700),
        background_color="#0f1318",
        text_select=False,
    )
    window_ref["win"] = window
    api.attach_window(window)

    def show_window(icon=None, item=None):
        w = window_ref.get("win")
        if w:
            try:
                w.show()
                w.restore()
            except Exception:
                pass

    def tray_reconnect(icon=None, item=None):
        threading.Thread(target=api.login_gsb, daemon=True).start()

    def tray_rescue(icon=None, item=None):
        threading.Thread(target=api.smart_rescue_and_login, daemon=True).start()

    def tray_best_modem(icon=None, item=None):
        threading.Thread(target=api.connect_best_modem, daemon=True).start()

    def tray_profile(key):
        return lambda icon=None, item=None: threading.Thread(target=lambda: api.apply_boost_profile(key), daemon=True).start()

    def tray_lock_vault(icon=None, item=None):
        threading.Thread(target=api.lock_vault, daemon=True).start()

    def quit_app(icon=None, item=None):
        force_exit["flag"] = True
        try:
            api.shutdown()
        except Exception:
            pass
        ic = tray_icon_ref.get("icon")
        if ic:
            try:
                ic.stop()
            except Exception:
                pass
        w = window_ref.get("win")
        if w:
            try:
                w.destroy()
            except Exception:
                pass

    def on_closing():
        if force_exit["flag"]:
            return True
        if api.storage.get_settings().get("minimize_to_tray", True):
            window.hide()
            return False
        quit_app()
        return True

    def quit_for_update():
        """Guaranteed process exit for atomic EXE swap even if EdgeChromium or storage flush stalls."""
        threading.Timer(1.0, lambda: os._exit(0)).start()
        quit_app()

    window.events.closing += on_closing
    api.attach_exit_callback(quit_for_update)

    def start_tray():
        img = Image.open(assets_dir / "tray_idle.png")
        menu = pystray.Menu(
            pystray.MenuItem("GSB APEX'i Aç", show_window, default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("⚡ Genel Hızlı (Günlük)", tray_profile("general_fast")),
            pystray.MenuItem("🎬 Sinema (Dizi/Film) Modu", tray_profile("cinema")),
            pystray.MenuItem("🎯 Oyun (Düşük Ping) Modu", tray_profile("gaming")),
            pystray.MenuItem("📱 Mobil Veri / Hotspot Modu", tray_profile("mobile")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("◎ En İyi Modeme Geç", tray_best_modem),
            pystray.MenuItem("↻ GSB Bağlan / Doğrula", tray_reconnect),
            pystray.MenuItem("⚡ Site Açılmıyor / Turbo Kurtar", tray_rescue),
            pystray.MenuItem("🔒 Hesap Kasasını Kilitle", tray_lock_vault),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Çıkış", quit_app),
        )
        ic = pystray.Icon("GSB_APEX", img, "GSB APEX v10.0.10 — by Kaan", menu)
        tray_icon_ref["icon"] = ic
        ic.run()

    threading.Thread(target=start_tray, daemon=True, name="ApexTray").start()

    if "--minimized" in sys.argv:
        def _hide_after_start():
            window.hide()
        webview.start(func=_hide_after_start, gui="edgechromium", icon=str(ico_path), debug=False, private_mode=True)
    else:
        webview.start(gui="edgechromium", icon=str(ico_path), debug=False, private_mode=True)

    try:
        api.shutdown()
    except Exception:
        pass


if __name__ == "__main__":
    main()
