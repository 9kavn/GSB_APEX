from pathlib import Path
from PIL import Image, ImageDraw


def draw_apex_icon(size: int = 256, accent=(226, 179, 76), bg=(15, 20, 26), ring=(46, 196, 146)) -> Image.Image:
    """Draws a crisp geometric GSB APEX emblem (hex shield + signal wave + apex chevron)."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(size * 0.06)
    rad = int(size * 0.22)

    # Rounded dark metallic tile
    d.rounded_rectangle([pad, pad, size - pad, size - pad], radius=rad, fill=bg, outline=accent, width=max(2, size // 28))

    cx, cy = size // 2, size // 2

    # Subtle radar rings
    for factor, alpha in [(0.34, 70), (0.24, 110)]:
        r = int(size * factor)
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(accent[0], accent[1], accent[2], alpha), width=max(1, size // 64))

    # Apex A-chevron / Signal Pulse bolt
    w = max(3, int(size * 0.065))
    pts = [
        (int(size * 0.20), int(size * 0.62)),
        (int(size * 0.35), int(size * 0.62)),
        (int(size * 0.46), int(size * 0.28)),
        (int(size * 0.56), int(size * 0.72)),
        (int(size * 0.66), int(size * 0.45)),
        (int(size * 0.73), int(size * 0.62)),
        (int(size * 0.82), int(size * 0.62)),
    ]
    d.line(pts, fill=accent, width=w, joint="curve")

    # Top glowing status dot
    dr = max(3, int(size * 0.065))
    d.ellipse([cx - dr, int(size * 0.16) - dr, cx + dr, int(size * 0.16) + dr], fill=ring)
    return img


def generate_all(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    main = draw_apex_icon(256, accent=(232, 185, 78), bg=(15, 20, 26), ring=(52, 211, 153))
    main.save(out_dir / "app.ico", format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
    main.save(out_dir / "app_icon.png")

    tray_ok = draw_apex_icon(64, accent=(52, 211, 153), bg=(15, 20, 26), ring=(52, 211, 153))
    tray_ok.save(out_dir / "tray_connected.png")

    tray_idle = draw_apex_icon(64, accent=(232, 185, 78), bg=(15, 20, 26), ring=(245, 158, 11))
    tray_idle.save(out_dir / "tray_idle.png")


if __name__ == "__main__":
    generate_all(Path(__file__).resolve().parent)
    print("Icons generated successfully.")
