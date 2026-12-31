import io
from pathlib import Path

import qrcode


def _build_qr(data: str) -> qrcode.QRCode:
    if not data:
        raise ValueError("QR data must not be empty")
    qr = qrcode.QRCode(
        version=None,  # Auto-select the smallest QR version that fits
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=8,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr


def render_terminal_qr(data: str) -> str:
    """Print an ASCII QR code to the terminal and return the rendered string."""
    qr = _build_qr(data)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    rendered = buf.getvalue()
    print(rendered, end="")
    return rendered


def save_qr_png(data: str, path: str | Path) -> Path:
    """Save a QR code PNG to disk and return the resolved path."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    qr = _build_qr(data)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(out_path)
    return out_path
