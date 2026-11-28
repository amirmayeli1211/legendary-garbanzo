"""QR payload generation that works with or without Pillow installed.

The panel's link/QR endpoints must never 500 because an optional image backend
is missing. PNG is used when Pillow is present; otherwise a self-contained SVG
data URL is returned, which the browser renders identically in an <img> tag.
"""
from __future__ import annotations

import base64
import io


def qr_data_url(text: str) -> str:
    import qrcode

    try:
        import PIL  # noqa: F401  # qrcode's PNG writer needs Pillow
    except ImportError:
        from qrcode.image.svg import SvgPathImage

        image = qrcode.make(text, image_factory=SvgPathImage)
        out = io.BytesIO()
        image.save(out)
        return "data:image/svg+xml;base64," + base64.b64encode(out.getvalue()).decode("ascii")

    out = io.BytesIO()
    from qrcode.image.pil import PilImage
    png_image = qrcode.make(text, image_factory=PilImage)
    png_image.save(out, format="PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode("ascii")
