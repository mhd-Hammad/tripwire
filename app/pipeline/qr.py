"""Evidence tool: read QR codes in a screenshot and hand their links to the rest of the investigation.

A QR code hides where a link goes until it is scanned, which is why scammers use them on fake
parcel notes, parking tickets and "scan to pay" posters.
"""

from __future__ import annotations

import asyncio
import io
import re

from app.pipeline.evidence import Evidence, Signal

MAX_PIXELS = 25_000_000
DECODE_TIMEOUT_S = 8.0
MAX_CODES = 5

_BARE_DOMAIN = re.compile(r"^(?:www\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:[/?#]\S*)?$", re.IGNORECASE)


def _decode_sync(data: bytes) -> list[str]:
    from PIL import Image  # imported here so the app still starts if the image libraries are missing
    import zxingcpp

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    with Image.open(io.BytesIO(data)) as img:
        if img.width * img.height > MAX_PIXELS:  # read from the header, before the pixels are loaded
            raise ValueError("image too large")
        img = img.convert("RGB")
    codes = zxingcpp.read_barcodes(img)
    return [c.text for c in codes if c.format == zxingcpp.BarcodeFormat.QRCode and c.text][:MAX_CODES]


def split_payloads(payloads: list[str]) -> tuple[list[str], list[str]]:
    """Return (links, other payloads such as wifi or contact cards)."""
    urls: list[str] = []
    other: list[str] = []
    for raw in payloads:
        p = raw.strip()[:2000]
        if re.match(r"^https?://", p, re.IGNORECASE):
            urls.append(p)
        elif _BARE_DOMAIN.match(p):
            urls.append(p)
        elif p:
            other.append(p)
    return urls, other


async def read_qr_codes(image: bytes) -> Evidence:
    ev = Evidence(tool="qr", target="screenshot")
    try:
        payloads = await asyncio.wait_for(asyncio.to_thread(_decode_sync, image), timeout=DECODE_TIMEOUT_S)
    except asyncio.TimeoutError:
        ev.ok, ev.error = False, "timeout"
        return ev
    except Exception as exc:  # noqa: BLE001 - a corrupt or odd image must not stop the investigation
        ev.ok, ev.error = False, type(exc).__name__
        return ev

    urls, other = split_payloads(payloads)
    ev.data = {"count": len(payloads), "urls": urls, "other": len(other)}
    if urls:
        ev.signals.append(Signal(
            code="qr_code_link", severity="low",
            message="A link is hidden inside a QR code, so you cannot see where it leads before you scan it.",
        ))
    return ev
