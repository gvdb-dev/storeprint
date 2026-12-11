"""Social-account detector.

Parses storefront HTML for links to the store's own social accounts. Sources,
highest confidence first:
  - JSON-LD "sameAs" arrays (the canonical list when present)
  - <a href> anchors anywhere on the page

Share/intent links are excluded; one account is kept per platform.
Stores its result under FingerprintCategory.SOCIAL.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
from typing import Any
from urllib.parse import urlparse

from ..models import DetectorResult, FingerprintCategory, register_detector
from ..social_registry import (
    SHARE_LINK_MARKERS,
    platform_for_host,
)

_log = logging.getLogger("storeprint.social")

_SAMEAS_CONFIDENCE = 0.95
_ANCHOR_CONFIDENCE = 0.85
_NEGATIVE_CONFIDENCE = 0.30

_ANCHOR_HREF_RE = re.compile(
    r'<a\b[^>]*(?<![-\w])href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE
)
_SAMEAS_RE = re.compile(
    r'"sameAs"\s*:\s*(\[[^\]]*\]|"[^"]*")', re.IGNORECASE
)
_URL_IN_JSON_RE = re.compile(r'"(https?://[^"\s]+)"')


def extract_handle(platform_id: str, url: str) -> str | None:
    """Pull a human-readable account handle from a social URL path.

    Returns None when the URL identifies a real account but carries no vanity
    handle — facebook.com/profile.php?id=N (numeric-id page) or
    youtube.com/channel/UC... (opaque channel id). parse_social_accounts still
    keeps such accounts; they just render as the bare platform name.
    """
    path = urlparse(url).path.strip("/")
    if not path:
        return None
    parts = path.split("/")
    seg = parts[0]

    if platform_id == "facebook":
        # /profile.php?id=N — numeric-id page, no vanity handle.
        if seg.lower() == "profile.php":
            return None
        return seg.lstrip("@") or None

    if platform_id == "youtube":
        # /c/Name and /user/Name carry a name; /@handle is a handle;
        # /channel/UC... is an opaque channel id, not a display handle.
        if seg in ("c", "user"):
            return (parts[1].lstrip("@") if len(parts) > 1 else None) or None
        if seg == "channel":
            return None
        return seg.lstrip("@") or None

    return seg.lstrip("@") or None


def _is_share_link(url: str) -> bool:
    low = url.lower()
    return any(marker in low for marker in SHARE_LINK_MARKERS)


def parse_social_accounts(html: str) -> list[dict]:
    """Return one {platform, url, handle, confidence} record per platform."""
    if not html:
        return []
    accounts: dict[str, dict] = {}

    def consider(url: str, confidence: float) -> None:
        if not url or _is_share_link(url):
            return
        if url.startswith("//"):
            url = "https:" + url
        if not url.lower().startswith("http"):
            return
        parsed = urlparse(url)
        platform = platform_for_host(parsed.netloc)
        if platform is None:
            return
        if not parsed.path.strip("/"):
            return  # bare platform root -- a "follow us" stub, not an account
        # handle may be None for a real account with no vanity name
        # (facebook profile.php, youtube /channel/UC...) -- keep it anyway.
        handle = extract_handle(platform.id, url)
        existing = accounts.get(platform.id)
        if existing and existing["confidence"] >= confidence:
            return
        accounts[platform.id] = {
            "platform": platform.id,
            "url": url,
            "handle": handle,
            "confidence": confidence,
        }

    # JSON-LD sameAs first -- wins on confidence.
    for m in _SAMEAS_RE.finditer(html):
        for url in _URL_IN_JSON_RE.findall(m.group(1)):
            consider(url, _SAMEAS_CONFIDENCE)

    # Anchor hrefs.
    for m in _ANCHOR_HREF_RE.finditer(html):
        consider(m.group(1), _ANCHOR_CONFIDENCE)

    return sorted(accounts.values(), key=lambda a: a["platform"])


@register_detector(FingerprintCategory.SOCIAL)
class SocialDetector:
    category = FingerprintCategory.SOCIAL
    provider = "storefront_scan"

    async def detect(self, ctx: dict[str, Any]) -> DetectorResult | None:
        body = ctx.get("body") or ""
        if not body:
            return None
        accounts = parse_social_accounts(body)
        payload = {
            "source": "homepage",
            "detected_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "social_accounts": accounts,
            "platforms": sorted(a["platform"] for a in accounts),
        }
        confidence = max((a["confidence"] for a in accounts),
                         default=_NEGATIVE_CONFIDENCE)
        signals = ([f"{a['platform']}: {a['handle'] or '(no handle)'}"
                    for a in accounts]
                   or ["no social accounts detected"])
        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=confidence,
            signals=signals,
            metadata=payload,
        )
