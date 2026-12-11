"""Payment-method detector.

Scans storefront HTML for payment-provider signals (BNPL/wallet scripts and
footer payment icons), classifies them via the payment provider registry, and
produces a structured payload with BNPL flagged first-class.

Stores its result under FingerprintCategory.PAYMENTS.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
from typing import Any, Optional

from ..models import DetectorResult, FingerprintCategory, register_detector
from ..payment_registry import PAYMENT_PROVIDERS, PROVIDERS_BY_ID

_log = logging.getLogger("storeprint.payments")

# Alias -> provider id, for exact-match filename detection. Aliases in the
# registry are already lowercase and space-separated ("apple pay", "shop pay").
_ALIAS_TO_PROVIDER: dict[str, str] = {
    alias: p.id for p in PAYMENT_PROVIDERS for alias in p.icon_aliases
}

_SCRIPT_CONFIDENCE = 0.90
_ICON_CONFIDENCE = 0.80
_NEGATIVE_CONFIDENCE = 0.30

# Matches payment-icon contexts: an alt/aria-label/title attribute value, a
# payment-icon-name token (payment-icons/visa, payment-icon-amex), or an
# inline-SVG <title> element's text. Shopify renders footer payment icons as
# <svg><title>Visa</title>…</svg> (no alt attribute), so the <title> element
# must be read directly. A bare `icon-<x>` is deliberately NOT matched —
# generic UI icon classes like `icon-discover-more` would false-positive on
# card-network aliases; UI-icon <title> text ("icon-search", "account") is
# harmless because no payment-provider alias collides with it.
_ICON_CONTEXT_RE = re.compile(
    r'(?:alt|aria-label|title)\s*=\s*["\']([^"\']{1,60})["\']'
    r'|payment[-_]icons?[-_/]([a-z][a-z _-]{1,20})'
    r'|<title\b[^>]*>([^<]{1,60})</title>',
    re.IGNORECASE,
)


def _icon_tokens(html: str) -> set[str]:
    """Lowercased token set drawn only from payment-icon contexts."""
    tokens: set[str] = set()
    for m in _ICON_CONTEXT_RE.finditer(html):
        token = (m.group(1) or m.group(2) or m.group(3) or "").strip().lower()
        if token:
            tokens.add(token)
    return tokens


# Image-URL-bearing attributes. srcset holds "url1 1x, url2 2x" — each URL is
# split out and tested independently.
_IMG_URL_ATTR_RE = re.compile(
    r'(?:src|data-src|srcset)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE
)


def _filename_stem(url: str) -> str:
    """Basename of a URL without query/fragment/extension, separators -> spaces."""
    path = url.split("?", 1)[0].split("#", 1)[0]
    base = path.rsplit("/", 1)[-1]
    stem = base.rsplit(".", 1)[0] if "." in base else base
    return re.sub(r"[-_]+", " ", stem).strip().lower()


def _image_filename_providers(html: str) -> dict[str, str]:
    """Provider id -> matched image basename, for payment badges rendered as
    <img src=".../afterpay.png"> with empty/absent alt text — which the
    alt/title/path tokens in _icon_tokens never inspect.

    Match rule is EXACT equality of the normalised filename stem to a known
    provider alias (not the subset rule used for alt text). This is the
    false-positive guard: 'afterpay.png' -> 'afterpay' matches alias 'afterpay',
    but a product image 'zip-up-jacket.png' -> 'zip up jacket' does not match
    alias 'zip'.
    """
    out: dict[str, str] = {}
    if not html:
        return out
    for m in _IMG_URL_ATTR_RE.finditer(html):
        for candidate in re.split(r"[,\s]+", m.group(1).strip()):
            if not candidate:
                continue
            pid = _ALIAS_TO_PROVIDER.get(_filename_stem(candidate))
            if pid and pid not in out:
                base = candidate.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
                out[pid] = base
    return out


# Words a payment badge's label may carry besides the method's name ("Visa logo", "Pay with PayPal").
_FILLER_WORDS = frozenset({
    "logo", "icon", "icons", "badge", "payment", "payments", "method", "methods", "accepted", "we", "accept",
    "pay", "with", "via", "and", "card", "cards", "svg", "png", "image",
})


def _alias_matches_icon(alias: str, icon_tokens: set[str]) -> bool:
    """Word-aware payment-icon alias match.

    A token is split into words on -, _, / and spaces. The alias matches when the token, once filler words such
    as "logo" or "icon" are set aside, is exactly the alias. So `alt="Apple Pay"`, `alt="Visa logo"` and
    `payment-icons/visa` match, while `zip` does not match `zipcode` (a different word) or `alt="Zip-up jacket"`
    (other words besides the name).
    """
    alias_words = alias.split()
    for token in icon_tokens:
        token_words = [w for w in re.split(r"[-_/ ]+", token) if w]
        rest = {w for w in token_words if w not in alias_words}
        if all(w in token_words for w in alias_words) and rest <= _FILLER_WORDS:
            return True
    return False


def scan_payment_signals(html: str) -> dict[str, list[str]]:
    """Return {provider_id: [human-readable signal strings]} found in `html`."""
    found: dict[str, list[str]] = {}
    if not html:
        return found
    lower = html.lower()
    icon_tokens = _icon_tokens(html)

    for p in PAYMENT_PROVIDERS:
        signals: list[str] = []
        for sig in p.script_signals:
            if sig in lower:
                signals.append(f"script/element: {sig}")
        for alias in p.icon_aliases:
            if _alias_matches_icon(alias, icon_tokens):
                signals.append(f"payment icon: {alias}")
                break
        if signals:
            found[p.id] = signals

    for pid, base in _image_filename_providers(html).items():
        found.setdefault(pid, []).append(f"payment image: {base}")

    return found


def merge_found(
    a: dict[str, list[str]], b: dict[str, list[str]]
) -> dict[str, list[str]]:
    """Union two scan results — signals per provider are concatenated, deduped."""
    out: dict[str, list[str]] = {k: list(v) for k, v in a.items()}
    for pid, signals in b.items():
        existing = out.setdefault(pid, [])
        for s in signals:
            if s not in existing:
                existing.append(s)
    return out


def build_payment_methods(found: dict[str, list[str]]) -> list[dict]:
    """Turn raw scan output into sorted payment-method records."""
    methods: list[dict] = []
    for pid, signals in found.items():
        prov = PROVIDERS_BY_ID[pid]
        has_script = any(s.startswith("script") for s in signals)
        methods.append({
            "provider": pid,
            "type": prov.type,
            "confidence": _SCRIPT_CONFIDENCE if has_script else _ICON_CONFIDENCE,
            "signals": signals,
        })
    methods.sort(key=lambda m: (-m["confidence"], m["provider"]))
    return methods


def derive_payment_summary(methods: list[dict]) -> dict:
    """Derived fields for cheap alerting / filtering."""
    bnpl = sorted(m["provider"] for m in methods if m["type"] == "bnpl")
    wallets = sorted(m["provider"] for m in methods if m["type"] == "wallet")
    cards = sorted(m["provider"] for m in methods if m["type"] == "card")
    return {
        "payment_methods": methods,
        "bnpl_providers": bnpl,
        "has_bnpl": bool(bnpl),
        "wallets": wallets,
        "card_networks": cards,
    }


async def _fetch_shopify_product_html(client, base_url: str) -> Optional[str]:
    """Fetch one product page so PDP-only BNPL widgets get detected.

    Resolves a product handle via /products.json?limit=1 then fetches that
    product page. Best-effort -- any failure returns None and the homepage
    result stands.
    """
    base = base_url.rstrip("/")
    try:
        r = await client.get(f"{base}/products.json?limit=1", timeout=10.0)
        if r.status_code != 200:
            return None
        products = (r.json() or {}).get("products") or []
        if not products:
            return None
        handle = products[0].get("handle")
        if not handle:
            return None
        pr = await client.get(f"{base}/products/{handle}", timeout=10.0)
        if pr.status_code != 200:
            return None
        return getattr(pr, "text", "") or None
    except Exception:
        return None


@register_detector(FingerprintCategory.PAYMENTS)
class PaymentsDetector:
    category = FingerprintCategory.PAYMENTS
    provider = "storefront_scan"

    async def detect(self, ctx: dict[str, Any]) -> DetectorResult | None:
        body = ctx.get("body") or ""
        client = ctx.get("client")
        base_url = ctx.get("base_url")
        platform = ctx.get("platform")

        if not base_url and not body:
            return None

        found = scan_payment_signals(body)
        sources: list[str] = ["homepage"] if body else []

        # Shopify product-page probe -- BNPL widgets are often PDP-only.
        if platform == "shopify" and client and base_url:
            pdp_html = await _fetch_shopify_product_html(client, base_url)
            if pdp_html:
                pdp_found = scan_payment_signals(pdp_html)
                merged = merge_found(found, pdp_found)
                if set(merged) != set(found):
                    sources.append("shopify_pdp")
                found = merged

        # shopify_only providers must not surface on non-Shopify stores.
        if platform != "shopify":
            found = {
                pid: sig for pid, sig in found.items()
                if not PROVIDERS_BY_ID[pid].shopify_only
            }

        methods = build_payment_methods(found)
        summary = derive_payment_summary(methods)
        payload = {
            "source": "+".join(sources) or "none",
            "detected_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            **summary,
        }
        confidence = max((m["confidence"] for m in methods),
                         default=_NEGATIVE_CONFIDENCE)
        signals = ([f"{m['provider']}: {m['signals'][0]}" for m in methods]
                   or ["no payment methods detected"])
        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=confidence,
            signals=signals,
            metadata=payload,
        )
