"""Fetch a storefront once, run the detectors on it, and work out its currency.

    report = await fingerprint('https://example-store.com')
    report.platform                # 'shopify'
    report.as_dict()

Order matters: the platform and bot-protection detectors run first, in parallel. The rest (theme, apps, payments,
social) run afterwards because some of them behave differently on Shopify. A few detectors make small extra requests
to the same site (``/cart.js``, ``/products.json?limit=1``, ``/meta.json`` and similar); nothing is fetched from
any other site.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Iterable, Optional
from urllib.parse import urlparse

from . import __version__
from . import detectors  # noqa: F401  (registers the detectors)
from .models import DETECTOR_REGISTRY, Currency, DetectorResult, FingerprintCategory, Report

USER_AGENT = f'storeprint/{__version__} (+https://github.com/gvdb-dev/storeprint)'
URL_CATEGORIES = (
    FingerprintCategory.ECOMMERCE, FingerprintCategory.BOT_PROTECTION, FingerprintCategory.THEME,
    FingerprintCategory.APP, FingerprintCategory.PAYMENTS, FingerprintCategory.SOCIAL,
)
_FIRST = (FingerprintCategory.ECOMMERCE, FingerprintCategory.BOT_PROTECTION)


async def run_detectors(category: FingerprintCategory, ctx: dict) -> list[DetectorResult]:
    """Every registered detector for ``category``, highest confidence first. A detector that raises is skipped."""
    results = await asyncio.gather(*(d.detect(ctx) for d in DETECTOR_REGISTRY.get(category, [])),
                                   return_exceptions=True)
    return sorted((r for r in results if isinstance(r, DetectorResult)), key=lambda r: r.confidence, reverse=True)


# ------------------------------------------------------------------------------------------ currency

_SYMBOLS = {'£': 'GBP', '€': 'EUR', '₹': 'INR', 'R$': 'BRL', '₩': 'KRW', '₫': 'VND', '฿': 'THB'}
_DOLLAR_TLDS = {'com.au': 'AUD', 'au': 'AUD', 'co.nz': 'NZD', 'nz': 'NZD', 'ca': 'CAD', 'com.sg': 'SGD',
                'sg': 'SGD', 'com.hk': 'HKD', 'hk': 'HKD', 'com.mx': 'MXN', 'mx': 'MXN'}


def detect_currency(body: str, domain: str) -> Currency:
    """The store's currency from the page, most reliable source first.

    1. schema.org priceCurrency (microdata or JSON-LD), 2. Open Graph og:price:currency, 3. Shopify's own globals,
    4. a lone "currency" code in the page, 5. the currency symbol, with the domain's country to tell dollars apart.

    On a Shopify store with several markets, the page shows the visitor's currency, which depends on where the
    request comes from. ``fingerprint`` asks ``/meta.json`` for the store's base currency instead.
    """
    for rx in (r'(?:itemprop|property)=["\']priceCurrency["\'][^>]*content=["\']([A-Z]{3})["\']',
               r'content=["\']([A-Z]{3})["\'][^>]*(?:itemprop|property)=["\']priceCurrency["\']',
               r'"priceCurrency"\s*:\s*"([A-Z]{3})"'):
        m = re.search(rx, body)
        if m:
            return Currency(m.group(1), 'high', 'schema_org')
    for rx in (r'property=["\']og:price:currency["\'][^>]*content=["\']([A-Z]{3})["\']',
               r'content=["\']([A-Z]{3})["\'][^>]*property=["\']og:price:currency["\']'):
        m = re.search(rx, body)
        if m:
            return Currency(m.group(1), 'high', 'og_meta')
    for rx in (r'Shopify\.currency\s*=\s*\{[^}]*?["\']active["\']\s*:\s*["\']([A-Z]{3})["\']',
               r'Shopify\.currency\.active\s*=\s*["\']([A-Z]{3})["\']',
               r'["\'](?:shopCurrency|shop_currency)["\']\s*:\s*["\']([A-Z]{3})["\']'):
        m = re.search(rx, body)
        if m:
            return Currency(m.group(1), 'high', 'shopify_js')
    # A generic "currency":"XXX" is only trusted when the page holds one distinct code; a multi-currency store
    # lists all of them, and the first one is not the store's.
    codes = set(re.findall(r'"currency"\s*:\s*"([A-Z]{3})"', body))
    if len(codes) == 1:
        return Currency(codes.pop(), 'medium', 'shopify_js')
    for symbol, code in _SYMBOLS.items():
        if symbol in body:
            return Currency(code, 'medium', 'symbol_tld')
    d = domain.lower()
    if '$' in body:
        for tld, code in _DOLLAR_TLDS.items():
            if d.endswith('.' + tld):
                return Currency(code, 'medium', 'symbol_tld')
        return Currency('USD', 'low', 'symbol_tld')
    if '¥' in body:
        if d.endswith('.jp'):
            return Currency('JPY', 'medium', 'symbol_tld')
        if d.endswith('.cn'):
            return Currency('CNY', 'medium', 'symbol_tld')
    return Currency()


async def shopify_base_currency(client, base_url: str) -> Optional[str]:
    """The base currency from Shopify's ``/meta.json`` (the same wherever the request comes from), or None."""
    try:
        r = await client.get(f'{base_url}/meta.json')
        m = re.search(r'"currency"\s*:\s*"([A-Z]{3})"', r.text or '')
        return m.group(1) if r.status_code == 200 and m else None
    except Exception:
        return None


# ------------------------------------------------------------------------------------------ fingerprint

def _cookies(response) -> dict:
    try:
        return {k: v for k, v in response.cookies.items()}
    except Exception:
        return {}


async def _fetch(client, url: str):
    p = urlparse(url if '://' in url else f'https://{url}')
    base = f'{p.scheme}://{p.netloc}'
    try:
        return base, await client.get(base)
    except Exception:
        # Many stores answer only on www.
        if p.netloc.startswith('www.'):
            raise
        www = f'{p.scheme}://www.{p.netloc}'
        return www, await client.get(www)


async def fingerprint(url: str, categories: Optional[Iterable[FingerprintCategory]] = None,
                      client=None, timeout: float = 15.0) -> Report:
    """Fetch ``url``'s home page and run the detectors for ``categories`` (default: all of them).

    ``client`` is anything with an async ``get(url)`` returning an httpx-like response (``status_code``,
    ``headers``, ``cookies``, ``text``); by default an httpx client is created and closed. Pass your own to add
    proxies, retries or caching.
    """
    req = set(categories) if categories is not None else set(URL_CATEGORIES)
    own = client is None
    if own:
        import httpx
        client = httpx.AsyncClient(follow_redirects=True, timeout=timeout, headers={'User-Agent': USER_AGENT})
    try:
        base_url, resp = await _fetch(client, url)
        final = str(getattr(resp, 'url', '') or base_url)
        if final.startswith('http'):
            fp = urlparse(final)
            base_url = f'{fp.scheme}://{fp.netloc}'
        domain = urlparse(base_url).netloc.removeprefix('www.')
        ctx = {'headers': {k.lower(): v for k, v in resp.headers.items()}, 'cookies': _cookies(resp),
               'body': resp.text or '', 'client': client, 'base_url': base_url}
        first = [c for c in _FIRST if c in req or c == FingerprintCategory.ECOMMERCE]
        gathered = dict(zip(first, await asyncio.gather(*(run_detectors(c, ctx) for c in first))))
        ecom = gathered.get(FingerprintCategory.ECOMMERCE, [])
        ctx['platform'] = ecom[0].provider if ecom else None
        results: list[DetectorResult] = []
        for c in _FIRST:
            if c in req:
                results += gathered.get(c, [])
        currency = detect_currency(ctx['body'], domain)
        if ctx['platform'] == 'shopify':
            base_cur = await shopify_base_currency(client, base_url)
            if base_cur:
                currency = Currency(base_cur, 'high', 'shopify_meta_json')
        for c in URL_CATEGORIES:
            if c in req and c not in _FIRST:
                results += await run_detectors(c, ctx)
        return Report(domain, results, currency, datetime.now(timezone.utc))
    finally:
        if own:
            await client.aclose()


async def fingerprint_email(headers: dict) -> Report:
    """Which email service provider sent a message, from its raw headers ({name: value})."""
    from .models import header_get
    ctx = {'email_headers': headers}
    results = await run_detectors(FingerprintCategory.ESP, ctx)
    sender = header_get(headers, 'from') or header_get(headers, 'return-path') or 'unknown'
    return Report(sender, results, None, datetime.now(timezone.utc))
