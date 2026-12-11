"""Installed apps and storefront tools, from the page's scripts, headers and cookies.

A store runs many apps, so this emits one result (``provider='apps'``) whose ``metadata['apps']`` is the list. Hosts
the page loads that no signature claims are listed in ``metadata['unresolved']`` rather than guessed.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from ..app_signatures import APP_SIGNATURES, AppSignature
from ..models import DetectorResult, FingerprintCategory, register_detector

# First-party and common infrastructure hosts: not worth reporting as unknown apps.
_BENIGN_HOSTS = (
    'cdn.shopify.com', 'myshopify.com', 'shopifycdn', 'shopifysvc.com', 'shopifycloud.com', 'shop.app',
    'fonts.googleapis.com', 'fonts.gstatic.com', 'schema.org', 'w3.org',
)
# What the page loads: any src= (scripts, iframes, images) and <link href> (stylesheets, preloads). Plain <a href>
# links are left out, so links to the store's social accounts or blog are not reported as apps.
_LOADED_RE = re.compile(r'(?<![-\w])src\s*=\s*["\']([^"\']+)["\']|<link\b[^>]*?\bhref\s*=\s*["\']([^"\']+)["\']',
                        re.IGNORECASE)
MAX_UNRESOLVED = 50


def external_hosts(html: str, first_party: str = '') -> list[str]:
    """Third-party hosts the page loads from, in page order, without first-party or benign ones."""
    out, seen = [], set()
    for m in _LOADED_RE.finditer(html or ''):
        url = m.group(1) or m.group(2)
        if url.startswith('//'):
            url = 'https:' + url
        host = urlparse(url).netloc.lower().removeprefix('www.')
        if not host or host in seen:
            continue
        seen.add(host)
        if first_party and (host == first_party or host.endswith('.' + first_party)):
            continue
        if any(b in host for b in _BENIGN_HOSTS):
            continue
        out.append(host)
    return out


def _haystack(ctx: dict, where: str) -> str:
    if where == 'header':
        return ' '.join(f'{k}: {v}' for k, v in (ctx.get('headers') or {}).items())
    if where == 'cookie':
        return ' '.join((ctx.get('cookies') or {}).keys())
    return ctx.get('body') or ''


def detect_apps(ctx: dict, signatures: Optional[Iterable[AppSignature]] = None) -> dict:
    """{'apps': [{slug, name, category, signals}], 'unresolved': [host, ...]} for one page."""
    found, claimed = {}, set()
    for sig in signatures if signatures is not None else APP_SIGNATURES:
        hay = _haystack(ctx, sig.where)
        for rx in sig.compiled:
            m = rx.search(hay)
            if not m:
                continue
            app = found.setdefault(sig.slug, {'slug': sig.slug, 'name': sig.name, 'category': sig.category,
                                              'signals': []})
            app['signals'].append(f'{sig.where}: {rx.pattern}')
            claimed.add(m.group(0).lower())
    apps = sorted(found.values(), key=lambda a: a['slug'])
    first_party = urlparse(ctx.get('base_url') or '').netloc.lower().removeprefix('www.')
    unresolved = [h for h in external_hosts(ctx.get('body') or '', first_party)
                  if not any(c in h or h in c for c in claimed)][:MAX_UNRESOLVED]
    return {'apps': apps, 'unresolved': unresolved}


@register_detector(FingerprintCategory.APP)
class AppDetector:
    category = FingerprintCategory.APP
    provider = 'apps'

    async def detect(self, ctx: dict[str, Any]) -> DetectorResult | None:
        out = detect_apps(ctx)
        signals = [f"{len(out['apps'])} app(s) matched"]
        if out['unresolved']:
            signals.append(f"{len(out['unresolved'])} unresolved host(s)")
        return DetectorResult(self.provider, self.category, 0.9 if out['apps'] else 0.3, signals, out)
