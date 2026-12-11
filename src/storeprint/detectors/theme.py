"""Shopify theme detector.

Every Shopify storefront sets a ``Shopify.theme`` JavaScript global with the live theme's name, its Theme Store id
(null for a custom theme) and its role. This reads it. Other platforms get a low-confidence negative.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from ..models import DetectorResult, FingerprintCategory, register_detector
from ..theme_store import THEME_STORE_NAMES

_THEME_OBJ_RE = re.compile(r'Shopify\.theme\s*=\s*(\{.*?\})\s*;', re.DOTALL)
# Field-by-field fallbacks for when the object is not strict JSON.
_NAME_RE = re.compile(r'"name"\s*:\s*"([^"]+)"')
_TSID_RE = re.compile(r'"theme_store_id"\s*:\s*(\d+|null)')
_ID_RE = re.compile(r'"id"\s*:\s*(\d+)')
_ROLE_RE = re.compile(r'"role"\s*:\s*"([^"]+)"')
_SCHEMA_RE = re.compile(r'"schema_name"\s*:\s*"([^"]+)"')


def _slug(s: str) -> str:
    return re.sub(r'[^a-z0-9]+', '-', s.strip().lower()).strip('-') or 'theme'


def _int_or_none(v: Any) -> Optional[int]:
    if v in (None, 'null', ''):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _negative(reason: str) -> DetectorResult:
    return DetectorResult('none', FingerprintCategory.THEME, 0.30, [reason],
                          {'name': None, 'schema_name': None, 'theme_store_id': None, 'theme_store_name': None,
                           'theme_id': None, 'role': None})


def parse_shopify_theme(html: str) -> Optional[dict]:
    """{'name', 'schema_name', 'theme_store_id', 'theme_id', 'role'} from the Shopify.theme global, or None."""
    m = _THEME_OBJ_RE.search(html or '')
    if not m:
        return None
    raw = m.group(1)
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if isinstance(data, dict):
        out = {'name': data.get('name'), 'schema_name': data.get('schema_name'),
               'theme_store_id': _int_or_none(data.get('theme_store_id')),
               'theme_id': _int_or_none(data.get('id')), 'role': data.get('role')}
    else:
        def grab(rx):
            mm = rx.search(raw)
            return mm.group(1) if mm else None
        out = {'name': grab(_NAME_RE), 'schema_name': grab(_SCHEMA_RE),
               'theme_store_id': _int_or_none(grab(_TSID_RE)), 'theme_id': _int_or_none(grab(_ID_RE)),
               'role': grab(_ROLE_RE)}
    if not out['name'] and out['theme_store_id'] is None and out['theme_id'] is None:
        return None
    return out


@register_detector(FingerprintCategory.THEME)
class ShopifyThemeDetector:
    category = FingerprintCategory.THEME
    provider = 'auto'

    async def detect(self, ctx: dict[str, Any]) -> DetectorResult | None:
        if ctx.get('platform') != 'shopify':
            return _negative('not a Shopify store')
        t = parse_shopify_theme(ctx.get('body') or '')
        if t is None:
            return _negative('Shopify.theme global not found')
        # schema_name is the theme the store started from (e.g. "Dawn") even when it has been renamed.
        label = t['schema_name'] or t['name']
        if t['theme_store_id'] is not None:
            provider = str(t['theme_store_id'])
        elif label:
            provider = _slug(label)
        else:
            provider = f"theme-{t['theme_id']}"
        signals = ['parsed Shopify.theme global']
        if t['theme_store_id'] is not None:
            signals.append(f"theme_store_id={t['theme_store_id']}")
        meta = {**t, 'theme_store_name': THEME_STORE_NAMES.get(t['theme_store_id'])}
        return DetectorResult(provider, self.category, 0.92 if t['name'] else 0.75, signals, meta)
