"""Result types, categories and the detector registry."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional, Protocol


class FingerprintCategory(str, Enum):
    ECOMMERCE = 'ecommerce'            # platform: Shopify, WooCommerce, BigCommerce, Magento, ...
    BOT_PROTECTION = 'bot_protection'  # Cloudflare, Akamai, DataDome, captchas, ...
    THEME = 'theme'                    # Shopify theme
    APP = 'app'                        # installed Shopify apps and third-party tools
    PAYMENTS = 'payments'              # cards, wallets, buy-now-pay-later
    SOCIAL = 'social'                  # the store's own social accounts
    ESP = 'esp'                        # email service provider, from email headers


@dataclass
class DetectorResult:
    provider: str
    category: FingerprintCategory
    confidence: float              # 0.0 to 1.0
    signals: list[str]             # which checks matched, in plain words
    metadata: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = asdict(self)
        d['category'] = self.category.value
        return d


@dataclass
class Currency:
    code: Optional[str] = None
    confidence: str = 'low'        # high, medium or low
    method: str = 'none'           # schema_org, og_meta, shopify_meta_json, shopify_js, symbol_tld, none


@dataclass
class Report:
    subject: str                   # domain, or the sender for email headers
    detections: list[DetectorResult]
    currency: Optional[Currency]
    fingerprinted_at: datetime

    @property
    def platform(self) -> Optional[str]:
        best = max((d for d in self.detections if d.category == FingerprintCategory.ECOMMERCE),
                   key=lambda d: d.confidence, default=None)
        return best.provider if best else None

    def by_category(self, category: FingerprintCategory) -> list[DetectorResult]:
        return [d for d in self.detections if d.category == category]

    def as_dict(self) -> dict:
        return {
            'subject': self.subject,
            'platform': self.platform,
            'currency': asdict(self.currency) if self.currency else None,
            'detections': [d.as_dict() for d in self.detections],
            'fingerprinted_at': self.fingerprinted_at.isoformat(),
        }


class Detector(Protocol):
    category: FingerprintCategory
    provider: str

    async def detect(self, context: dict[str, Any]) -> DetectorResult | None: ...


DETECTOR_REGISTRY: dict[FingerprintCategory, list] = {c: [] for c in FingerprintCategory}


def register_detector(category: FingerprintCategory):
    """Class decorator: instantiate the detector and add it to the registry for ``category``."""
    def wrapper(cls):
        DETECTOR_REGISTRY[category].append(cls())
        return cls
    return wrapper


def header_get(headers: dict, key: str) -> str:
    """Case-insensitive header lookup; '' when absent."""
    key_lower = key.lower()
    for k, v in headers.items():
        if k.lower() == key_lower:
            return v
    return ''


def all_headers_str(headers: dict) -> str:
    """Every header as one lowercase string, for broad pattern matching."""
    return ' '.join(f'{k}: {v}' for k, v in headers.items()).lower()
