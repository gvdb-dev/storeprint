"""Find out what an online store runs on: platform, Shopify theme and apps, payments, bot protection, socials.

    import asyncio
    from storeprint import fingerprint

    report = asyncio.run(fingerprint('https://example-store.com'))
    print(report.platform, report.as_dict())
"""
__version__ = '0.1.0'

from .engine import detect_currency, fingerprint, fingerprint_email  # noqa: E402
from .models import Currency, DetectorResult, FingerprintCategory, Report  # noqa: E402

__all__ = ['fingerprint', 'fingerprint_email', 'detect_currency', 'Report', 'DetectorResult', 'Currency',
           'FingerprintCategory']
