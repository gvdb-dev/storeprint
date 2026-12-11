"""storeprint URL [URL ...] [--only platform,theme,...] [--json]"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from .engine import URL_CATEGORIES, fingerprint
from .models import FingerprintCategory

ALIASES = {'platform': FingerprintCategory.ECOMMERCE, 'ecommerce': FingerprintCategory.ECOMMERCE,
           'bot': FingerprintCategory.BOT_PROTECTION, 'bot_protection': FingerprintCategory.BOT_PROTECTION,
           'theme': FingerprintCategory.THEME, 'apps': FingerprintCategory.APP, 'app': FingerprintCategory.APP,
           'payments': FingerprintCategory.PAYMENTS, 'social': FingerprintCategory.SOCIAL}


def _summary(report) -> str:
    d = report.as_dict()
    lines = [f"{d['subject']}", f"  platform   {d['platform'] or 'unknown'}"]
    cur = d['currency'] or {}
    if cur.get('code'):
        lines.append(f"  currency   {cur['code']} ({cur['method']})")
    for det in report.detections:
        c, m = det.category, det.metadata
        if c == FingerprintCategory.THEME and det.provider != 'none':
            lines.append(f"  theme      {m.get('name')}" + (f" (based on {m['schema_name']})"
                                                         if m.get('schema_name') and m.get('schema_name') != m.get('name') else ''))
        elif c == FingerprintCategory.APP:
            names = ', '.join(a['name'] for a in m.get('apps', []))
            lines.append(f"  apps       {names or 'none recognised'}")
            if m.get('unresolved'):
                lines.append(f"  unknown    {', '.join(m['unresolved'][:8])}")
        elif c == FingerprintCategory.PAYMENTS and m.get('payment_methods'):
            lines.append(f"  payments   {', '.join(p['provider'] for p in m['payment_methods'])}")
        elif c == FingerprintCategory.SOCIAL and m.get('social_accounts'):
            lines.append(f"  social     {', '.join(a['url'] for a in m['social_accounts'])}")
        elif c == FingerprintCategory.BOT_PROTECTION:
            lines.append(f"  protection {det.provider} ({det.confidence:.2f})")
    return '\n'.join(lines)


async def _run(args) -> int:
    cats = [ALIASES[x.strip()] for x in args.only.split(',')] if args.only else list(URL_CATEGORIES)
    code = 0
    for url in args.urls:
        try:
            report = await fingerprint(url, cats, timeout=args.timeout)
        except Exception as e:
            print(f'{url}: could not fetch ({type(e).__name__}: {e})', file=sys.stderr)
            code = 1
            continue
        print(json.dumps(report.as_dict(), indent=2) if args.json else _summary(report))
    return code


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='storeprint', description='What an online store runs on.')
    p.add_argument('urls', nargs='+')
    p.add_argument('--only', help=f"comma-separated: {', '.join(sorted(ALIASES))}")
    p.add_argument('--json', action='store_true')
    p.add_argument('--timeout', type=float, default=15.0)
    return asyncio.run(_run(p.parse_args(argv)))


if __name__ == '__main__':
    sys.exit(main())
