# storeprint

[![PyPI](https://img.shields.io/pypi/v/storeprint)](https://pypi.org/project/storeprint/)

Find out what an online store runs on, from its URL: the ecommerce platform, the Shopify theme and installed apps, payment methods (including buy-now-pay-later), bot protection, the store's social accounts and its currency. Also identifies which email service sent a marketing email, from its headers.

```bash
pip install storeprint
storeprint example-store.com
```

```
example-store.com
  platform   shopify
  currency   AUD (shopify_meta_json)
  protection cloudflare (0.80)
  theme      Spring refresh (based on Dawn)
  apps       Judge.me, Klaviyo
  unknown    widgets.someunknownapp.io
  payments   klarna, afterpay, apple_pay, visa
  social     https://www.facebook.com/examplestore, https://www.instagram.com/examplestore, https://www.tiktok.com/@examplestore
```

```python
import asyncio
from storeprint import fingerprint, FingerprintCategory

report = asyncio.run(fingerprint('https://example-store.com'))
report.platform                                    # 'shopify', 'woocommerce', 'bigcommerce', ...
report.currency.code                               # 'AUD'
report.by_category(FingerprintCategory.APP)[0].metadata['apps']
report.as_dict()                                   # everything, JSON-ready
```

## Status

Beta. The detectors have been used in production against live stores; the package around them is new.

## What it detects

| Category | Detects |
| --- | --- |
| Platform | Shopify, WooCommerce, BigCommerce, Magento, Squarespace, Wix, Shopware, PrestaShop, Salesforce Commerce Cloud. For Shopify and WooCommerce it also says whether the public product endpoints (`/products.json`, the WooCommerce Store API) are open |
| Shopify theme | The live theme's name, the Theme Store theme it was built from (e.g. Dawn, even after renaming), its Theme Store id, the Theme Store name for that id where known, and role |
| Apps | Reviews, email and SMS, subscriptions, loyalty, chat, search, upsell, page builders, translation, analytics and ad pixels (about 280 signatures), plus every unrecognised third-party host the page loads |
| Payments | Card networks, wallets (Shop Pay, Apple Pay, Google Pay, PayPal, Amazon Pay), buy-now-pay-later (Afterpay/Clearpay, Klarna, Affirm, Zip, Sezzle, Laybuy, humm, Splitit, Shop Pay Installments), crypto. On Shopify it also checks one product page, where buy-now-pay-later widgets usually live |
| Bot protection | Cloudflare, Akamai, Fastly, CloudFront and AWS WAF, PerimeterX, DataDome, Kasada, Shape/F5, Imperva, reCAPTCHA, hCaptcha, Queue-it, Shopify's own checks |
| Social | One account per platform: Instagram, Facebook, TikTok, YouTube, X, Pinterest, LinkedIn and more. Share buttons and bare platform links are ignored |
| Currency | The store's currency, from structured data first and the currency symbol plus domain last. On Shopify it reads the store's base currency from `/meta.json`, because the page shows the visitor's local currency on stores that sell in several markets |
| Email (headers) | Klaviyo, Mailchimp, SendGrid, Mailgun, Amazon SES, Postmark, HubSpot, Omnisend, Brevo, Customer.io, Iterable, Drip, ActiveCampaign, Shopify Email |

Every detection comes with a confidence from 0 to 1 and the list of signals that matched, so you can see why it decided what it did.

## Details that matter

- **Payment icons are matched carefully.** A footer badge labelled "Visa logo" counts as Visa, but an image called "Zip-up jacket" is not the Zip payment method, and a "Discover more" link is not the Discover card.
- **Unknown apps are reported, not guessed.** Any third-party host the page loads that no signature claims is listed under `unresolved`. That list is also the quickest way to find apps worth adding.
- **One fetch, a few small probes.** The home page is fetched once. A few detectors then make small requests to the same site (such as `/cart.js`, `/products.json?limit=1` or `/meta.json`). Nothing is sent to any other site.

## For AI agents

The same checks work as tools for an agent, over [MCP](https://modelcontextprotocol.io) or LangChain. No key or account is needed.

| Tool | What it returns |
| --- | --- |
| `fingerprint_store(url, only=None)` | The full report for one store, or only some parts, such as `["theme", "apps"]` |
| `detect_email_provider(headers)` | Which email service sent a message, from its raw headers |

**Claude Desktop:** add this to `claude_desktop_config.json`. **Cursor:** add it to `~/.cursor/mcp.json`. It uses [uv](https://docs.astral.sh/uv/).

```json
{
  "mcpServers": {
    "storeprint": {
      "command": "uvx",
      "args": ["--from", "storeprint[mcp]", "storeprint-mcp"]
    }
  }
}
```

**LangChain:** install `storeprint[langchain]`, then:

```python
from storeprint.langchain_tools import get_tools

tools = get_tools()
```

An agent may pick up an address from a web page or an email, so these tools fetch public websites only. Local and private network addresses are refused, also when a public site redirects to one. If a store answers with an error or challenge page, the report says so, so that the agent does not read missing results as facts.

## Add your own app signatures

```python
from storeprint.app_signatures import APP_SIGNATURES, AppSignature
from storeprint.detectors.apps import detect_apps

mine = APP_SIGNATURES + (
    AppSignature('acme-upsell', 'Acme Upsell', 'upsell', (r'cdn\.acme-upsell\.com',)),
)
detect_apps({'body': html, 'base_url': 'https://store.com'}, signatures=mine)
```

Pull requests that add signatures are welcome. A good signature is a script host or a JavaScript global that only that app uses, with a test that shows it matching.

`app_signatures.py` holds a short hand-checked list. `community_signatures.py` holds about 245 more, adapted from [Shopify App Detector](https://github.com/feracommerce/shopify_app_detector) by Fera Commerce and its contributors (Apache 2.0). Much of that list dates from 2018 and 2019, so expect some of its apps to have changed or closed. For the short list only, pass `signatures=CORE_SIGNATURES`.

## Your own HTTP client

`fingerprint(url, client=...)` takes anything with an async `get()` that returns an httpx-style response, so you can add your own proxies, retries, caching or rate limits. By default it uses httpx and identifies itself as `storeprint/<version>`.

## Be a good citizen

Fetch only what you need, at a polite rate, and follow the site's terms. That goes for agents too: point them at the stores you care about, not at a list of thousands. This tool reads what any browser receives from a public storefront; it does not log in, submit forms or get around access controls.

## Development

```bash
pip install -e ".[test]"
pytest
```

The tests use built-in sample pages and a fake HTTP client, so they make no network requests.

## Also from gvdb

To read a store's products once you know what it runs on (prices, variants, barcodes, ratings), see [storeshelf](https://github.com/gvdb-dev/storeshelf).

More open source from gvdb: [gvdb.dev/open-source](https://gvdb.dev/open-source/).

## License

Apache 2.0. If you redistribute this or build on it, keep the [NOTICE](NOTICE) file with it. The longer app list and the theme list come from [Shopify App Detector](https://github.com/feracommerce/shopify_app_detector), Copyright 2021 Fera Commerce Inc, also Apache 2.0.
