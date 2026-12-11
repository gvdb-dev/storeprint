import asyncio
import json

import httpx
import pytest

from storeprint import FingerprintCategory as C
from storeprint import detect_currency, fingerprint, fingerprint_email
from storeprint.detectors.apps import detect_apps
from storeprint.detectors.payments import scan_payment_signals
from storeprint.detectors.social import parse_social_accounts
from storeprint.detectors.theme import parse_shopify_theme

SHOPIFY_HOME = """<!doctype html><html><head>
<link rel="preconnect" href="https://cdn.shopify.com">
<script src="https://cdn.shopify.com/s/files/1/theme.js"></script>
<script>
window.ShopifyAnalytics = {};
Shopify.theme = {"name":"Spring refresh","id":123456789,"schema_name":"Dawn","theme_store_id":887,"role":"main"};
Shopify.currency = {"active":"SGD","rate":"1.0"};
</script>
<script async src="https://static.klaviyo.com/onsite/js/klaviyo.js?company_id=X"></script>
<script src="https://cdn.judge.me/widget_preloader.js"></script>
<script src="https://widgets.someunknownapp.io/loader.js"></script>
<script type="application/ld+json">{"@type":"Organization","sameAs":["https://www.instagram.com/examplestore","https://www.facebook.com/sharer/sharer.php?u=x"]}</script>
</head><body>
<div class="shopify-section">
<a href="https://www.tiktok.com/@examplestore">TikTok</a>
<a href="https://www.facebook.com/examplestore">Facebook</a>
<ul class="payment-icons"><li><svg><title>Visa</title></svg></li><li><svg><title>Apple Pay</title></svg></li></ul>
<img src="/assets/afterpay.png" alt="">
<img src="/products/zip-up-jacket.png" alt="Zip-up jacket">
</div></body></html>"""

WOO_HOME = """<html><head><meta name="generator" content="WooCommerce 8.5.1">
<link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css">
<script src="/wp-content/plugins/woocommerce/assets/js/frontend/cart-fragments.min.js" id="wc-cart-fragments-js"></script>
</head><body class="woocommerce">£12.00</body></html>"""


def shopify_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == '/':
        return httpx.Response(200, text=SHOPIFY_HOME,
                              headers={'x-shopid': '1', 'server': 'cloudflare', 'cf-ray': 'abc-SIN',
                                       'set-cookie': '_shopify_y=1; Path=/'})
    if path == '/cart.js':
        return httpx.Response(200, text='{"token":"t","items":[]}')
    if path == '/products.json':
        return httpx.Response(200, json={'products': [{'handle': 'tee'}]})
    if path == '/products/tee':
        return httpx.Response(200, text='<klarna-placement data-key="x"></klarna-placement>')
    if path == '/meta.json':
        return httpx.Response(200, json={'currency': 'AUD', 'country': 'AU'})
    if path == '/collections.json':
        return httpx.Response(200, json={'collections': []})
    return httpx.Response(404)


def woo_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == '/':
        return httpx.Response(200, text=WOO_HOME)
    if request.url.path.startswith('/wp-json/wc/store'):
        return httpx.Response(200, json=[])
    return httpx.Response(404)


def run(handler, url):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
            return await fingerprint(url, client=client)
    return asyncio.run(go())


def test_shopify_store_end_to_end():
    r = run(shopify_handler, 'https://examplestore.com')
    assert r.subject == 'examplestore.com'
    assert r.platform == 'shopify'
    # /meta.json's base currency wins over the visitor's currency on the page
    assert (r.currency.code, r.currency.method) == ('AUD', 'shopify_meta_json')
    theme = r.by_category(C.THEME)[0]
    assert (theme.provider, theme.metadata['name'], theme.metadata['schema_name']) == ('887', 'Spring refresh', 'Dawn')
    apps = r.by_category(C.APP)[0].metadata
    assert [a['slug'] for a in apps['apps']] == ['judge-me', 'klaviyo']
    assert apps['unresolved'] == ['widgets.someunknownapp.io']
    pay = r.by_category(C.PAYMENTS)[0].metadata
    assert {'visa', 'apple_pay', 'afterpay', 'klarna'} <= set(pay['bnpl_providers'] + pay['wallets'] + pay['card_networks'])
    assert 'zip' not in pay['bnpl_providers']                     # 'zip-up-jacket.png' is not Zip
    assert pay['has_bnpl'] and 'shopify_pdp' in pay['source']     # Klarna was only on the product page
    social = r.by_category(C.SOCIAL)[0].metadata
    assert social['platforms'] == ['facebook', 'instagram', 'tiktok']
    assert any(d.provider == 'cloudflare' for d in r.by_category(C.BOT_PROTECTION))
    json.dumps(r.as_dict())                                      # serialisable


def test_woocommerce_store():
    r = run(woo_handler, 'shop.example.co.uk')
    assert r.platform == 'woocommerce'
    eco = r.by_category(C.ECOMMERCE)[0]
    assert eco.metadata['extraction_method'] == 'wc_store_api'
    assert r.by_category(C.THEME)[0].provider == 'none'
    assert r.currency.code == 'GBP'


def test_www_fallback():
    def handler(request):
        if request.url.host == 'example.com':
            raise httpx.ConnectError('refused')
        return woo_handler(request)
    assert run(handler, 'https://example.com').subject == 'example.com'


def test_parse_theme_non_json():
    html = "<script>Shopify.theme = {name: 'x', \"name\":\"Impulse\",\"theme_store_id\":null,\"id\":42};</script>"
    t = parse_shopify_theme(html)
    assert (t['name'], t['theme_store_id'], t['theme_id']) == ('Impulse', None, 42)
    assert parse_shopify_theme('<html></html>') is None


def test_currency_rules():
    assert detect_currency('<meta itemprop="priceCurrency" content="EUR">', 'x.com').code == 'EUR'
    assert detect_currency('<meta property="og:price:currency" content="NZD">', 'x.com').method == 'og_meta'
    multi = '"currency":"AED" "currency":"USD"'
    assert detect_currency(multi + ' $5', 'shop.com.au').code == 'AUD'    # several codes: fall back to $ + domain
    assert detect_currency('$5', 'shop.com').confidence == 'low'
    assert detect_currency('¥500', 'shop.co.jp').code == 'JPY'
    assert detect_currency('nothing', 'shop.com').code is None


def test_payment_icon_word_matching():
    found = scan_payment_signals('<img alt="Zipcode lookup"><span aria-label="Zip">')
    assert list(found) == ['zip']                                 # 'zipcode' is not 'zip'; the aria-label is


def test_social_skips_share_links_and_roots():
    accts = parse_social_accounts('<a href="https://twitter.com/intent/tweet?x">s</a>'
                                  '<a href="https://instagram.com/">root</a>'
                                  '<a href="https://www.youtube.com/channel/UC123">yt</a>')
    assert [(a['platform'], a['handle']) for a in accts] == [('youtube', None)]


def test_detect_apps_custom_signatures():
    from storeprint.app_signatures import AppSignature
    ctx = {'body': '<script src="https://cdn.acme-upsell.com/a.js"></script>', 'base_url': 'https://s.com'}
    assert detect_apps(ctx)['unresolved'] == ['cdn.acme-upsell.com']
    mine = [AppSignature('acme', 'Acme Upsell', 'upsell', (r'acme-upsell\.com',))]
    out = detect_apps(ctx, mine)
    assert [a['slug'] for a in out['apps']] == ['acme'] and out['unresolved'] == []


def test_email_headers():
    r = asyncio.run(fingerprint_email({
        'From': 'Store <hi@store.com>',
        'List-Unsubscribe': '<https://manage.kmail-lists.com/subscriptions/unsubscribe?a=1>',
        'X-Mailer': 'Klaviyo',
    }))
    assert r.detections and r.detections[0].provider == 'klaviyo'
    assert r.subject == 'Store <hi@store.com>'


def test_community_signatures_match_script_addresses_only():
    ctx = {'base_url': 'https://s.com', 'body': """<script>var urls = ["https:\\/\\/cdn.example-cdn.io\\/sdks\\/pushowl-shopify.js?shop=s.myshopify.com"];</script>
        <script src="//scripttags.justuno.com/a.js"></script><p>We compared affiliatly.com and embed.tawk.to</p>"""}
    out = detect_apps(ctx)
    assert [a['slug'] for a in out['apps']] == ['just-uno', 'pushowl']     # names in the text are not apps
    assert out['unresolved'] == []


def test_community_signatures_do_not_match_inside_a_longer_name():
    ctx = {'base_url': 'https://s.com', 'body': '<script src="https://cdn.other.com/mywheelio.js"></script>'}
    assert detect_apps(ctx)['apps'] == []


def test_signature_slugs_are_unique():
    from storeprint.app_signatures import APP_SIGNATURES
    slugs = [s.slug for s in APP_SIGNATURES]
    assert len(slugs) == len(set(slugs)) and len(slugs) > 250


def test_theme_store_name():
    r = run(shopify_handler, 'https://examplestore.com')
    assert r.by_category(C.THEME)[0].metadata['theme_store_name'] == 'Dawn'
