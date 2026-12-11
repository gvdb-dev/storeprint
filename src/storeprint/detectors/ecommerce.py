"""
Ecommerce platform detectors.

Context keys:
  - headers: dict[str, str]   (lowercase response headers)
  - cookies: dict[str, str]   (response cookies)
  - body: str                 (HTML body)
  - client: httpx.AsyncClient (for probe requests)
  - base_url: str
"""

import re

from ..models import (
    DetectorResult,
    FingerprintCategory,
    register_detector,
)


@register_detector(FingerprintCategory.ECOMMERCE)
class ShopifyDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "shopify"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Response headers
        if "x-shopid" in headers:
            signals.append("x-shopid header"); score += 0.4
        if "x-shopify-stage" in headers:
            signals.append("x-shopify-stage header"); score += 0.3
        if "x-sorting-hat-shopid" in headers:
            signals.append("x-sorting-hat-shopid header"); score += 0.4
        if "x-shopify-content-type" in headers:
            signals.append("x-shopify-content-type header"); score += 0.2

        # Cookies
        if "_shopify_s" in cookies or "_shopify_y" in cookies:
            signals.append("shopify tracking cookies"); score += 0.3
        if "cart_currency" in cookies:
            signals.append("cart_currency cookie"); score += 0.1

        # HTML/JS signals
        if "cdn.shopify.com" in body:
            signals.append("cdn.shopify.com in html"); score += 0.3
        if "Shopify.theme" in body:
            signals.append("Shopify.theme JS object"); score += 0.2
        if "window.ShopifyAnalytics" in body:
            signals.append("ShopifyAnalytics JS"); score += 0.2
        if "myshopify.com" in body:
            signals.append("myshopify.com reference"); score += 0.1
        if re.search(r'<meta[^>]+shopify-checkout-api-token', body):
            signals.append("shopify-checkout-api-token meta"); score += 0.3
        if "Shopify.cdnHost" in body:
            signals.append("Shopify.cdnHost JS"); score += 0.2
        if re.search(r'<link[^>]+preconnect[^>]+cdn\.shopify\.com', body):
            signals.append("preconnect cdn.shopify.com"); score += 0.1
        if "shopify-section" in body:
            signals.append("shopify-section class"); score += 0.1

        # Probe endpoints only if initial signals exist
        if score > 0:
            try:
                r = await ctx["client"].get(f"{ctx['base_url']}/cart.js", timeout=5)
                if r.status_code == 200 and "token" in r.text:
                    signals.append("/cart.js returns valid JSON"); score += 0.2
            except Exception:
                pass

        if score < 0.3:
            return None

        # Metadata: extraction method
        products_json_available = False
        collections_available = False
        try:
            r = await ctx["client"].get(
                f"{ctx['base_url']}/products.json?limit=1", timeout=5
            )
            products_json_available = r.status_code == 200
        except Exception:
            pass
        try:
            r = await ctx["client"].get(
                f"{ctx['base_url']}/collections.json", timeout=5
            )
            collections_available = r.status_code == 200
        except Exception:
            pass

        # Try to extract Shopify plan from meta/JS
        plan = None
        plan_match = re.search(r'"plan_name"\s*:\s*"([^"]+)"', body)
        if plan_match:
            plan = plan_match.group(1)

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "extraction_method": "products_json" if products_json_available else "sitemap",
                "products_json_available": products_json_available,
                "collections_json_available": collections_available,
                "shopify_plan": plan,
            },
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class WooCommerceDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "woocommerce"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # HTML signals
        if "wp-content/plugins/woocommerce" in body:
            signals.append("woocommerce plugin path"); score += 0.4
        if "woocommerce" in body.lower() and "wp-content" in body:
            signals.append("woocommerce + wp-content refs"); score += 0.2
        if re.search(r'class="[^"]*woocommerce[^"]*"', body):
            signals.append("woocommerce CSS classes"); score += 0.2
        if re.search(r'<meta\s+name="generator"\s+content="WooCommerce[^"]*"', body, re.I):
            signals.append("generator meta: WooCommerce"); score += 0.5
        if "wc-ajax" in body:
            signals.append("wc-ajax reference"); score += 0.2
        if "woocommerce-js" in body or "wc-add-to-cart" in body:
            signals.append("woocommerce JS handles"); score += 0.2
        if "wc-cart-fragments" in body:
            signals.append("wc-cart-fragments script"); score += 0.2

        # Cookies
        if any(k.startswith("woocommerce_") for k in cookies):
            signals.append("woocommerce_* cookies"); score += 0.2
        if "wp_woocommerce_session" in " ".join(cookies.keys()):
            signals.append("wp_woocommerce_session cookie"); score += 0.3

        # REST API header
        link_header = headers.get("link", "")
        if "wp-json" in link_header:
            signals.append("wp-json link header"); score += 0.1

        # API probes
        store_api_available = False
        legacy_api_available = False
        if score > 0:
            try:
                r = await ctx["client"].get(
                    f"{ctx['base_url']}/wp-json/wc/store/v1/products", timeout=5
                )
                if r.status_code == 200:
                    signals.append("WC Store API v1 accessible"); score += 0.3
                    store_api_available = True
            except Exception:
                pass
            if not store_api_available:
                try:
                    r = await ctx["client"].get(
                        f"{ctx['base_url']}/wp-json/wc/store/products", timeout=5
                    )
                    if r.status_code == 200:
                        signals.append("WC Store API accessible"); score += 0.3
                        store_api_available = True
                except Exception:
                    pass
            try:
                r = await ctx["client"].get(
                    f"{ctx['base_url']}/wp-json/wc/v3/products", timeout=5
                )
                if r.status_code in (200, 401):
                    signals.append("WC REST API v3 endpoint exists"); score += 0.1
                    legacy_api_available = r.status_code == 200
            except Exception:
                pass

        if score < 0.3:
            return None

        method = "wc_store_api" if store_api_available else ("wc_rest_api" if legacy_api_available else "scraper")

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "extraction_method": method,
                "store_api_available": store_api_available,
                "legacy_api_available": legacy_api_available,
            },
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class BigCommerceDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "bigcommerce"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        signals, score = [], 0.0

        # Headers
        if "x-bc-store-version" in headers:
            signals.append("x-bc-store-version header"); score += 0.5
        powered_by = headers.get("x-powered-by", "").lower()
        if "stencil" in powered_by:
            signals.append("x-powered-by: Stencil"); score += 0.3

        # HTML/JS
        if "cdn11.bigcommerce.com" in body or "bigcommerce.com/s-" in body:
            signals.append("bigcommerce CDN ref"); score += 0.3
        if "BCData" in body:
            signals.append("BCData JS object"); score += 0.2
        if "/stencil/" in body:
            signals.append("stencil path ref"); score += 0.1
        if "/bcapp/" in body:
            signals.append("bcapp path ref"); score += 0.2
        if "bigcommerce.com/rss" in body:
            signals.append("bigcommerce RSS ref"); score += 0.1
        if re.search(r'data-content-region', body):
            signals.append("data-content-region attribute"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper"},
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class MagentoDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "magento"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Headers
        if "x-magento-vary" in headers:
            signals.append("x-magento-vary header"); score += 0.5
        if "x-magento-tags" in headers:
            signals.append("x-magento-tags header"); score += 0.4
        set_cookie = headers.get("set-cookie", "")
        if "mage-" in set_cookie:
            signals.append("magento cookie pattern"); score += 0.2

        # Cookies
        if "PHPSESSID" in cookies and "form_key" in cookies:
            signals.append("PHPSESSID + form_key cookies"); score += 0.2
        if any(k.startswith("mage-") for k in cookies):
            signals.append("mage-* cookies"); score += 0.2

        # HTML/JS
        if "/static/version" in body:
            signals.append("/static/version path"); score += 0.2
        if "Magento_Ui" in body or "mage/cookies" in body:
            signals.append("magento JS refs"); score += 0.3
        if "requirejs-config" in body and "Magento" in body:
            signals.append("requirejs + Magento config"); score += 0.3
        if re.search(r'<meta\s+name="generator"\s+content="Magento[^"]*"', body, re.I):
            signals.append("generator meta: Magento"); score += 0.5
        if "/static/frontend/" in body:
            signals.append("/static/frontend/ path"); score += 0.2
        if "checkout/cart" in body and "catalogsearch" in body:
            signals.append("magento URL patterns"); score += 0.1

        # Version detection
        version = None
        if "Magento_Ui" in body or "/static/version" in body:
            version = "2.x"
        elif "var/product" in body or "js/varien" in body:
            version = "1.x"

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper", "magento_version": version},
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class SquarespaceDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "squarespace"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        signals, score = [], 0.0

        # Headers
        if "squarespace" in headers.get("x-servedby", "").lower():
            signals.append("x-servedby squarespace"); score += 0.5
        if "squarespace" in headers.get("server", "").lower():
            signals.append("server: squarespace"); score += 0.4

        # HTML/JS
        if "static1.squarespace.com" in body:
            signals.append("squarespace static CDN"); score += 0.4
        if "squarespace-cdn" in body:
            signals.append("squarespace-cdn ref"); score += 0.2
        if "sqsp.net" in body:
            signals.append("sqsp.net ref"); score += 0.2
        if "sqs-video-wrapper" in body or "sqs-block" in body:
            signals.append("sqs-* CSS classes"); score += 0.2
        if re.search(r'"siteId"\s*:\s*"[a-f0-9]+"', body):
            signals.append("Squarespace siteId in JS"); score += 0.2

        # API probe
        if score > 0:
            try:
                r = await ctx["client"].get(
                    f"{ctx['base_url']}/api/commondata", timeout=5
                )
                if r.status_code == 200:
                    signals.append("/api/commondata accessible"); score += 0.2
            except Exception:
                pass

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper"},
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class WixDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "wix"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Headers
        if "x-wix-request-id" in headers:
            signals.append("x-wix-request-id header"); score += 0.5
        if "x-wix-renderer-server" in headers:
            signals.append("x-wix-renderer-server header"); score += 0.3

        # Cookies
        if "_wix_browser_sess" in cookies:
            signals.append("_wix_browser_sess cookie"); score += 0.3
        if "wixSession2" in cookies:
            signals.append("wixSession2 cookie"); score += 0.2

        # HTML/JS
        if "static.parastorage.com" in body:
            signals.append("parastorage CDN"); score += 0.4
        if "wixstatic.com" in body:
            signals.append("wixstatic ref"); score += 0.2
        if "wix-bolt" in body or "thunderbolt-" in body:
            signals.append("wix-bolt/thunderbolt runtime"); score += 0.3
        if "wixCodeInit" in body or "wixcode-sdk" in body:
            signals.append("wixcode SDK"); score += 0.2
        if re.search(r'"wixSite"', body):
            signals.append("wixSite config"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper"},
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class ShopwareDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "shopware"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Headers
        if "x-sw-context-token" in headers:
            signals.append("x-sw-context-token header"); score += 0.5

        # Cookies
        if "sw-context-token" in cookies:
            signals.append("sw-context-token cookie"); score += 0.3
        if "sw-cache-hash" in cookies:
            signals.append("sw-cache-hash cookie"); score += 0.2
        if any(k.startswith("session-") for k in cookies):
            # Shopware 5 pattern
            if "shopware" in body.lower():
                signals.append("session cookie + shopware ref"); score += 0.2

        # HTML/JS
        if re.search(r'<meta\s+name="sw-csrf-token"', body):
            signals.append("sw-csrf-token meta"); score += 0.4
        if re.search(r'<meta\s+name="generator"\s+content="Shopware[^"]*"', body, re.I):
            signals.append("generator meta: Shopware"); score += 0.5
        if "shopware.cdn" in body or "/bundles/storefront/" in body:
            signals.append("shopware storefront assets"); score += 0.3
        if "window.csrf" in body and "shopware" in body.lower():
            signals.append("shopware CSRF config"); score += 0.2

        # Store API probe
        store_api_available = False
        if score > 0:
            try:
                r = await ctx["client"].post(
                    f"{ctx['base_url']}/store-api/product-listing/",
                    json={},
                    headers={"sw-access-key": ""},
                    timeout=5,
                )
                if r.status_code in (200, 403):
                    signals.append("/store-api endpoint exists"); score += 0.2
                    store_api_available = r.status_code == 200
            except Exception:
                pass

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "extraction_method": "store_api" if store_api_available else "scraper",
                "store_api_available": store_api_available,
            },
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class PrestaShopDetector:
    category = FingerprintCategory.ECOMMERCE
    provider = "prestashop"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Meta generator
        if re.search(r'<meta\s+name="generator"\s+content="PrestaShop[^"]*"', body, re.I):
            signals.append("generator meta: PrestaShop"); score += 0.5

        # HTML/JS
        if "/modules/ps_" in body or "/modules/blockcart" in body:
            signals.append("prestashop module paths"); score += 0.3
        if "prestashop" in body.lower() and "/themes/" in body:
            signals.append("prestashop theme refs"); score += 0.2
        if "prestashop-js" in body or "presta" in body.lower() and "cart" in body.lower():
            if "/modules/" in body:
                signals.append("prestashop JS + modules"); score += 0.2
        if re.search(r'var\s+prestashop\s*=', body):
            signals.append("prestashop JS global"); score += 0.4
        if "/js/jquery/plugins/" in body and "/themes/" in body:
            signals.append("prestashop theme/plugin structure"); score += 0.1

        # Cookies
        if "PrestaShop-" in " ".join(cookies.keys()):
            signals.append("PrestaShop-* cookie"); score += 0.3

        # Headers
        powered_by = headers.get("x-powered-by", "").lower()
        if "prestashop" in powered_by:
            signals.append("x-powered-by: PrestaShop"); score += 0.4

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper"},
        )


@register_detector(FingerprintCategory.ECOMMERCE)
class SalesforceCCDetector:
    """Salesforce Commerce Cloud (Demandware)."""
    category = FingerprintCategory.ECOMMERCE
    provider = "salesforce_commerce_cloud"

    @staticmethod
    def _check_cname(domain: str) -> str | None:
        """Resolve CNAME and check for Demandware signatures."""
        import socket
        try:
            # getaddrinfo doesn't give CNAMEs; use subprocess for dig
            import subprocess
            result = subprocess.run(
                ["dig", "+short", "CNAME", domain],
                capture_output=True, text=True, timeout=5,
            )
            cname = result.stdout.strip().lower()
            if "_dw_" in cname or "demandware" in cname:
                return cname
            if ".cc-ecdn.net" in cname:
                return cname
        except Exception:
            pass
        return None

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers, body = ctx["headers"], ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        # Cookies (Demandware session)
        if "dwsid" in cookies:
            signals.append("dwsid cookie (Demandware session)"); score += 0.5
        if "dwanonymous" in cookies or "dwac_" in " ".join(cookies.keys()):
            signals.append("demandware analytics cookie"); score += 0.3

        # HTML/JS
        if "demandware.static" in body:
            signals.append("demandware.static CDN"); score += 0.4
        if "demandware.edgekey" in body:
            signals.append("demandware.edgekey ref"); score += 0.3
        if "/on/demandware.store" in body:
            signals.append("/on/demandware.store path"); score += 0.4
        if "/on/demandware.static" in body:
            signals.append("/on/demandware.static path"); score += 0.3
        if "dw.ac" in body:
            signals.append("dw.ac analytics"); score += 0.2
        if "SiteGenesis" in body or "SFRA" in body:
            signals.append("SiteGenesis/SFRA reference"); score += 0.2

        # Headers
        if "x-dw-request-base-id" in headers:
            signals.append("x-dw-request-base-id header"); score += 0.4

        # DNS CNAME fallback — catches SFCC sites behind CDN bot protection
        # where the HTML body is a challenge page with no Demandware signals
        if score < 0.3:
            from urllib.parse import urlparse
            domain = urlparse(ctx["base_url"]).netloc
            cname = self._check_cname(domain)
            if cname:
                signals.append(f"DNS CNAME: {cname}"); score += 0.6

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"extraction_method": "scraper"},
        )
