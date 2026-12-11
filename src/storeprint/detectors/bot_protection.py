"""
Bot protection / anti-scraping detectors.

Detects CDN/WAF, dedicated bot mitigation, CAPTCHAs, and
platform-specific protections. Results inform scraping strategy:
which tool to use, whether to use headless browsers, rate limits, etc.

Context keys (same as ecommerce):
  - headers: dict[str, str]   (lowercase response headers)
  - cookies: dict[str, str]   (response cookies)
  - body: str                 (HTML body)
  - client: httpx.AsyncClient
  - base_url: str
"""

import re

from ..models import (
    DetectorResult,
    FingerprintCategory,
    register_detector,
)


# ── CDN / WAF ─────────────────────────────────────────────────────────


@register_detector(FingerprintCategory.BOT_PROTECTION)
class CloudflareDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "cloudflare"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0
        has_bot_management = False

        # Headers — cf-ray is the definitive Cloudflare signal
        if "cf-ray" in headers:
            signals.append("cf-ray header"); score += 0.5
        if "cf-cache-status" in headers:
            signals.append("cf-cache-status header"); score += 0.2
        if headers.get("server", "").lower() == "cloudflare":
            signals.append("server: cloudflare"); score += 0.3
        if "cf-mitigated" in headers:
            signals.append("cf-mitigated header (active blocking)"); score += 0.2
            has_bot_management = True

        # Cookies
        if "__cf_bm" in cookies:
            signals.append("__cf_bm cookie (bot management)"); score += 0.2
            has_bot_management = True
        if "cf_clearance" in cookies:
            signals.append("cf_clearance cookie (challenge passed)"); score += 0.1
            has_bot_management = True
        if "__cflb" in cookies:
            signals.append("__cflb cookie (load balancer)"); score += 0.1

        # HTML — challenge page markers
        if "/cdn-cgi/" in body:
            signals.append("/cdn-cgi/ path in html"); score += 0.1
        if "cf-browser-verification" in body or "cf_chl_opt" in body:
            signals.append("cloudflare challenge page"); score += 0.2
            has_bot_management = True
        if "challenges.cloudflare.com" in body:
            signals.append("cloudflare challenge script"); score += 0.3
            has_bot_management = True
        if "Checking if the site connection is secure" in body:
            signals.append("cloudflare interstitial text"); score += 0.2
            has_bot_management = True

        # Turnstile CAPTCHA
        if "challenges.cloudflare.com/turnstile" in body:
            signals.append("cloudflare turnstile CAPTCHA"); score += 0.1
            has_bot_management = True

        if score < 0.3:
            return None

        # Determine protection level
        if has_bot_management:
            protection_level = "bot_management"
        else:
            protection_level = "cdn_only"

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": protection_level,
                "has_bot_management": has_bot_management,
                "scraping_impact": "high" if has_bot_management else "low",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class AkamaiDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "akamai"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0
        has_bot_manager = False

        # Headers
        if "x-akamai-transformed" in headers:
            signals.append("x-akamai-transformed header"); score += 0.4
        if "akamai" in headers.get("server", "").lower():
            signals.append("server: akamai"); score += 0.3
        if "x-akamai-request-id" in headers:
            signals.append("x-akamai-request-id header"); score += 0.3
        via = headers.get("via", "").lower()
        if "akamai" in via:
            signals.append("via: akamai"); score += 0.2

        # Bot Manager cookies
        if "_abck" in cookies:
            signals.append("_abck cookie (Akamai Bot Manager)"); score += 0.4
            has_bot_manager = True
        if "ak_bmsc" in cookies:
            signals.append("ak_bmsc cookie (Bot Manager)"); score += 0.3
            has_bot_manager = True
        if "bm_sz" in cookies:
            signals.append("bm_sz cookie (Bot Manager sizing)"); score += 0.2
            has_bot_manager = True
        if "bm_sv" in cookies:
            signals.append("bm_sv cookie"); score += 0.1
            has_bot_manager = True

        # Sensor data collection script
        if re.search(r'<script[^>]+src="[^"]*akam[^"]*"', body):
            signals.append("akamai sensor script"); score += 0.2
            has_bot_manager = True

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "bot_manager" if has_bot_manager else "cdn_only",
                "has_bot_management": has_bot_manager,
                "scraping_impact": "very_high" if has_bot_manager else "low",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class FastlyDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "fastly"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        signals, score = [], 0.0

        if "x-served-by" in headers and "cache-" in headers.get("x-served-by", ""):
            signals.append("x-served-by: fastly cache node"); score += 0.4
        if "fastly" in headers.get("via", "").lower():
            signals.append("via: fastly"); score += 0.3
        if "x-fastly-request-id" in headers:
            signals.append("x-fastly-request-id header"); score += 0.4
        if "x-timer" in headers:
            signals.append("x-timer header (fastly)"); score += 0.2
        if "fastly" in headers.get("server", "").lower():
            signals.append("server: fastly"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "cdn_only",
                "has_bot_management": False,
                "scraping_impact": "low",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class AWSCloudFrontDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "aws_cloudfront"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        signals, score = [], 0.0
        has_waf = False

        if "x-amz-cf-id" in headers:
            signals.append("x-amz-cf-id header"); score += 0.5
        if "x-amz-cf-pop" in headers:
            signals.append("x-amz-cf-pop header"); score += 0.2
        if headers.get("server", "").lower() == "cloudfront":
            signals.append("server: CloudFront"); score += 0.3
        via = headers.get("via", "").lower()
        if "cloudfront" in via:
            signals.append("via: cloudfront"); score += 0.2

        # AWS WAF
        if "x-amzn-waf-action" in headers:
            signals.append("x-amzn-waf-action header (AWS WAF)"); score += 0.2
            has_waf = True
        if "aws-waf-token" in ctx.get("cookies", {}):
            signals.append("aws-waf-token cookie"); score += 0.2
            has_waf = True

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "cdn_waf" if has_waf else "cdn_only",
                "has_bot_management": has_waf,
                "scraping_impact": "medium" if has_waf else "low",
            },
        )


# ── Dedicated bot protection ──────────────────────────────────────────


@register_detector(FingerprintCategory.BOT_PROTECTION)
class PerimeterXDetector:
    """PerimeterX / HUMAN Security."""
    category = FingerprintCategory.BOT_PROTECTION
    provider = "perimeterx"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        headers = ctx["headers"]
        signals, score = [], 0.0

        # Cookies — _px* cookies are the telltale
        px_cookies = [k for k in cookies if k.startswith("_px")]
        if px_cookies:
            signals.append(f"_px* cookies: {', '.join(px_cookies[:3])}"); score += 0.5

        # HTML
        if "px-captcha" in body:
            signals.append("px-captcha in html"); score += 0.4
        if "perimeterx" in body.lower():
            signals.append("perimeterx reference in html"); score += 0.3
        if "human.com/px" in body.lower():
            signals.append("human.com/px reference"); score += 0.3
        if re.search(r'<script[^>]+/[a-f0-9]+/init\.js', body):
            signals.append("PerimeterX init.js script"); score += 0.3

        # Headers
        if "x-px-" in " ".join(headers.keys()):
            signals.append("x-px-* headers"); score += 0.3

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "bot_management",
                "has_bot_management": True,
                "scraping_impact": "very_high",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class DataDomeDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "datadome"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        headers = ctx["headers"]
        signals, score = [], 0.0

        # Cookies
        if "datadome" in cookies:
            signals.append("datadome cookie"); score += 0.5

        # Headers
        dd_headers = [k for k in headers if "datadome" in k.lower()]
        if dd_headers:
            signals.append(f"datadome headers: {', '.join(dd_headers[:3])}"); score += 0.4
        if "x-dd-b" in headers:
            signals.append("x-dd-b header"); score += 0.3

        # HTML/JS
        if "datadome.co" in body:
            signals.append("datadome.co script ref"); score += 0.3
        if "dd.js" in body or "ddjskey" in body.lower():
            signals.append("datadome JS loader"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "bot_management",
                "has_bot_management": True,
                "scraping_impact": "very_high",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class KasadaDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "kasada"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0

        # Headers
        kpsdk_headers = [k for k in headers if "x-kpsdk" in k.lower()]
        if kpsdk_headers:
            signals.append(f"x-kpsdk-* headers: {', '.join(kpsdk_headers[:3])}"); score += 0.5

        # Cookies
        if any("kpsdk" in k.lower() for k in cookies):
            signals.append("kpsdk cookie"); score += 0.4

        # JS
        if "ips.js" in body and ("_kp_" in body or "kasada" in body.lower()):
            signals.append("kasada ips.js script"); score += 0.3
        if re.search(r'/149e9513-01fa-4fb0-aad4-566afd725d1b/', body):
            # Common Kasada loader UUID
            signals.append("kasada loader UUID"); score += 0.4

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "bot_management",
                "has_bot_management": True,
                "scraping_impact": "very_high",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class ShapeF5Detector:
    """Shape Security (F5)."""
    category = FingerprintCategory.BOT_PROTECTION
    provider = "shape_f5"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0

        # Cookies
        imp_cookies = [k for k in cookies if k.startswith("_imp_apg_")]
        if imp_cookies:
            signals.append("_imp_apg_* cookies (Shape)"); score += 0.5
        if any("shape" in k.lower() for k in cookies):
            signals.append("shape-related cookie"); score += 0.2

        # JS — Shape injects obfuscated scripts
        if "bm-telemetry" in body:
            signals.append("bm-telemetry script (F5)"); score += 0.3
        if "f5_cspm" in body:
            signals.append("f5_cspm reference"); score += 0.4

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "bot_management",
                "has_bot_management": True,
                "scraping_impact": "very_high",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class IncapsulaImpervaDetector:
    """Imperva / Incapsula."""
    category = FingerprintCategory.BOT_PROTECTION
    provider = "imperva"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0

        # Headers
        if "x-iinfo" in headers:
            signals.append("x-iinfo header (Imperva)"); score += 0.5
        if "x-cdn" in headers and "imperva" in headers.get("x-cdn", "").lower():
            signals.append("x-cdn: imperva"); score += 0.3

        # Cookies — visid_incap_ and incap_ses_ are definitive
        incap_cookies = [k for k in cookies if "incap" in k.lower() or "visid_incap" in k.lower()]
        if incap_cookies:
            signals.append(f"incapsula cookies: {', '.join(incap_cookies[:3])}"); score += 0.5
        if "reese84" in cookies:
            signals.append("reese84 cookie (Imperva Advanced)"); score += 0.3

        # HTML
        if "incapsula" in body.lower():
            signals.append("incapsula reference in html"); score += 0.2
        if "_Incapsula_Resource" in body:
            signals.append("_Incapsula_Resource script"); score += 0.3

        if score < 0.3:
            return None

        has_advanced = "reese84" in cookies
        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "advanced_bot" if has_advanced else "bot_management",
                "has_bot_management": True,
                "scraping_impact": "very_high" if has_advanced else "high",
            },
        )


# ── CAPTCHA services ──────────────────────────────────────────────────


@register_detector(FingerprintCategory.BOT_PROTECTION)
class RecaptchaDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "recaptcha"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        body = ctx["body"]
        signals, score = [], 0.0

        if "google.com/recaptcha" in body:
            signals.append("google recaptcha script"); score += 0.5
        if "g-recaptcha" in body:
            signals.append("g-recaptcha element"); score += 0.3
        if "grecaptcha" in body:
            signals.append("grecaptcha JS object"); score += 0.2
        if "recaptcha/api.js" in body:
            signals.append("recaptcha/api.js script"); score += 0.2

        # Determine version
        version = None
        if "recaptcha/enterprise" in body:
            version = "enterprise"
        elif "render=" in body and "grecaptcha.execute" in body:
            version = "v3"
        elif "g-recaptcha" in body:
            version = "v2"

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "captcha",
                "has_bot_management": False,
                "captcha_version": version,
                "scraping_impact": "medium" if version == "v2" else "low",
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class HCaptchaDetector:
    category = FingerprintCategory.BOT_PROTECTION
    provider = "hcaptcha"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        body = ctx["body"]
        signals, score = [], 0.0

        if "hcaptcha.com" in body:
            signals.append("hcaptcha.com script"); score += 0.5
        if "h-captcha" in body:
            signals.append("h-captcha element"); score += 0.3
        if "hcaptcha-response" in body:
            signals.append("hcaptcha-response field"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "captcha",
                "has_bot_management": False,
                "scraping_impact": "medium",
            },
        )


# ── Platform-specific bot protection ──────────────────────────────────


@register_detector(FingerprintCategory.BOT_PROTECTION)
class ShopifyBotProtectionDetector:
    """Shopify's built-in and third-party bot protection."""
    category = FingerprintCategory.BOT_PROTECTION
    provider = "shopify_bot_protection"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        headers = ctx["headers"]
        cookies = ctx.get("cookies", {})
        body = ctx["body"]
        signals, score = [], 0.0

        # Only relevant if this is actually a Shopify site
        is_shopify = (
            "x-shopid" in headers
            or "x-shopify-stage" in headers
            or "cdn.shopify.com" in body
        )
        if not is_shopify:
            return None

        has_checkpoint = False
        has_third_party = False

        # Shopify Bot Protection (native) — checkpoint challenge
        if "x-shopify-bot-protection" in headers:
            signals.append("x-shopify-bot-protection header"); score += 0.4
            has_checkpoint = True
        if "shopify-bot-protection" in body.lower():
            signals.append("shopify bot protection ref in html"); score += 0.2
            has_checkpoint = True

        # Shopify checkpoint / proof-of-work challenge
        if "/checkpoint" in body or "shopify_checkpoint" in body:
            signals.append("shopify /checkpoint challenge"); score += 0.3
            has_checkpoint = True

        # Shopify rate limiting headers
        if "x-shopify-api-call-limit" in headers:
            signals.append("x-shopify-api-call-limit header"); score += 0.1
        if "retry-after" in headers and is_shopify:
            signals.append("retry-after header (rate limited)"); score += 0.2
            has_checkpoint = True

        # Third-party Shopify apps — common bot protection apps
        # NoFraud
        if "nofraud" in body.lower():
            signals.append("NoFraud app detected"); score += 0.1
            has_third_party = True
        # Rewind / MESA / other automation blockers
        if "shopify-app-block" in body:
            signals.append("shopify-app-block element"); score += 0.1
            has_third_party = True
        # Cozy AntiTheft / PX
        if "cozy-anti" in body.lower() or "cozyantibot" in body.lower():
            signals.append("Cozy AntiTheft/Bot app"); score += 0.2
            has_third_party = True
        # Safelyio
        if "safelyio" in body.lower() or "safely-badge" in body:
            signals.append("Safelyio protection app"); score += 0.2
            has_third_party = True
        # Shoplift / content protection
        if "shoplift" in body.lower():
            signals.append("Shoplift content protection"); score += 0.1
            has_third_party = True

        # Shopify's password protection page
        if "/password" in body and "storefront_password" in body:
            signals.append("shopify password-protected store"); score += 0.2

        if score < 0.3:
            return None

        if has_checkpoint:
            impact = "high"
        elif has_third_party:
            impact = "medium"
        else:
            impact = "low"

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "platform_native",
                "has_bot_management": has_checkpoint,
                "has_third_party_protection": has_third_party,
                "scraping_impact": impact,
            },
        )


@register_detector(FingerprintCategory.BOT_PROTECTION)
class QueueItDetector:
    """Queue-it virtual waiting room."""
    category = FingerprintCategory.BOT_PROTECTION
    provider = "queue_it"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        body = ctx["body"]
        cookies = ctx.get("cookies", {})
        signals, score = [], 0.0

        if "queue-it.net" in body:
            signals.append("queue-it.net reference"); score += 0.5
        if any("queueit" in k.lower() or "queue-it" in k.lower() for k in cookies):
            signals.append("queue-it cookie"); score += 0.4
        if "QueueITAccepted" in " ".join(cookies.keys()):
            signals.append("QueueITAccepted cookie"); score += 0.3

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "protection_level": "waiting_room",
                "has_bot_management": False,
                "scraping_impact": "high",
            },
        )
