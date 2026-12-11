"""Signatures for common Shopify apps and storefront tools.

Each app is recognised by hosts or code its storefront script loads. A pattern is a regular expression searched in
the page HTML (``where='body'``), the addresses of the scripts it loads (``where='script'``), the response headers or
the cookie names. Patterns are host names or global
variables, not free text, so they don't match a store that merely mentions the product.

This list is a starting point, not a catalogue. To add an app, add an ``AppSignature``; to use your own list, pass
``signatures=`` to ``detect_apps``. Anything the page loads from a third-party host that no signature claims is
reported as ``unresolved``, which is the best place to look for apps to add.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Pattern, Tuple

from .community_signatures import COMMUNITY_APPS


@dataclass(frozen=True)
class AppSignature:
    slug: str
    name: str
    category: str
    patterns: Tuple[str, ...]
    where: str = 'body'                 # body, script, header or cookie
    compiled: Tuple[Pattern, ...] = field(default=(), compare=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, 'compiled', tuple(re.compile(p, re.IGNORECASE) for p in self.patterns))


def _s(slug, name, category, *patterns, where='body'):
    return AppSignature(slug, name, category, tuple(patterns), where)


CORE_SIGNATURES: Tuple[AppSignature, ...] = (
    # Reviews
    _s('judge-me', 'Judge.me', 'reviews', r'cdn\.judge\.me', r'judge\.me/'),
    _s('yotpo', 'Yotpo', 'reviews', r'staticw2\.yotpo\.com', r'cdn-widgetsrepository\.yotpo\.com'),
    _s('okendo', 'Okendo', 'reviews', r'okendo\.io'),
    _s('loox', 'Loox', 'reviews', r'loox\.io'),
    _s('stamped', 'Stamped', 'reviews', r'stamped\.io'),
    _s('trustpilot', 'Trustpilot', 'reviews', r'widget\.trustpilot\.com'),
    _s('reviews-io', 'REVIEWS.io', 'reviews', r'widget\.reviews\.io', r'reviews\.co\.uk'),
    # Email and SMS
    _s('klaviyo', 'Klaviyo', 'email_sms', r'static\.klaviyo\.com', r'klaviyo\.com/onsite'),
    _s('omnisend', 'Omnisend', 'email_sms', r'omnisnippet', r'omnisrc\.com'),
    _s('mailchimp', 'Mailchimp', 'email_sms', r'chimpstatic\.com'),
    _s('privy', 'Privy', 'email_sms', r'widget\.privy\.com'),
    _s('attentive', 'Attentive', 'email_sms', r'cdn\.attn\.tv'),
    _s('postscript', 'Postscript', 'email_sms', r'postscript\.io'),
    # Subscriptions and loyalty
    _s('recharge', 'Recharge', 'subscriptions', r'rechargecdn\.com', r'rechargepayments\.com'),
    _s('smile', 'Smile.io', 'loyalty', r'js\.smile\.io', r'cdn\.sweettooth\.io'),
    _s('loyaltylion', 'LoyaltyLion', 'loyalty', r'loyaltylion\.net'),
    # Support and chat
    _s('gorgias', 'Gorgias', 'chat_support', r'config\.gorgias\.chat', r'gorgias\.chat'),
    _s('tidio', 'Tidio', 'chat_support', r'code\.tidio\.co'),
    _s('intercom', 'Intercom', 'chat_support', r'widget\.intercom\.io'),
    _s('zendesk', 'Zendesk', 'chat_support', r'static\.zdassets\.com'),
    # Merchandising, search and upsell
    _s('rebuy', 'Rebuy', 'upsell', r'rebuyengine\.com'),
    _s('searchanise', 'Searchanise', 'search', r'searchanise\.com'),
    _s('boost-commerce', 'Boost Commerce search', 'search', r'boostcommerce\.net'),
    _s('algolia', 'Algolia', 'search', r'algolia\.net', r'algolianet\.com'),
    _s('bold', 'Bold Commerce', 'upsell', r'boldapps\.net', r'boldcommerce\.com'),
    # Page builders and translation
    _s('pagefly', 'PageFly', 'page_builder', r'pagefly'),
    _s('gempages', 'GemPages', 'page_builder', r'gempages'),
    _s('weglot', 'Weglot', 'translation', r'cdn\.weglot\.com'),
    # Analytics and ads
    _s('google-tag-manager', 'Google Tag Manager', 'analytics', r'googletagmanager\.com/gtm\.js'),
    _s('google-analytics', 'Google Analytics (gtag)', 'analytics', r'googletagmanager\.com/gtag/js'),
    _s('meta-pixel', 'Meta Pixel', 'ads', r'connect\.facebook\.net/[^"\']*fbevents\.js'),
    _s('tiktok-pixel', 'TikTok Pixel', 'ads', r'analytics\.tiktok\.com'),
    _s('pinterest-tag', 'Pinterest Tag', 'ads', r's\.pinimg\.com/ct/core\.js'),
    _s('hotjar', 'Hotjar', 'analytics', r'static\.hotjar\.com'),
    _s('clarity', 'Microsoft Clarity', 'analytics', r'clarity\.ms/tag'),
    _s('lucky-orange', 'Lucky Orange', 'analytics', r'luckyorange\.(?:com|net)'),
)

APP_SIGNATURES: Tuple[AppSignature, ...] = CORE_SIGNATURES + tuple(
    _s(slug, name, category, *patterns, where='script') for slug, name, category, patterns in COMMUNITY_APPS)
