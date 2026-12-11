"""Payment-method provider registry for the PAYMENTS fingerprint detector.

A finite, version-controlled list. Each provider declares the substrings that,
when found in storefront HTML, indicate it is in use:
  - script_signals: lowercased substrings sought anywhere in the HTML body
    (script src / custom-element tags). High-confidence — URLs don't false-
    positive on prose.
  - icon_aliases: lowercased aliases matched only inside a payment-icon
    context (alt / aria-label / title attributes, icon-<name> tokens).

Extending coverage = adding a record here. No schema or engine change.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PaymentProvider:
    id: str               # stable key, e.g. "afterpay"
    type: str             # card | wallet | bnpl | bank_transfer | crypto | cod
    display_name: str
    script_signals: tuple[str, ...] = ()
    icon_aliases: tuple[str, ...] = ()
    shopify_only: bool = False


PAYMENT_PROVIDERS: tuple[PaymentProvider, ...] = (
    # -- BNPL --
    PaymentProvider(
        "afterpay", "bnpl", "Afterpay",
        script_signals=("static.afterpay.com", "afterpay.js", "afterpay-clearpay",
                        "<afterpay-placement", "portal.afterpay.com"),
        icon_aliases=("afterpay", "clearpay")),
    PaymentProvider(
        "klarna", "bnpl", "Klarna",
        script_signals=("js.klarna.com", "cdn.klarna.com", "<klarna-placement",
                        "klarnaservices.com"),
        icon_aliases=("klarna",)),
    PaymentProvider(
        "affirm", "bnpl", "Affirm",
        script_signals=("cdn1.affirm.com", "affirm.js", "_affirm_config",
                        "affirm.ui"),
        icon_aliases=("affirm",)),
    PaymentProvider(
        "zip", "bnpl", "Zip",
        script_signals=("static.zipmoney.com.au", "zipmoney", "zip-widget",
                        "quadpay", "zip.co/widget"),
        icon_aliases=("zip", "zippay", "quadpay")),
    PaymentProvider(
        "sezzle", "bnpl", "Sezzle",
        script_signals=("widget.sezzle.com", "sezzle.js",
                        "sezzle-shopify-info-button"),
        icon_aliases=("sezzle",)),
    PaymentProvider(
        "laybuy", "bnpl", "Laybuy",
        script_signals=("configure.laybuy.com", "laybuy.com/script"),
        icon_aliases=("laybuy",)),
    PaymentProvider(
        "humm", "bnpl", "humm",
        script_signals=("shophumm", "humm-widget", "oxipay"),
        icon_aliases=("humm", "oxipay")),
    PaymentProvider(
        # "shop pay installments" is a deliberate prose/widget-text match:
        # Shop Pay Installments is Shopify-native with no dedicated CDN URL, so
        # the rendered widget text is the pragmatic signal — lower precision
        # than the URL/element signals on every other entry.
        "shop_pay_installments", "bnpl", "Shop Pay Installments",
        script_signals=("shop pay installments", "shopify.com/installments"),
        shopify_only=True),
    PaymentProvider(
        "splitit", "bnpl", "Splitit",
        script_signals=("splitit.com", "splitit.js"),
        icon_aliases=("splitit",)),
    # -- Wallets --
    PaymentProvider(
        "shop_pay", "wallet", "Shop Pay",
        script_signals=("shop-pay", "shopify_pay", "shopify.paymentbutton"),
        icon_aliases=("shop pay", "shoppay"), shopify_only=True),
    PaymentProvider(
        "paypal", "wallet", "PayPal",
        script_signals=("paypal.com/sdk", "paypalobjects.com", "www.paypal.com"),
        icon_aliases=("paypal",)),
    PaymentProvider(
        "apple_pay", "wallet", "Apple Pay",
        script_signals=("apple-pay-button", "applepaysession"),
        icon_aliases=("apple pay", "applepay")),
    PaymentProvider(
        "google_pay", "wallet", "Google Pay",
        script_signals=("pay.google.com", "google-pay-button", "googlepayapi"),
        icon_aliases=("google pay", "googlepay")),
    PaymentProvider(
        "amazon_pay", "wallet", "Amazon Pay",
        script_signals=("static-na.payments-amazon.com", "amazon-pay",
                        "amazonpay"),
        icon_aliases=("amazon pay", "amazonpay")),
    # -- Card networks (footer icons) --
    PaymentProvider("visa", "card", "Visa", icon_aliases=("visa",)),
    PaymentProvider("mastercard", "card", "Mastercard",
                    icon_aliases=("mastercard", "master card")),
    PaymentProvider("amex", "card", "American Express",
                    icon_aliases=("amex", "american express")),
    PaymentProvider("discover", "card", "Discover", icon_aliases=("discover",)),
    PaymentProvider("diners", "card", "Diners Club",
                    icon_aliases=("diners", "diners club")),
    PaymentProvider("jcb", "card", "JCB", icon_aliases=("jcb",)),
    PaymentProvider("unionpay", "card", "UnionPay",
                    icon_aliases=("unionpay", "union pay")),
    PaymentProvider("eftpos", "card", "EFTPOS", icon_aliases=("eftpos",)),
    PaymentProvider("maestro", "card", "Maestro", icon_aliases=("maestro",)),
    # -- Other (best-effort, lower-priority coverage) --
    # Crypto processors embed a hosted-checkout script/URL, so script_signals
    # give reasonable precision here.
    PaymentProvider(
        "bitpay", "crypto", "BitPay",
        script_signals=("bitpay.com", "bitpay.js"),
        icon_aliases=("bitpay",)),
    PaymentProvider(
        "coinbase_commerce", "crypto", "Coinbase Commerce",
        script_signals=("commerce.coinbase.com",),
        icon_aliases=("coinbase commerce", "coinbase")),
    PaymentProvider(
        "crypto_com_pay", "crypto", "Crypto.com Pay",
        script_signals=("crypto.com/pay", "pay.crypto.com"),
        icon_aliases=("crypto.com pay",)),
    # COD and bank transfer have no script/icon CDN footprint — they surface
    # only at checkout. The footer payment-icon alt text is the one weak
    # signal, so recall here is low; treat a hit as confirmation, not a miss
    # as absence.
    PaymentProvider(
        "cod", "cod", "Cash on Delivery",
        icon_aliases=("cash on delivery", "cash-on-delivery")),
    PaymentProvider(
        "bank_transfer", "bank_transfer", "Bank Transfer",
        icon_aliases=("bank transfer", "bank-transfer", "wire transfer",
                      "direct bank transfer")),
)

PROVIDERS_BY_ID: dict[str, PaymentProvider] = {p.id: p for p in PAYMENT_PROVIDERS}
