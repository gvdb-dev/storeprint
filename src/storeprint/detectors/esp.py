"""
ESP (Email Service Provider) detectors.

Context keys:
  - email_headers: dict[str, str]  (header name → value)
"""

from ..models import (
    DetectorResult,
    FingerprintCategory,
    register_detector,
    header_get,
    all_headers_str,
)


@register_detector(FingerprintCategory.ESP)
class KlaviyoDetector:
    category = FingerprintCategory.ESP
    provider = "klaviyo"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        all_h = all_headers_str(h)
        signals, score = [], 0.0

        if "klaviyo" in header_get(h, "x-mailer").lower():
            signals.append("x-mailer: klaviyo"); score += 0.5
        if any("klaviyo" in k.lower() for k in h):
            signals.append("x-klaviyo-* header present"); score += 0.4
        if "klaviyo.com" in header_get(h, "return-path"):
            signals.append("return-path: klaviyo.com"); score += 0.3

        # List-Unsubscribe with kmail-lists.com is very reliable
        unsub = header_get(h, "list-unsubscribe").lower()
        if "kmail-lists.com" in unsub:
            signals.append("list-unsubscribe: kmail-lists.com"); score += 0.4
        elif "klaviyo" in unsub:
            signals.append("list-unsubscribe: klaviyo"); score += 0.2

        # DKIM
        dkim = header_get(h, "dkim-signature")
        if "klaviyo.com" in dkim:
            signals.append("DKIM d=klaviyo.com"); score += 0.3

        # Received chain
        received = header_get(h, "received").lower()
        if "klaviyo" in received:
            signals.append("received via klaviyo"); score += 0.2

        if "klaviyo" in all_h:
            signals.append("klaviyo reference in headers"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "ecommerce_focused"},
        )


@register_detector(FingerprintCategory.ESP)
class MailchimpDetector:
    category = FingerprintCategory.ESP
    provider = "mailchimp"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-mc-user"):
            signals.append("x-mc-user header"); score += 0.5
        if header_get(h, "x-mailer-recptid"):
            signals.append("x-mailer-recptid header"); score += 0.3
        if header_get(h, "x-mc-sig"):
            signals.append("x-mc-sig header"); score += 0.3
        if "mailchimp" in header_get(h, "x-mailer").lower():
            signals.append("x-mailer: mailchimp"); score += 0.4

        rp = header_get(h, "return-path").lower()
        if "mcsv.net" in rp or "mcdlv.net" in rp:
            signals.append("return-path: mailchimp domain"); score += 0.3
        # Mandrill is Mailchimp's transactional arm
        if "mandrillapp.com" in rp:
            signals.append("return-path: mandrillapp.com (Mailchimp transactional)"); score += 0.4

        unsub = header_get(h, "list-unsubscribe").lower()
        if "mailchimp" in unsub or "list-manage.com" in unsub:
            signals.append("list-unsubscribe: mailchimp"); score += 0.2

        # DKIM
        dkim = header_get(h, "dkim-signature").lower()
        if "mcsv.net" in dkim or "mailchimp" in dkim or "mandrillapp.com" in dkim:
            signals.append("DKIM mailchimp domain"); score += 0.3

        # Received chain
        received = header_get(h, "received").lower()
        if "mailchimp" in received or "mandrillapp" in received or "mcsv.net" in received:
            signals.append("received via mailchimp infra"); score += 0.2

        if score < 0.3:
            return None

        is_mandrill = "mandrill" in (rp + dkim + received)
        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={
                "esp_type": "transactional" if is_mandrill else "general_marketing",
                "mandrill": is_mandrill,
            },
        )


@register_detector(FingerprintCategory.ESP)
class SendGridDetector:
    category = FingerprintCategory.ESP
    provider = "sendgrid"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        all_h = all_headers_str(h)
        signals, score = [], 0.0

        if header_get(h, "x-sg-eid"):
            signals.append("x-sg-eid header"); score += 0.5
        if header_get(h, "x-sg-id"):
            signals.append("x-sg-id header"); score += 0.5
        if header_get(h, "x-sg-guid"):
            signals.append("x-sg-guid header"); score += 0.3

        rp = header_get(h, "return-path").lower()
        if "sendgrid.net" in rp:
            signals.append("return-path: sendgrid.net"); score += 0.3
        # Custom domain CNAME pattern: o1.sgmail.com, o2.sgmail.com etc
        if "sgmail.com" in rp:
            signals.append("return-path: sgmail.com (SendGrid CNAME)"); score += 0.3

        # Received chain
        received = header_get(h, "received").lower()
        if "sendgrid" in received:
            signals.append("received via sendgrid"); score += 0.3

        # DKIM
        dkim = header_get(h, "dkim-signature").lower()
        if "sendgrid" in dkim or "sgmail.com" in dkim:
            signals.append("DKIM sendgrid domain"); score += 0.2

        if "sendgrid" in all_h:
            signals.append("sendgrid reference in headers"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "transactional_and_marketing"},
        )


@register_detector(FingerprintCategory.ESP)
class MailgunDetector:
    category = FingerprintCategory.ESP
    provider = "mailgun"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-mailgun-sid"):
            signals.append("x-mailgun-sid header"); score += 0.5
        if header_get(h, "x-mailgun-tag"):
            signals.append("x-mailgun-tag header"); score += 0.3
        if header_get(h, "x-mailgun-variables"):
            signals.append("x-mailgun-variables header"); score += 0.3

        rp = header_get(h, "return-path").lower()
        if "mailgun.org" in rp or "mailgun.net" in rp:
            signals.append("return-path: mailgun domain"); score += 0.3

        received = header_get(h, "received").lower()
        if "mailgun" in received:
            signals.append("received via mailgun"); score += 0.2

        dkim = header_get(h, "dkim-signature").lower()
        if "mailgun" in dkim:
            signals.append("DKIM mailgun domain"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "transactional"},
        )


@register_detector(FingerprintCategory.ESP)
class AmazonSESDetector:
    category = FingerprintCategory.ESP
    provider = "amazon_ses"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-ses-outgoing"):
            signals.append("x-ses-outgoing header"); score += 0.5
        if header_get(h, "x-ses-configuration-set"):
            signals.append("x-ses-configuration-set header"); score += 0.4

        # feedback-id with ses
        feedback_id = header_get(h, "feedback-id").lower()
        if "ses" in feedback_id or "amazon" in feedback_id:
            signals.append("feedback-id: SES"); score += 0.3

        rp = header_get(h, "return-path").lower()
        if "amazonses.com" in rp:
            signals.append("return-path: amazonses.com"); score += 0.4

        received = header_get(h, "received").lower()
        if "amazonses" in received:
            signals.append("received via amazonses"); score += 0.3

        dkim = header_get(h, "dkim-signature").lower()
        if "amazonses.com" in dkim:
            signals.append("DKIM amazonses.com"); score += 0.3

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "infrastructure"},
        )


@register_detector(FingerprintCategory.ESP)
class PostmarkDetector:
    category = FingerprintCategory.ESP
    provider = "postmark"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-pm-message-id"):
            signals.append("x-pm-message-id header"); score += 0.5
        if header_get(h, "x-pm-tag"):
            signals.append("x-pm-tag header"); score += 0.3

        rp = header_get(h, "return-path").lower()
        if "mtasv.net" in rp:
            signals.append("return-path: mtasv.net (postmark)"); score += 0.4

        unsub = header_get(h, "list-unsubscribe").lower()
        if "pstmrk.it" in unsub:
            signals.append("list-unsubscribe: pstmrk.it"); score += 0.3

        if "postmarkapp" in all_headers_str(h):
            signals.append("postmark reference in headers"); score += 0.2

        dkim = header_get(h, "dkim-signature").lower()
        if "mtasv.net" in dkim or "postmark" in dkim:
            signals.append("DKIM postmark domain"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "transactional"},
        )


@register_detector(FingerprintCategory.ESP)
class HubSpotDetector:
    category = FingerprintCategory.ESP
    provider = "hubspot"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-hs-cid"):
            signals.append("x-hs-cid header"); score += 0.5
        if header_get(h, "x-hubspot-correlation-id"):
            signals.append("x-hubspot-correlation-id header"); score += 0.4
        if "hubspot" in header_get(h, "x-mailer").lower():
            signals.append("x-mailer: hubspot"); score += 0.4

        rp = header_get(h, "return-path").lower()
        if "hubspotemail.net" in rp:
            signals.append("return-path: hubspotemail.net"); score += 0.3

        unsub = header_get(h, "list-unsubscribe").lower()
        if "hubspot" in unsub:
            signals.append("list-unsubscribe: hubspot"); score += 0.2

        received = header_get(h, "received").lower()
        if "hubspot" in received:
            signals.append("received via hubspot"); score += 0.2

        dkim = header_get(h, "dkim-signature").lower()
        if "hubspot" in dkim:
            signals.append("DKIM hubspot domain"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "crm_marketing"},
        )


@register_detector(FingerprintCategory.ESP)
class OmnisendDetector:
    category = FingerprintCategory.ESP
    provider = "omnisend"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        all_h = all_headers_str(h)
        signals, score = [], 0.0

        if "omnisend" in header_get(h, "x-mailer").lower():
            signals.append("x-mailer: omnisend"); score += 0.5
        if "omnisend.com" in header_get(h, "return-path"):
            signals.append("return-path: omnisend.com"); score += 0.4

        unsub = header_get(h, "list-unsubscribe").lower()
        if "omnisend" in unsub:
            signals.append("list-unsubscribe: omnisend"); score += 0.2

        dkim = header_get(h, "dkim-signature").lower()
        if "omnisend" in dkim:
            signals.append("DKIM omnisend domain"); score += 0.2

        if "omnisend" in all_h:
            signals.append("omnisend reference in headers"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "ecommerce_focused"},
        )


# ── Additional ESPs ───────────────────────────────────────────────────


@register_detector(FingerprintCategory.ESP)
class BrevoDetector:
    """Brevo (formerly Sendinblue)."""
    category = FingerprintCategory.ESP
    provider = "brevo"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if header_get(h, "x-mailin-eid"):
            signals.append("x-mailin-eid header"); score += 0.5
        if header_get(h, "x-sib-id"):
            signals.append("x-sib-id header (Sendinblue)"); score += 0.4

        rp = header_get(h, "return-path").lower()
        if "sendinblue.com" in rp or "brevo.com" in rp:
            signals.append("return-path: brevo/sendinblue domain"); score += 0.4

        dkim = header_get(h, "dkim-signature").lower()
        if "sendinblue" in dkim or "brevo" in dkim:
            signals.append("DKIM brevo/sendinblue domain"); score += 0.3

        received = header_get(h, "received").lower()
        if "sendinblue" in received or "brevo" in received:
            signals.append("received via brevo/sendinblue"); score += 0.2

        unsub = header_get(h, "list-unsubscribe").lower()
        if "sendinblue" in unsub or "brevo" in unsub:
            signals.append("list-unsubscribe: brevo"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "general_marketing"},
        )


@register_detector(FingerprintCategory.ESP)
class CustomerIODetector:
    category = FingerprintCategory.ESP
    provider = "customer_io"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if any("customerio" in k.lower() or "x-cio" in k.lower() for k in h):
            signals.append("x-customerio/x-cio header present"); score += 0.5

        rp = header_get(h, "return-path").lower()
        if "customeriomail.com" in rp or "cio-mail.com" in rp:
            signals.append("return-path: customerio domain"); score += 0.4

        dkim = header_get(h, "dkim-signature").lower()
        if "customerio" in dkim:
            signals.append("DKIM customerio domain"); score += 0.3

        received = header_get(h, "received").lower()
        if "customerio" in received:
            signals.append("received via customerio"); score += 0.2

        unsub = header_get(h, "list-unsubscribe").lower()
        if "customerio" in unsub or "unsubscribe.customer.io" in unsub:
            signals.append("list-unsubscribe: customerio"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "product_led"},
        )


@register_detector(FingerprintCategory.ESP)
class IterableDetector:
    category = FingerprintCategory.ESP
    provider = "iterable"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if any("iterable" in k.lower() for k in h):
            signals.append("x-iterable-* header present"); score += 0.5

        rp = header_get(h, "return-path").lower()
        if "iterable.com" in rp:
            signals.append("return-path: iterable.com"); score += 0.4

        dkim = header_get(h, "dkim-signature").lower()
        if "iterable.com" in dkim:
            signals.append("DKIM iterable.com"); score += 0.3

        received = header_get(h, "received").lower()
        if "iterable" in received:
            signals.append("received via iterable"); score += 0.2

        unsub = header_get(h, "list-unsubscribe").lower()
        if "iterable" in unsub:
            signals.append("list-unsubscribe: iterable"); score += 0.2

        if "iterable" in header_get(h, "x-mailer").lower():
            signals.append("x-mailer: iterable"); score += 0.3

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "growth_marketing"},
        )


@register_detector(FingerprintCategory.ESP)
class DripDetector:
    category = FingerprintCategory.ESP
    provider = "drip"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if any("drip" in k.lower() for k in h):
            signals.append("x-drip-* header present"); score += 0.4

        rp = header_get(h, "return-path").lower()
        if "getdrip.com" in rp:
            signals.append("return-path: getdrip.com"); score += 0.5

        dkim = header_get(h, "dkim-signature").lower()
        if "getdrip.com" in dkim or "drip.com" in dkim:
            signals.append("DKIM drip domain"); score += 0.3

        received = header_get(h, "received").lower()
        if "drip" in received and "getdrip" in received:
            signals.append("received via drip"); score += 0.2

        unsub = header_get(h, "list-unsubscribe").lower()
        if "getdrip" in unsub:
            signals.append("list-unsubscribe: drip"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "ecommerce_focused"},
        )


@register_detector(FingerprintCategory.ESP)
class ActiveCampaignDetector:
    category = FingerprintCategory.ESP
    provider = "activecampaign"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        signals, score = [], 0.0

        if any("x-ac-" in k.lower() for k in h):
            signals.append("x-ac-* header present"); score += 0.4

        rp = header_get(h, "return-path").lower()
        if "acems.com" in rp or "acsend.com" in rp:
            signals.append("return-path: activecampaign domain"); score += 0.5

        dkim = header_get(h, "dkim-signature").lower()
        if "acems.com" in dkim or "activecampaign" in dkim:
            signals.append("DKIM activecampaign domain"); score += 0.3

        received = header_get(h, "received").lower()
        if "activecampaign" in received or "acems.com" in received:
            signals.append("received via activecampaign"); score += 0.2

        unsub = header_get(h, "list-unsubscribe").lower()
        if "activecampaign" in unsub or "acems" in unsub:
            signals.append("list-unsubscribe: activecampaign"); score += 0.2

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "crm_marketing"},
        )


@register_detector(FingerprintCategory.ESP)
class ShopifyEmailDetector:
    """Shopify Email — native ESP built into Shopify."""
    category = FingerprintCategory.ESP
    provider = "shopify_email"

    async def detect(self, ctx: dict) -> DetectorResult | None:
        h = ctx["email_headers"]
        all_h = all_headers_str(h)
        signals, score = [], 0.0

        # X-Mailer
        mailer = header_get(h, "x-mailer").lower()
        if "shopify" in mailer:
            signals.append("x-mailer: shopify"); score += 0.4

        # Shopify-specific headers
        if any("x-shopify" in k.lower() for k in h):
            signals.append("x-shopify-* header present"); score += 0.4

        # Return-path
        rp = header_get(h, "return-path").lower()
        if "shopifyemail.com" in rp:
            signals.append("return-path: shopifyemail.com"); score += 0.5
        if "myshopify.com" in rp:
            signals.append("return-path: myshopify.com"); score += 0.3

        # DKIM
        dkim = header_get(h, "dkim-signature").lower()
        if "shopifyemail.com" in dkim or "shopify.com" in dkim:
            signals.append("DKIM shopify domain"); score += 0.3

        # Received chain
        received = header_get(h, "received").lower()
        if "shopify" in received:
            signals.append("received via shopify"); score += 0.2

        # List-Unsubscribe
        unsub = header_get(h, "list-unsubscribe").lower()
        if "shopify" in unsub or "myshopify" in unsub:
            signals.append("list-unsubscribe: shopify"); score += 0.2

        # Broad check
        if "shopifyemail" in all_h:
            signals.append("shopifyemail reference in headers"); score += 0.1

        if score < 0.3:
            return None

        return DetectorResult(
            provider=self.provider,
            category=self.category,
            confidence=min(score, 1.0),
            signals=signals,
            metadata={"esp_type": "ecommerce_native"},
        )
