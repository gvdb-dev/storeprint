"""Social-platform registry for the SOCIAL fingerprint detector.

host_patterns are registrable domains. A host matches a platform when it
equals a pattern exactly or is a subdomain of it (endswith "." + pattern) --
substring matching is deliberately avoided so lookalike hosts don't match.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SocialPlatform:
    id: str
    display_name: str
    host_patterns: tuple[str, ...]


SOCIAL_PLATFORMS: tuple[SocialPlatform, ...] = (
    SocialPlatform("instagram", "Instagram", ("instagram.com",)),
    SocialPlatform("facebook", "Facebook", ("facebook.com", "fb.com", "fb.me")),
    SocialPlatform("tiktok", "TikTok", ("tiktok.com",)),
    SocialPlatform("youtube", "YouTube", ("youtube.com",)),
    SocialPlatform("twitter", "X (Twitter)", ("twitter.com", "x.com")),
    SocialPlatform("pinterest", "Pinterest",
                   ("pinterest.com", "pinterest.com.au", "pinterest.co.uk",
                    "pin.it")),
    SocialPlatform("linkedin", "LinkedIn", ("linkedin.com",)),
    SocialPlatform("snapchat", "Snapchat", ("snapchat.com",)),
    SocialPlatform("threads", "Threads", ("threads.net",)),
    SocialPlatform("whatsapp", "WhatsApp", ("wa.me", "whatsapp.com")),
    SocialPlatform("reddit", "Reddit", ("reddit.com",)),
    SocialPlatform("vimeo", "Vimeo", ("vimeo.com",)),
    SocialPlatform("twitch", "Twitch", ("twitch.tv",)),
    SocialPlatform("telegram", "Telegram", ("t.me", "telegram.me")),
)

# URL substrings marking a share/intent link (a share button, not an account).
SHARE_LINK_MARKERS: tuple[str, ...] = (
    "/sharer", "/share.php", "/share?", "/dialog/", "/intent/", "/intent?",
    "/pin/create", "/sharearticle", "/share-offsite", "sharing/share-offsite",
    "api.whatsapp.com/send", "wa.me/?", "/web/share",
)


def platform_for_host(netloc: str) -> SocialPlatform | None:
    """Resolve a URL netloc to a SocialPlatform, or None."""
    host = (netloc or "").lower().split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    for p in SOCIAL_PLATFORMS:
        for hp in p.host_patterns:
            if host == hp or host.endswith("." + hp):
                return p
    return None
