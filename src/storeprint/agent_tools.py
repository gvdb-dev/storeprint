"""Tools for AI agents, as plain async methods. ``mcp_server`` offers them over MCP, ``langchain_tools`` for LangChain.

Each method's docstring is what an agent reads when it decides which tool to call. An agent may take an address from a
web page or an email, so only public websites are fetched: every request, redirects included, is refused when its host
is, or resolves to, a private, local or otherwise reserved address.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from email.parser import HeaderParser
from typing import Any, Callable, Dict, List, Literal, Optional, Union
from urllib.parse import urlsplit

import httpx

from .cli import ALIASES
from .engine import URL_CATEGORIES, USER_AGENT, fingerprint, fingerprint_email
from .models import FingerprintCategory

Part = Literal['platform', 'theme', 'apps', 'payments', 'social', 'bot_protection']

_HOST_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$')


class StoreprintError(Exception):
    """A problem worth telling the agent about, in plain words."""


class _Refused(httpx.RequestError):
    """Raised inside the HTTP client when an address is not public."""


async def resolve(host: str) -> List[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def store_address(url: str) -> str:
    """'Example.com/products' -> 'https://example.com'. Anything but a plain public site name is refused."""
    text = str(url or '').strip()
    try:
        parts = urlsplit(text if '://' in text else f'https://{text}')
        host, port = (parts.hostname or '').rstrip('.'), parts.port
        host = host.encode('idna').decode('ascii').lower()
    except ValueError:
        parts = host = port = None
    if not parts or parts.scheme not in ('http', 'https') or port or parts.username or not _HOST_RE.match(host):
        raise StoreprintError(f'{url!r} is not a store address. Use one like example.com or https://www.example.com.')
    return f'{parts.scheme}://{host}'


class _Recorder:
    """Passes everything to the real client and remembers how the home page answered."""

    def __init__(self, client):
        self._client, self.status = client, None

    async def get(self, *args, **kwargs):
        response = await self._client.get(*args, **kwargs)
        if self.status is None:
            self.status = response.status_code
        return response

    def __getattr__(self, name):
        return getattr(self._client, name)


class StoreTools:
    """``transport`` and ``resolver`` are there for tests and for your own proxy."""

    def __init__(self, transport: Optional[httpx.AsyncBaseTransport] = None, resolver: Callable = resolve,
                 timeout: float = 15.0):
        self._transport, self._resolve, self._timeout = transport, resolver, timeout

    async def _only_public(self, request: httpx.Request) -> None:
        host = request.url.host
        try:
            addresses = await self._resolve(host)
        except OSError:
            raise httpx.ConnectError(f'{host} was not found', request=request) from None
        if not addresses or not all(ipaddress.ip_address(a.split('%')[0]).is_global for a in addresses):
            raise _Refused(f'{host} is not a public website', request=request)

    async def fingerprint_store(self, url: str, only: Optional[List[Part]] = None) -> Dict[str, Any]:
        """What an online store runs on, read from its public home page: ecommerce platform, Shopify theme, installed
        apps, payment methods and buy-now-pay-later, bot protection, social accounts and currency.

        url is the store's address, such as example.com. only limits the answer to some parts, for example ["theme",
        "apps"]; leave it out for everything. Each detection has a confidence from 0 to 1 and the signals behind it.
        Third-party hosts that no signature recognises are listed under unresolved: report them as unknown, do not
        guess. If a warning is present, the store did not show its normal page, so missing results mean nothing.
        """
        address = store_address(url)
        unknown = [p for p in only or [] if p not in ALIASES]
        if unknown:
            raise StoreprintError(f"Unknown part: {', '.join(map(str, unknown))}. "
                                  f"Choose from {', '.join(Part.__args__)}.")
        categories = {ALIASES[p] for p in only} | {FingerprintCategory.ECOMMERCE} if only else URL_CATEGORIES
        async with httpx.AsyncClient(transport=self._transport, timeout=self._timeout, follow_redirects=True,
                                     headers={'User-Agent': USER_AGENT},
                                     event_hooks={'request': [self._only_public]}) as client:
            recorder = _Recorder(client)
            try:
                report = await fingerprint(address, categories, client=recorder)
            except _Refused as e:
                raise StoreprintError(f'{e}, so it was not fetched.') from None
            except httpx.TimeoutException:
                raise StoreprintError(f'{address} took too long to answer.') from None
            except httpx.HTTPError as e:
                raise StoreprintError(f'Could not reach {address} ({type(e).__name__}).') from None
        out = {**report.as_dict(), 'http_status': recorder.status}
        if recorder.status >= 400:
            out['warning'] = (f'The home page answered with HTTP {recorder.status}, so this describes an error or '
                              'challenge page. Missing results do not mean the store lacks something.')
        return out

    async def detect_email_provider(self, headers: Union[Dict[str, str], str]) -> Dict[str, Any]:
        """Which email service sent a message (Klaviyo, Mailchimp, SendGrid and others), from its headers.

        headers is the raw header text of the message, or an object of header names and values. Only headers help:
        the visible text of the email is not used. provider is null when nothing matched.
        """
        if isinstance(headers, str):
            merged: Dict[str, str] = {}
            for name, value in HeaderParser().parsestr(headers.lstrip()).items():
                key = next((k for k in merged if k.lower() == name.lower()), name)      # Received appears many times
                merged[key] = f'{merged[key]} {value}' if key in merged else str(value)
            headers = merged
        if not headers:
            raise StoreprintError('No email headers found. Pass the raw headers, such as "Return-Path: ...".')
        report = await fingerprint_email(headers)
        found = [{'provider': d.provider, 'confidence': d.confidence, 'signals': d.signals} for d in report.detections]
        best = found[0] if found else {'provider': None, 'confidence': 0.0, 'signals': []}
        return {'sender': report.subject, **best, 'other_matches': found[1:]}

    def all(self) -> List[Callable]:
        return [self.fingerprint_store, self.detect_email_provider]
