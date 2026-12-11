import asyncio
import json

import httpx
import pytest
from test_storeprint import shopify_handler

from storeprint.agent_tools import StoreprintError, StoreTools, store_address
from storeprint.langchain_tools import get_tools
from storeprint.mcp_server import build_server

RAW_HEADERS = """Return-Path: <bounce@klaviyo.com>
Received: from a.example by b.example
Received: from o1.klaviyo.com by c.example
From: Store <hi@store.com>
List-Unsubscribe: <https://manage.kmail-lists.com/subscriptions/unsubscribe?a=1>
"""


async def public(host):
    return ['93.184.215.14']


def make(handler=shopify_handler, resolver=public):
    return StoreTools(transport=httpx.MockTransport(handler), resolver=resolver)


def run(coroutine):
    return asyncio.run(coroutine)


def test_fingerprint_store():
    out = run(make().fingerprint_store('ExampleStore.com/products?x=1'))
    assert (out['subject'], out['platform'], out['http_status']) == ('examplestore.com', 'shopify', 200)
    assert 'warning' not in out
    json.dumps(out, allow_nan=False)


def test_only_some_parts():
    out = run(make().fingerprint_store('examplestore.com', only=['theme']))
    assert {d['category'] for d in out['detections']} == {'ecommerce', 'theme'} and out['platform'] == 'shopify'
    with pytest.raises(StoreprintError, match='Choose from platform'):
        run(make().fingerprint_store('examplestore.com', only=['revenue']))


def test_a_blocked_page_carries_a_warning():
    out = run(make(lambda r: httpx.Response(403, text='Access denied')).fingerprint_store('examplestore.com'))
    assert out['platform'] is None and out['http_status'] == 403 and 'challenge page' in out['warning']


@pytest.mark.parametrize('bad', ['', None, 'localhost', 'http://127.0.0.1', 'https://[::1]/', '2130706433', 'ftp://a.com',
                                 'file:///etc/passwd', 'https://user:pw@a.com', 'a.com:8080', '-f.com', 'a b.com',
                                 'https://a.com:99999'])
def test_addresses_are_checked(bad):
    with pytest.raises(StoreprintError, match='not a store address'):
        store_address(bad)


def test_store_address():
    assert store_address(' Example.com/cart ') == 'https://example.com'
    assert store_address('http://www.example.co.uk') == 'http://www.example.co.uk'
    assert store_address('bücher.de') == 'https://xn--bcher-kva.de'


@pytest.mark.parametrize('address', ['127.0.0.1', '10.0.0.5', '169.254.169.254', '::1', 'fe80::1%en0', '::ffff:10.0.0.1'])
def test_names_that_point_inside_the_network_are_refused(address):
    seen = []

    async def inside(host):
        return ['93.184.215.14', address]
    with pytest.raises(StoreprintError, match='not a public website'):
        run(make(lambda r: seen.append(r) or httpx.Response(200), inside).fingerprint_store('intranet.example.com'))
    assert seen == []


def test_a_redirect_into_the_network_is_refused():
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={'location': 'http://metadata.internal/latest'})

    async def resolver(host):
        return ['169.254.169.254'] if host == 'metadata.internal' else ['93.184.215.14']
    with pytest.raises(StoreprintError, match='not a public website'):
        run(make(handler, resolver).fingerprint_store('example.com'))
    assert 'metadata.internal' not in seen


def test_unreachable_stores_give_plain_errors():
    async def nowhere(host):
        raise OSError('no such host')
    with pytest.raises(StoreprintError, match='Could not reach https://example.com'):
        run(make(resolver=nowhere).fingerprint_store('example.com'))

    def slow(request):
        raise httpx.ReadTimeout('slow', request=request)
    with pytest.raises(StoreprintError, match='too long'):
        run(make(slow).fingerprint_store('example.com'))


@pytest.mark.parametrize('headers', [RAW_HEADERS, {'X-Mailer': 'Klaviyo', 'From': 'Store <hi@store.com>'}])
def test_detect_email_provider(headers):
    out = run(make().detect_email_provider(headers))
    assert (out['provider'], out['sender']) == ('klaviyo', 'Store <hi@store.com>') and out['signals']


def test_email_repeated_headers_and_no_match():
    out = run(make().detect_email_provider(RAW_HEADERS))
    assert 'received via klaviyo' in out['signals']              # only the second Received line says so
    assert run(make().detect_email_provider('From: a@example.com\n'))['provider'] is None
    with pytest.raises(StoreprintError):
        run(make().detect_email_provider('just some text'))


def mcp_session(steps):
    """Run ``steps(session)`` against the server through a real in-memory MCP connection."""
    server = build_server(make())

    async def go():
        try:
            from mcp import Client                                  # mcp 2.x
        except ImportError:
            from mcp.shared.memory import create_connected_server_and_client_session as connect
            async with connect(server._mcp_server) as s:
                return await steps(s)
        async with Client(server) as s:
            return await steps(s)
    return asyncio.run(go())


def test_mcp():
    async def steps(s):
        return ((await s.list_tools()).tools, await s.call_tool('fingerprint_store', {'url': 'examplestore.com'}),
                await s.call_tool('detect_email_provider', {'headers': RAW_HEADERS}),
                await s.call_tool('fingerprint_store', {'url': 'localhost'}))
    tools, store, email, bad = mcp_session(steps)
    by_name = {t.name: t for t in tools}
    assert set(by_name) == {'fingerprint_store', 'detect_email_provider'}
    schema = getattr(by_name['fingerprint_store'], 'input_schema', None) or by_name['fingerprint_store'].inputSchema
    assert schema['required'] == ['url'] and 'bot_protection' in json.dumps(schema['properties']['only'])
    assert json.loads(store.content[0].text)['platform'] == 'shopify'
    assert json.loads(email.content[0].text)['provider'] == 'klaviyo'
    assert 'not a store address' in bad.content[0].text


def test_langchain():
    tools = {t.name: t for t in get_tools(make())}
    assert set(tools['fingerprint_store'].args) == {'url', 'only'}
    assert 'What an online store runs on' in tools['fingerprint_store'].description
    assert tools['fingerprint_store'].invoke({'url': 'examplestore.com'})['platform'] == 'shopify'
    assert 'not a store address' in tools['fingerprint_store'].invoke({'url': 'localhost'})

    async def inside_a_loop():
        sync = tools['detect_email_provider'].invoke({'headers': RAW_HEADERS})
        return sync, await tools['detect_email_provider'].ainvoke({'headers': RAW_HEADERS})
    sync, result = asyncio.run(inside_a_loop())
    assert sync == result and result['provider'] == 'klaviyo'
