"""The web viewer must work under a Content-Security-Policy that allows nothing but same-origin
resources: no eval, no inline script or style, and no external hosts (see bsgs/routes/views.py)."""

import os
import re

import pytest

STATIC = os.path.join(os.path.dirname(__file__), '..', 'bsgs', 'static')
TEMPLATES = os.path.join(os.path.dirname(__file__), '..', 'bsgs', 'templates')

# Every page and resource the viewer serves; each gets the Content-Security-Policy.
VIEWER_URLS = (
    '/',
    '/r/test-room/',
    '/r/test-room/invite.png',
    '/static/view_room.js',
    '/static/view_room.css',
    '/static/favicon.png',
    '/static/session.proto',
)


def directives(csp):
    return {d.split()[0]: d.split()[1:] for d in csp.split('; ')}


@pytest.mark.parametrize('url', VIEWER_URLS)
def test_viewer_csp_is_same_origin_only(client, room, url):
    r = client.get(url)
    assert r.status_code == 200, url
    csp = r.headers['Content-Security-Policy']

    assert "'unsafe-eval'" not in csp
    assert "'unsafe-inline'" not in csp
    assert 'wasm-unsafe-eval' not in csp
    assert 'http' not in csp  # no external host (or scheme source such as https:)
    assert '*' not in csp
    assert 'data:' not in csp and 'blob:' not in csp

    # Stronger: every source of every directive is the page's own origin or nothing at all.
    for name, sources in directives(csp).items():
        assert sources, name
        assert all(s in ("'self'", "'none'") for s in sources), (name, sources)

    d = directives(csp)
    assert d['default-src'] == ["'self'"]
    assert d['script-src'] == ["'self'"]
    assert d['img-src'] == ["'self'"]
    assert d['object-src'] == ["'none'"]
    assert d['frame-ancestors'] == ["'none'"]


def test_viewer_csp_on_error_pages(client, room):
    responses = [client.get('/static/nonexistent.js')]
    room.default_read = False
    responses.append(client.get('/r/test-room/'))
    assert [r.status_code for r in responses] == [404, 403]
    for r in responses:
        csp = r.headers['Content-Security-Policy']
        assert "'unsafe-eval'" not in csp and "'unsafe-inline'" not in csp and 'http' not in csp


@pytest.mark.parametrize('url', ('/', '/r/test-room/'))
def test_viewer_pages_reference_nothing_external(client, room, url):
    html = client.get(url).get_data(as_text=True)
    # No attribute may point at an absolute or protocol-relative URL.
    assert not re.findall(
        r'''\b(?:src|href|action|data|poster|srcset)\s*=\s*["']?\s*(?:https?:)?//''', html
    )
    assert 'avatars.githubusercontent.com' not in html
    # ...and the scripts and the icon the page does use are served locally.
    for path in re.findall(r'''\b(?:src|href)\s*=\s*"(/static/[^"]+)"''', html):
        assert client.get(path).status_code == 200, path


def test_templates_and_static_files_reference_nothing_external():
    for d in (TEMPLATES, STATIC):
        for name in sorted(os.listdir(d)):
            if name.endswith(('.html', '.js', '.css')):
                with open(os.path.join(d, name)) as f:
                    text = f.read()
                assert not re.search(r'https?://', text), name


def test_protobuf_js_is_gone(client, room):
    assert not os.path.exists(os.path.join(STATIC, 'protobuf.min.js'))
    assert client.get('/static/protobuf.min.js').status_code == 404
    html = client.get('/r/test-room/').get_data(as_text=True)
    assert 'protobuf' not in html
    assert html.count('<script') == 1 and '/static/view_room.js' in html


def test_view_room_js_avoids_eval_and_html_injection():
    with open(os.path.join(STATIC, 'view_room.js')) as f:
        js = f.read()
    for forbidden in (
        'protobuf.',
        'eval(',
        'new Function',
        'Function(',
        'innerHTML',
        'outerHTML',
        'insertAdjacentHTML',
        'document.write',
        'setTimeout("',
        "setTimeout('",
        'import(',
    ):
        assert forbidden not in js, forbidden
    assert 'textContent' in js
