"""Tests of the web viewer's hand-written protobuf reader (bsgs/static/view_room.js).

The reader runs in node (tests/js/view_room_check.js) on protobuf bytes produced by the real
bsgs.session_pb2 classes, and its answers are compared with the protobuf library's.  Skipped if node
is not installed.
"""

import base64
import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest

from bsgs import session_pb2 as pb
from test_protobuf import CONTENT as CAPTURED_CONTENT

NODE = shutil.which('node') or shutil.which('nodejs')
CHECK_JS = Path(__file__).parent / 'js' / 'view_room_check.js'

pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")


def content(body=None, name=None, **extra):
    c = pb.Content()
    if body is not None:
        c.dataMessage.body = body
    if name is not None:
        c.dataMessage.profile.displayName = name
    for k, v in extra.items():
        setattr(c.dataMessage, k, v)
    return c


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def tag(field, wire):
    return varint(field << 3 | wire)


def expected(raw):
    """What the protobuf library says the body and display name are (None when absent)."""
    c = pb.Content()
    c.MergeFromString(raw)  # (unlike ParseFromString this doesn't insist on required fields)
    dm = c.dataMessage
    return (
        dm.body if dm.HasField('body') else None,
        dm.profile.displayName if dm.profile.HasField('displayName') else None,
    )


def run_js(cases):
    """cases: [(kind, bytes)] => (list of results, rendering outputs)"""
    payload = [{'kind': k, 'b64': base64.b64encode(b).decode()} for k, b in cases]
    r = subprocess.run(
        [NODE, str(CHECK_JS)], input=json.dumps(payload), capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert len(out['results']) == len(cases)
    return out


def js_results(cases):
    return run_js(cases)['results']


def ok(body, name):
    return {'ok': True, 'body': body, 'displayName': name}


def test_decodes_what_the_protobuf_library_encodes():
    # Everything a client may put around the two fields we show is skipped.
    unknown = (
        tag(200, 0) + varint(300)  # varint
        + tag(201, 1) + bytes(range(8))  # fixed64
        + tag(202, 5) + bytes(range(4))  # fixed32
        + tag(203, 2) + varint(3) + b'abc'  # length-delimited
    )  # fmt: skip
    full = content('hello', 'Alice', timestamp=1700000000123, flags=2, expireTimer=3600)
    full.dataMessage.attachments.add(id=2**63 + 5, contentType='image/png', size=10, fileName='a')
    full.dataMessage.quote.id = 1
    full.dataMessage.quote.author = '05' + 'ab' * 32
    full.dataMessage.quote.text = 'quoted'
    full.dataMessage.profile.profilePicture = 'https://example.com/a.jpg'
    full.dataMessage.profileKey = bytes(range(32))
    full.typingMessage.timestamp = 1
    full.typingMessage.action = pb.TypingMessage.STARTED

    # Unknown fields around, and inside, the data message and its profile.
    inner = bytearray(unknown)
    inner += tag(1, 2) + varint(2) + b'ok'
    inner += tag(101, 2) + varint(5) + tag(1, 2) + varint(3) + b'Eve'
    inner += unknown
    inside_data_message = tag(1, 2) + varint(len(inner)) + bytes(inner)

    cases = [
        ('simple', content('hello', 'Alice').SerializeToString(), ok('hello', 'Alice')),
        ('empty body', content('', 'Alice').SerializeToString(), ok('', 'Alice')),
        ('no profile', content('hi').SerializeToString(), ok('hi', None)),
        ('no body', content(None, 'Bob').SerializeToString(), ok(None, 'Bob')),
        ('no data message', pb.Content().SerializeToString(), ok(None, None)),
        ('nothing at all', b'', ok(None, None)),
        (
            'unicode',
            content(
                'h\u00e9llo \U0001f30d \u202e<script>alert(1)</script>', 'Zo\u00eb'
            ).SerializeToString(),
            ok('h\u00e9llo \U0001f30d \u202e<script>alert(1)</script>', 'Zo\u00eb'),
        ),
        ('long body', content('x' * 100_000, 'A').SerializeToString(), ok('x' * 100_000, 'A')),
        ('everything else is skipped', full.SerializeToString(), ok('hello', 'Alice')),
        (
            'unknown fields, before and after',
            unknown + content('a', 'b').SerializeToString() + unknown,
            ok('a', 'b'),
        ),
        ('unknown fields inside the data message', inside_data_message, ok('ok', 'Eve')),
        ('real captured message', CAPTURED_CONTENT, ok('Hello, BChat! \U0001f44b', 'Alice')),
    ]

    results = js_results([('raw', raw) for _, raw, _ in cases])
    for (name, raw, want), got in zip(cases, results):
        assert got == want, name
        assert (got['body'], got['displayName']) == expected(raw), name


def test_padding_is_stripped():
    raw = content('padded', 'P').SerializeToString()
    cases = [
        ('padded', raw + b'\x80'),
        ('padded', raw + b'\x80' + b'\x00' * 37),
        ('padded', raw),  # no padding at all
    ]
    assert js_results(cases) == [ok('padded', 'P')] * 3

    # Data that really ends with a zero byte, followed by the padding, keeps it:
    raw = tag(1, 2) + varint(5) + tag(1, 2) + varint(1) + b'x' + tag(9, 0) + b'\x00'
    assert js_results([('padded', raw + b'\x80\x00\x00')]) == [ok('x', None)]


MALFORMED = {
    'truncated varint tag': b'\x80',
    'truncated varint value': b'\xc8\x01\x80',
    'varint longer than 10 bytes': b'\x08' + b'\xff' * 10 + b'\x01',
    'tag too large': b'\xff\xff\xff\xff\xff\x01',
    'field number 0': b'\x00\x01',
    'start group': b'\x0b',
    'end group': b'\x0c',
    'wire type 6': b'\x0e',
    'wire type 7': b'\x0f',
    'truncated fixed64': b'\x09' + b'\x00' * 7,
    'truncated fixed32': b'\x0d' + b'\x00' * 3,
    'length past the end': b'\x0a\x05abc',
    'huge length': b'\x0a\xff\xff\xff\xff\x0f',
    'length varint over 2^53': b'\x0a' + b'\xff' * 8 + b'\x7f',
    'length missing': b'\x0a',
    # dataMessage of 3 bytes containing a body that claims 9
    'nested length past the end of its parent': b'\x0a\x03\x0a\x09a' + b'b' * 20,
    'nested length past the end of its parent (profile)': (
        b'\x0a\x07' + tag(101, 2) + varint(5) + b'\x0a\x09abc'
    ),
    'bad data after a good body': content('ok').SerializeToString() + b'\x80',
}


def test_malformed_input_is_rejected():
    names = list(MALFORMED)
    results = js_results([('raw', MALFORMED[n]) for n in names])
    for name, got in zip(names, results):
        assert got['ok'] is False, (name, got)


def test_every_truncation_is_handled():
    # Cutting a valid message anywhere either leaves a valid message or is rejected: never a crash,
    # and whatever is returned agrees with the protobuf library.
    for raw in (content('hello wörld', 'Alice', timestamp=5).SerializeToString(), CAPTURED_CONTENT):
        cases = [('raw', raw[:n]) for n in range(len(raw) + 1)]
        for (_, cut), got in zip(cases, js_results(cases)):
            if got['ok']:
                try:
                    want = expected(cut)
                except Exception:
                    continue  # (the protobuf library rejects it; we may be more lenient)
                # a cut inside a string cannot succeed; cuts between fields can
                assert (got['body'], got['displayName']) == want, cut


def test_random_corruption_agrees_with_the_protobuf_library():
    rng = random.Random(20260101)
    seeds = [
        content('hello wörld', 'Alice', timestamp=5).SerializeToString(),
        CAPTURED_CONTENT,
        content('x' * 300, 'y' * 200).SerializeToString(),
    ]
    cases = []
    for _ in range(1500):
        b = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 4)):
            op = rng.random()
            i = rng.randrange(len(b)) if b else 0
            if op < 0.6 and b:
                b[i] = rng.randrange(256)
            elif op < 0.8 and b:
                del b[i : i + rng.randint(1, 5)]
            else:
                b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 5)))
        cases.append(('raw', bytes(b)))
    cases += [
        ('raw', bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))) for _ in range(500)
    ]

    accepted = 0
    for (_, raw), got in zip(cases, js_results(cases)):
        try:
            want = expected(raw)
            want[0] and want[0].encode()  # (invalid UTF-8 is rejected by the library's accessors)
            want[1] and want[1].encode()
        except Exception:
            continue  # the protobuf library rejects it; no requirement on us
        # Whatever the library accepts we must accept, and extract the same values.  (Invalid UTF-8
        # is replaced with U+FFFD for display; that case is not generated above.)
        assert got['ok'], raw.hex()
        assert (got['body'], got['displayName']) == want, raw.hex()
        accepted += 1
    assert accepted > 100  # the generated inputs do exercise the success path


def test_rendering_only_ever_sets_text():
    out = run_js([('raw', b'')])
    # One good message: its markup stays text.  Bad messages are skipped, not fatal.
    assert out['rendered'] == ['<b>A</b>: <img src=x onerror=alert(1)>']
    assert out['empty'] == ['the r<b>oom room is empty']
