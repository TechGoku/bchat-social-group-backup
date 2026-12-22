from bsgs.web import app
from bsgs import crypto
from bsgs.hashing import blake2b
from bsgs import utils
from nacl.bindings import (
    crypto_scalarmult,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
)
from Cryptodome.Cipher import AES
import nacl.utils
import hmac
import struct
import json
import auth
import pytest

from nacl.public import PrivateKey

# ephemeral X25519 keypair for use in tests
a = PrivateKey(bytes.fromhex('ec32fb5766cf52b1b5d7b0bff08e29f5c0c58ca19beaf6a5c7d3dd8ac7ced963'))
A = a.public_key
assert A.encode().hex() == 'd79a50b82ba8ca665f854382b42ba159efd16eef87409e97a8d07395b9492928'

# For xchacha20 with use the libsodium recommended shared key of H(aB || A || B), where H(.) is
# 32-byte Blake2B
shared_xchacha20_key = blake2b(
    (
        crypto_scalarmult(a.encode(), crypto.server_pubkey_bytes),
        A.encode(),
        crypto.server_pubkey_bytes,
    )
)

# AES-GCM onion requests use the key HMAC-SHA256("BELDEX", aB):
shared_aes_key = hmac.digest(
    b'BELDEX', crypto_scalarmult(a.encode(), crypto.server_pubkey_bytes), 'sha256'
)


def build_payload(inner_json, inner_body=None, *, v, enc_type, outer_json_extra={}):
    """Encrypt and encode a payload for bsgs"""

    if not isinstance(inner_json, bytes):
        inner_json = json.dumps(inner_json).encode()

    if v == 3:
        assert inner_body is None
        inner_data = inner_json
    elif v == 4:
        inner_data = b''.join(
            (
                b'l',
                str(len(inner_json)).encode(),
                b':',
                inner_json,
                *(() if inner_body is None else (str(len(inner_body)).encode(), b':', inner_body)),
                b'e',
            )
        )
    else:
        raise RuntimeError(f"invalid payload v{v}")

    inner_enc = ()
    if enc_type in ("xchacha20", "xchacha20-poly1305"):
        # For xchacha20 we stick the nonce to the beginning of the encrypted blob
        nonce = nacl.utils.random(24)
        inner_enc = (
            nonce,
            crypto_aead_xchacha20poly1305_ietf_encrypt(
                inner_data, aad=None, nonce=nonce, key=shared_xchacha20_key
            ),
        )
    elif enc_type in ("aes-gcm", "gcm"):
        # For aes-gcm we stick the iv on the beginning of the encrypted blob and the mac tag on the
        # end of it
        iv = nacl.utils.random(12)
        cipher = AES.new(shared_aes_key, AES.MODE_GCM, iv)
        enc, mac = cipher.encrypt_and_digest(inner_data)
        inner_enc = (iv, enc, mac)
    else:
        raise ValueError(f"Invalid enc_type: {enc_type}")

    # The outer request is in storage server onion request format:
    # [N][junk]{json}
    # where we load the fields for the last hop *and* the fields for bsgs into the json.
    outer_json = {
        "host": "localhost",
        "port": 80,
        "protocol": "http",
        "target": f"/beldex/v{v}/lsrpc",
        "ephemeral_key": A.encode().hex(),
        "enc_type": enc_type,
        **outer_json_extra,
    }
    return b''.join(
        (
            struct.pack('<i', sum(len(x) for x in inner_enc)),
            *inner_enc,
            json.dumps(outer_json).encode(),
        )
    )


def decrypt_reply(data, *, v, enc_type):
    """
    Parses a reply; returns the json metadata and the body.  Note for v3 that there is only json;
    body will always be None.
    """
    if v == 3:
        data = utils.decode_base64(data)

    if enc_type in ("xchacha20", "xchacha20-poly1305"):
        assert len(data) > 24
        nonce, enc = data[:24], data[24:]
        data = crypto_aead_xchacha20poly1305_ietf_decrypt(
            enc, aad=None, nonce=nonce, key=shared_xchacha20_key
        )
    elif enc_type in ("aes-gcm", "gcm"):
        assert len(data) > 28
        iv, enc, mac = data[:12], data[12:-16], data[-16:]
        cipher = AES.new(shared_aes_key, AES.MODE_GCM, iv)
        data = cipher.decrypt_and_verify(enc, mac)
    else:
        raise ValueError(f"Invalid enc_type: {enc_type}")

    body = None

    if v == 4:
        assert (data[:1], data[-1:]) == (b'l', b'e')
        data = memoryview(data)[1:-1]
        json_data, data = utils.bencode_consume_string(data)
        json_ = json.loads(json_data.tobytes())
        if data:
            body, data = utils.bencode_consume_string(data)
            assert len(data) == 0
            body = body.tobytes()
    elif v == 3:
        json_ = json.loads(data)

    return json_, body


def test_v3(room, client):

    # Construct an onion request for /room/test-room
    req = {'method': 'GET', 'endpoint': '/room/test-room'}
    data = build_payload(req, v=3, enc_type="xchacha20")

    r = client.post("/beldex/v3/lsrpc", data=data)

    assert r.status_code == 200

    room_info = decrypt_reply(r.data, v=3, enc_type="xchacha20")[0]

    assert room_info['description'] == 'Test suite testing room'
    assert 'moderator' not in room_info


@pytest.mark.parametrize("enc_type", ["aes-gcm", "gcm"])
def test_aes_gcm(room, client, enc_type):
    # AES-GCM is what the mobile apps use
    req = {'method': 'GET', 'endpoint': '/room/test-room'}

    r = client.post("/beldex/v3/lsrpc", data=build_payload(req, v=3, enc_type=enc_type))
    assert r.status_code == 200
    room_info = decrypt_reply(r.data, v=3, enc_type=enc_type)[0]
    assert room_info['description'] == 'Test suite testing room'

    r = client.post("/beldex/v4/lsrpc", data=build_payload(req, v=4, enc_type=enc_type))
    assert r.status_code == 200
    info, body = decrypt_reply(r.data, v=4, enc_type=enc_type)
    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}
    assert json.loads(body)['description'] == 'Test suite testing room'


def test_v3_authenticated(room, mod, client):

    # Construct an onion request for /room/test-room
    req = {'method': 'GET', 'endpoint': '/room/test-room'}
    req['headers'] = auth.x_bsgs(mod.ed_key, crypto.server_pubkey, req['method'], req['endpoint'])
    data = build_payload(req, v=3, enc_type="xchacha20")

    r = client.post("/beldex/v3/lsrpc", data=data)

    assert r.status_code == 200

    room_info = decrypt_reply(r.data, v=3, enc_type="xchacha20")[0]

    assert room_info['description'] == 'Test suite testing room'
    assert 'moderator' in room_info and room_info['moderator']


def test_v4(room, client):
    req = {'method': 'GET', 'endpoint': '/room/test-room'}
    data = build_payload(req, v=4, enc_type="xchacha20")

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}

    room_info = json.loads(body)
    assert room_info['description'] == 'Test suite testing room'
    assert 'moderator' not in room_info


def test_v4_authenticated(room, mod, client):
    req = {'method': 'GET', 'endpoint': '/room/test-room'}
    req['headers'] = auth.x_bsgs(mod.ed_key, crypto.server_pubkey, req['method'], req['endpoint'])
    data = build_payload(req, v=4, enc_type="xchacha20")

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}

    room_info = json.loads(body)
    assert room_info['description'] == 'Test suite testing room'
    assert 'moderator' in room_info and room_info['moderator']


@app.post("/test_v4_post_body")
def v4_post_body():
    from flask import request, jsonify, Response

    from bsgs.utils import request_json

    if request_json() is not None:
        return jsonify({"json": request_json()})
    print(f"rd: {request.data}")
    return Response(
        f"not json ({request.content_type}): {request.data.decode()}".encode(),
        mimetype='text/plain',
    )


def test_v4_post_body(room, user, client):
    req = {'method': 'POST', 'endpoint': '/test_v4_post_body'}
    content = b'test data'
    req['headers'] = auth.x_bsgs(
        user.ed_key, crypto.server_pubkey, req['method'], req['endpoint'], body=content
    )
    req['headers']['content-type'] = 'text/plain'

    data = build_payload(req, content, v=4, enc_type="xchacha20")

    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'text/plain; charset=utf-8'}}
    assert body == b'not json (text/plain): test data'

    # Now try with json:
    test_json = {"test": ["json", None], "1": 23}
    content = json.dumps(test_json).encode()
    req['headers'] = auth.x_bsgs(
        user.ed_key, crypto.server_pubkey, req['method'], req['endpoint'], body=content
    )
    req['headers']['content-type'] = 'application/json'
    data = build_payload(req, content, v=4, enc_type="xchacha20")
    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'application/json'}}
    assert json.loads(body) == {"json": test_json}

    # Now try with json, but with content-type set to something else (this should avoid the json
    req['headers'] = auth.x_bsgs(
        user.ed_key, crypto.server_pubkey, req['method'], req['endpoint'], body=content
    )
    req['headers']['content-type'] = 'x-omg/all-your-base'
    data = build_payload(req, content, v=4, enc_type="xchacha20")
    r = client.post("/beldex/v4/lsrpc", data=data)

    assert r.status_code == 200

    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")

    assert info == {'code': 200, 'headers': {'content-type': 'text/plain; charset=utf-8'}}
    assert body == b'not json (x-omg/all-your-base): ' + content


def malformed_onion_bodies():
    """
    Requests that are broken in the onion layer itself (framing, metadata or encryption: not the
    inner request, which is answered inside an encrypted reply).  The decryption itself is
    bchat_onionreq's, whose own tests check every way of being malformed; here we check that the
    HTTP handlers turn each of them into a 400 instead of a 500.
    """
    bodies = {"empty": b"", "too short for a length": b"abc", "garbage": b"\x01" * 100}
    for enc_type, other_enc_type in (("aes-gcm", "xchacha20"), ("xchacha20", "aes-gcm")):
        good = build_payload({'method': 'GET', 'endpoint': '/rooms'}, v=4, enc_type=enc_type)
        (n,) = struct.unpack('<i', good[:4])
        ciphertext, meta = good[4 : 4 + n], good[4 + n :]
        fields = json.loads(meta)

        def body(ciphertext=ciphertext, size=None, **changes):
            new = {**fields, **changes}
            new = {k: v for k, v in new.items() if v is not None}
            size = len(ciphertext) if size is None else size
            return struct.pack('<I', size) + ciphertext + json.dumps(new).encode()

        def flipped(pos):
            return ciphertext[:pos] + bytes((ciphertext[pos] ^ 1,)) + ciphertext[pos + 1 :]

        for name, data in {
            "length beyond the data": body(size=len(ciphertext) + 1),
            "length 0xffffffff": body(size=0xFFFFFFFF),
            "no json": good[: 4 + n],
            "json garbage": good[: 4 + n] + b"notjson",
            "json array": good[: 4 + n] + b"[]",
            "ephemeral_key missing": body(ephemeral_key=None),
            "ephemeral_key not hex": body(ephemeral_key="zz" * 32),
            "ephemeral_key all zero": body(ephemeral_key="00" * 32),
            "enc_type unknown": body(enc_type="foo"),
            "enc_type of the other kind": body(enc_type=other_enc_type),
            "ciphertext truncated": body(ciphertext=ciphertext[:-1]),
            "ciphertext too short": body(ciphertext=ciphertext[:10]),
            "first byte flipped": body(ciphertext=flipped(0)),
            "last byte flipped": body(ciphertext=flipped(len(ciphertext) - 1)),
        }.items():
            bodies[f"{enc_type}: {name}"] = data
    return bodies


@pytest.mark.parametrize("route", ["/beldex/v3/lsrpc", "/beldex/v4/lsrpc"])
def test_malformed_onion_requests_get_a_400(client, route):
    for name, data in malformed_onion_bodies().items():
        r = client.post(route, data=data)
        assert r.status_code == 400, name
