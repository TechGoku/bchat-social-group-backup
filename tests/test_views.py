from io import BytesIO

import segno
from PIL import Image

from bsgs import crypto


def test_index_without_rooms(client, db):
    r = client.get("/")
    assert r.status_code == 200


def test_index_lists_rooms(client, room):
    r = client.get("/")
    assert r.status_code == 200
    assert f'href="/r/{room.token}"'.encode() in r.data


def test_view_room(client, room):
    r = client.get(f"/r/{room.token}/")
    assert r.status_code == 200
    assert crypto.server_pubkey_hex.encode() in r.data


def test_invite_qr(client, room):
    r = client.get(f"/r/{room.token}/invite.png")
    assert r.status_code == 200
    assert r.mimetype == "image/png"

    img = Image.open(BytesIO(r.data))
    assert img.format == "PNG"
    assert img.size == (512, 512)

    # Sample the centre of every module: the image must be exactly the QR code of the room URL
    # (error level L, no quiet zone), with dark modules black and light modules white.
    matrix = segno.make_qr(room.url, error="l", boost_error=False).matrix
    n = len(matrix)
    px = img.convert("L").load()
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            centre = (int((x + 0.5) * 512 / n), int((y + 0.5) * 512 / n))
            assert px[centre] == (0 if dark else 255), (x, y)


def test_views_require_public_read(client, room):
    room.default_read = False
    assert client.get(f"/r/{room.token}/").status_code == 403
    assert client.get(f"/r/{room.token}/invite.png").status_code == 403
