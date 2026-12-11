from flask import abort, render_template, Response, Blueprint, request

from .. import config, crypto, http
from ..model.room import get_accessible_rooms
from . import auth, converters  # noqa: F401


from io import BytesIO

import segno

from PIL import Image
from PIL.Image import NEAREST


views = Blueprint('views', __name__)

# Security headers for the web viewer: the HTML pages, the invite QR code and the static files that
# Flask serves.  They are deliberately *not* added to API/onion responses, which clients consume
# directly and which are never rendered by a browser.
#
# The page uses only same-origin scripts and styles (no inline script or style).  'unsafe-eval' is
# required by the bundled protobuf.js, which generates its (de)serializers with `new Function`; the
# favicon is an external image.
VIEWER_HEADERS = {
    'Content-Security-Policy': "; ".join(
        (
            "default-src 'self'",
            "script-src 'self' 'unsafe-eval'",
            "img-src 'self' https://avatars.githubusercontent.com",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        )
    ),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
}


@views.after_app_request
def add_viewer_security_headers(response):
    # (request.endpoint is also set for the error responses of these routes, e.g. 403/404.)
    if request.endpoint == 'static' or (request.blueprint == views.name):
        for name, value in VIEWER_HEADERS.items():
            response.headers.setdefault(name, value)
    return response


@views.get("/")
def serve_index():
    rooms = get_accessible_rooms()
    if len(rooms) == 0:
        return render_template('setup.html')
    if not config.HTTP_SHOW_INDEX:
        abort(http.FORBIDDEN)
    return render_template(
        "index.html", url_base=config.URL_BASE, rooms=rooms, pubkey=crypto.server_pubkey_hex
    )


@views.get("/r/<Room:room>/")
def view_room(room):
    if not room.default_read:
        abort(http.FORBIDDEN)

    return render_template(
        "view_room.html",
        room=room,
        show_recent=config.HTTP_SHOW_RECENT,
    )


@views.get("/r/<Room:room>/invite.png")
def serve_invite_qr(room):
    if not room.default_read:
        abort(http.FORBIDDEN)

    # Same image as the libqrencode version this replaces: error level L, smallest version that
    # fits, no quiet zone, dark=0/light=255 greyscale, scaled to 512x512.
    qr = segno.make_qr(room.url, error="l", boost_error=False)
    n = len(qr.matrix)
    img = Image.frombytes("L", (n, n), bytes(0 if px else 255 for row in qr.matrix for px in row))
    data = BytesIO()
    img = img.resize((512, 512), NEAREST)
    img.save(data, "PNG")
    return Response(data.getvalue(), mimetype="image/png")
