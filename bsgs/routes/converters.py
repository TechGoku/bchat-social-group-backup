from ..web import app
from ..model.room import Room
from ..model.exc import NoSuchRoom

from .. import config

from werkzeug.routing import BaseConverter, ValidationError


class RoomTokenConverter(BaseConverter):
    """
    A room token name consisting of `a`-`z`, `A`-`Z`, `0`-`9`, `_`, and `-` characters.
    Max length 64.
    """

    regex = r"[\w-]{1,64}"

    def to_python(self, value):
        try:
            return Room(token=value)
        except NoSuchRoom:
            raise ValidationError()

    def to_value(self, value):
        return value.token


class AnyRoomTokenConverter(RoomTokenConverter):
    """
    A room token, as for `<Room:room>`, but handed to the view as the plain token even if there is
    no such room.  The view looks the room up itself (and a missing room is a 404 from the model).

    This is for the PUT and DELETE rules of `/room/<token>`.  With `<Room:room>`, a PUT or DELETE
    for a room that does not exist is answered 405 instead of 404, because werkzeug reports the
    methods of the other `/room/<Room:room>` rules.  The regex, and so the routing state, is the
    same as that of `Room`, so the GET rule, which keeps `<Room:room>`, is not affected.
    """

    def to_python(self, value):
        return value


class AnySessionIDConverter(BaseConverter):
    """
    A 66-hex-character bchat ID (`05...`) or blinded bchat ID (`15...`).
    """

    regex = r"bd[0-9a-fA-F]{64}"

    def to_python(self, value):
        return value


class BlindSessionIDConverter(BaseConverter):
    """
    A 66-hex-character blinded bchat ID (`bd...`).  Non-blinded bchat IDs are not permitted.
    """

    regex = r"bd[0-9a-fA-F]{64}"

    def to_python(self, value):
        return value


class UnblindedSessionIDConverter(BaseConverter):
    """
    A 66-hex character unblinded bchat ID (`bd...`).  *Blinded* Bchat IDs are not permitted.
    """

    regex = r"bd[0-9a-fA-F]{64}"

    def to_python(self, value):
        return value


app.url_map.converters['Room'] = RoomTokenConverter
app.url_map.converters['RoomToken'] = AnyRoomTokenConverter
app.url_map.converters['BlindSessionID'] = BlindSessionIDConverter
app.url_map.converters['UnblindedSessionID'] = UnblindedSessionIDConverter
app.url_map.converters['SessionID'] = (
    BlindSessionIDConverter if config.REQUIRE_BLIND_KEYS else AnySessionIDConverter
)
