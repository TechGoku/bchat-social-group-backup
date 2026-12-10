import re
from pathlib import Path

from bsgs import session_pb2, utils

# A DataMessage-carrying Content as sent by BChat clients (captured from the wire format produced by
# the original protobuf 3.x generated module): body with a non-BMP emoji, timestamp, expireTimer,
# profileKey, a LokiProfile, a Quote and an AttachmentPointer.
CONTENT = bytes.fromhex(
    '0afd020a1248656c6c6f2c2042436861742120f09f918b12b2010915cd5b07000000001209696d6167652f706e67'
    '1a400101010101010101010101010101010101010101010101010101010101010101010101010101010101010101'
    '01010101010101010101010101010101010101012080103220020202020202020202020202020202020202020202'
    '02020202020202020202023a0970686f746f2e706e6748800550e003aa062368747470733a2f2f6578616d706c65'
    '2e636f6d2f66696c65732f31323334353637383928901c3220000102030405060708090a0b0c0d0e0f1011121314'
    '15161718191a1b1c1d1e1f38fbd095ffbc31425c0898c895ffbc3112423035616261626162616261626162616261'
    '62616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261'
    '6261621a0f6561726c696572206d657373616765aa06270a05416c696365121e68747470733a2f2f6578616d706c'
    '652e636f6d2f6176617461722e6a7067'
)


def test_parse_content():
    msg = session_pb2.Content.FromString(CONTENT)

    assert msg.HasField('dataMessage')
    assert not msg.HasField('callMessage')
    data = msg.dataMessage
    assert data.body == 'Hello, BChat! \U0001F44B'
    assert data.timestamp == 1700000000123
    assert data.expireTimer == 3600
    assert data.profileKey == bytes(range(32))
    assert data.profile.displayName == 'Alice'
    assert data.profile.profilePicture == 'https://example.com/avatar.jpg'

    assert data.quote.id == 1699999999000
    assert data.quote.author == '05' + 'ab' * 32
    assert data.quote.text == 'earlier message'

    assert len(data.attachments) == 1
    att = data.attachments[0]
    assert att.id == 123456789
    assert att.contentType == 'image/png'
    assert att.key == b'\x01' * 64
    assert att.digest == b'\x02' * 32
    assert att.size == 2048
    assert (att.width, att.height) == (640, 480)
    assert att.fileName == 'photo.png'
    assert att.url == 'https://example.com/files/123456789'


def test_roundtrip_is_wire_compatible():
    msg = session_pb2.Content.FromString(CONTENT)
    # Fields are emitted in field-number order, so re-serializing must give identical bytes.
    assert msg.SerializeToString() == CONTENT


def test_message_body():
    assert utils.message_body(CONTENT) == 'Hello, BChat! \U0001F44B'
    # BChat pads messages with 0x80 followed by 0x00s, which message_body must strip
    padded = utils.add_session_message_padding(CONTENT, len(CONTENT) + 100)
    assert len(padded) == len(CONTENT) + 100
    assert utils.message_body(padded) == 'Hello, BChat! \U0001F44B'


def test_message_body_empty_and_other_content():
    assert utils.message_body(b'') == ''

    msg = session_pb2.Content()
    msg.typingMessage.timestamp = 1
    msg.typingMessage.action = session_pb2.TypingMessage.STARTED
    assert utils.message_body(msg.SerializeToString()) == ''


def test_unknown_fields_are_tolerated():
    # Newer clients may add fields we don't know about; they must not break parsing.
    extra = b'\xf8\x06\x01'  # field 111, varint, value 1 (on Content)
    assert utils.message_body(CONTENT + extra) == 'Hello, BChat! \U0001F44B'


def test_generated_module_matches_static_proto(client):
    """The generated module and the proto served to the web viewer must describe the same thing."""
    proto = client.get('/static/session.proto')
    assert proto.status_code == 200
    text = proto.get_data(as_text=True)
    assert 'package signalservice;' in text
    assert 'message Content' in text

    assert text == (Path(__file__).parent.parent / 'bsgs' / 'static' / 'session.proto').read_text()

    messages = set(re.findall(r'^message\s+(\w+)', text, re.MULTILINE))
    assert messages  # sanity
    assert messages == set(session_pb2.DESCRIPTOR.message_types_by_name)
