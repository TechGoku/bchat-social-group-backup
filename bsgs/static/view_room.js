"use strict";

// The room messages are protobuf-encoded `signalservice.Content` messages (see session.proto), and
// the viewer only shows the text and the sender's name.  Instead of a general protobuf library
// (whose generated decoders need 'unsafe-eval' in the Content-Security-Policy) this is a minimal
// reader of the wire format that extracts just these fields and skips everything else:
//
//   Content.dataMessage                 field 1,   message DataMessage
//     DataMessage.body                  field 1,   string
//     DataMessage.profile               field 101, message LokiProfile
//       LokiProfile.displayName         field 1,   string
//
// The data comes from other users and is untrusted: every read is bounds-checked, anything
// malformed throws, and the result is only ever displayed with textContent.

const FIELD_CONTENT_DATA_MESSAGE = 1;
const FIELD_DATA_MESSAGE_BODY = 1;
const FIELD_DATA_MESSAGE_PROFILE = 101;
const FIELD_PROFILE_DISPLAY_NAME = 1;

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_LENGTH_DELIMITED = 2;
const WIRE_FIXED32 = 5;

// Reads a varint at buf[pos], which must end before `end`.  Returns [value, nextPos].  (Values
// above 2^53 are not exact, which does not matter: callers only use them as tags or lengths, and
// both are range-checked.)
const readVarint = (buf, pos, end) => {
    let value = 0;
    let scale = 1;
    for (let i = 0; i < 10; i++) {
        if (pos >= end) {
            throw new Error("truncated varint");
        }
        const b = buf[pos++];
        value += (b & 0x7f) * scale;
        if ((b & 0x80) === 0) {
            return [value, pos];
        }
        scale *= 128;
    }
    throw new Error("varint too long");
};

// Walks the fields of the message stored in buf[start, end).  For each length-delimited field
// calls onBytes(fieldNumber, start, end) with the bounds of its payload; all other fields are
// skipped.  Throws if the message is malformed.
const forEachField = (buf, start, end, onBytes) => {
    let pos = start;
    while (pos < end) {
        let tag;
        [tag, pos] = readVarint(buf, pos, end);
        const wireType = tag % 8;
        const field = Math.floor(tag / 8);
        if (field < 1 || field > 0x1fffffff) {
            throw new Error("invalid field number");
        }
        switch (wireType) {
            case WIRE_VARINT:
                [, pos] = readVarint(buf, pos, end);
                break;
            case WIRE_FIXED64:
                if (end - pos < 8) {
                    throw new Error("truncated fixed64");
                }
                pos += 8;
                break;
            case WIRE_FIXED32:
                if (end - pos < 4) {
                    throw new Error("truncated fixed32");
                }
                pos += 4;
                break;
            case WIRE_LENGTH_DELIMITED: {
                let length;
                [length, pos] = readVarint(buf, pos, end);
                if (length > end - pos) {
                    throw new Error("length exceeds the message");
                }
                onBytes(field, pos, pos + length);
                pos += length;
                break;
            }
            default:
                // Groups (wire types 3 and 4) are obsolete and never used by Session/BChat;
                // 6 and 7 do not exist.
                throw new Error("unsupported wire type " + wireType);
        }
    }
};

const decodeUtf8 = (buf, start, end) => new TextDecoder("utf-8").decode(buf.subarray(start, end));

// Returns {body, displayName} from a protobuf-encoded Content message; either is undefined when
// absent.  Throws on malformed input.
const parseContent = (buf) => {
    let body;
    let displayName;
    forEachField(buf, 0, buf.length, (field, start, end) => {
        if (field !== FIELD_CONTENT_DATA_MESSAGE) {
            return;
        }
        forEachField(buf, start, end, (field, start, end) => {
            if (field === FIELD_DATA_MESSAGE_BODY) {
                body = decodeUtf8(buf, start, end);
            } else if (field === FIELD_DATA_MESSAGE_PROFILE) {
                forEachField(buf, start, end, (field, start, end) => {
                    if (field === FIELD_PROFILE_DISPLAY_NAME) {
                        displayName = decodeUtf8(buf, start, end);
                    }
                });
            }
        });
    });
    return { body, displayName };
};

// Decodes the base64 `data` of a message.  This data is padded with a 0x80 delimiter followed by
// any number of 0x00 bytes, but these are *not* part of the protocol buffer encoding, so they are
// stripped off.
const makebuffer = (raw) => {
    if (typeof raw !== "string") {
        throw new Error("message has no data");
    }
    const b = Uint8Array.from(atob(raw), (v) => v.charCodeAt(0));
    let realLength = b.length;
    while (realLength > 0 && b[realLength - 1] === 0) {
        realLength--;
    }
    if (realLength > 0 && b[realLength - 1] === 0x80) {
        realLength--;
    }
    return b.subarray(0, realLength);
};

const setup = () => {
    const elem = document.getElementById("messages");
    if (!elem) {
        return;
    }
    // The room token and poll URL come from data-* attributes (not inline script) so that the
    // page can be served with a Content-Security-Policy that forbids inline scripts.
    const url = elem.dataset.pollUrl;
    const room = elem.dataset.room;

    const show = (lines) => {
        elem.replaceChildren(
            ...lines.map((line) => {
                const li = document.createElement("li");
                li.textContent = line;
                return li;
            })
        );
    };

    const update = async () => {
        let msgs;
        try {
            const req = await fetch(url);
            if (req.status !== 200) {
                show([`HTTP ${req.status}`]);
                return;
            }
            msgs = await req.json();
        } catch (ex) {
            console.warn(ex);
            return;
        }
        if (!Array.isArray(msgs)) {
            return;
        }
        if (msgs.length === 0) {
            show([`the ${room} room is empty`]);
            return;
        }

        const lines = [];
        // The server returns the newest message first.
        for (const msg of msgs.reverse()) {
            try {
                const { body, displayName } = parseContent(makebuffer(msg.data));
                if (body) {
                    lines.push((displayName || "Anonymous") + ": " + body);
                }
            } catch (ex) {
                console.warn(ex);
            }
        }
        show(lines);
    };

    if (url) {
        update();
        setInterval(update, 5000);
    } else {
        show(["no poll url set"]);
    }
};

if (typeof module !== "undefined" && module.exports) {
    // Loaded by the node-based test, not by a browser.
    module.exports = { parseContent, makebuffer, readVarint, setup };
} else {
    setTimeout(setup, 0);
}
