// Helper for tests/test_view_room_reader.py: runs the web viewer's protobuf reader
// (bsgs/static/view_room.js) on the cases given as JSON on stdin and prints the results as JSON.
//
//   input:  [{"kind": "raw" | "padded", "b64": "..."}, ...]
//           "raw" is the protobuf bytes as they are; "padded" goes through makebuffer(), which
//           takes the base64 `data` field of a message and strips the 0x80 0x00... padding.
//   output: [{"ok": true, "body": string|null, "displayName": string|null}
//            | {"ok": false, "error": string}, ...]
//
// Then runs the page's own setup() against a fake DOM to check what gets rendered.

"use strict";

const fs = require("fs");
const path = require("path");

const viewer = require(path.join(__dirname, "..", "..", "bsgs", "static", "view_room.js"));

const decode = (c) => {
    if (c.kind === "padded") {
        return viewer.makebuffer(c.b64);
    }
    return new Uint8Array(Buffer.from(c.b64, "base64"));
};

const results = JSON.parse(fs.readFileSync(0, "utf8")).map((c) => {
    try {
        const { body, displayName } = viewer.parseContent(decode(c));
        return { ok: true, body: body ?? null, displayName: displayName ?? null };
    } catch (ex) {
        return { ok: false, error: String(ex && ex.message) };
    }
});

// Rendering: a fake document in which an element only accepts `textContent`, so any attempt to
// inject markup (innerHTML etc.) throws, and a fake fetch that returns the given messages.
const render = async (messages) => {
    const lis = [];
    const elem = {
        dataset: { pollUrl: "/poll", room: "r<b>oom" },
        children: [],
        replaceChildren(...kids) {
            this.children = kids;
        },
    };
    global.document = {
        getElementById: () => elem,
        createElement: (tag) => {
            const li = new Proxy(
                { tag, textContent: "" },
                {
                    set(target, prop, value) {
                        if (prop !== "textContent") {
                            throw new Error("unexpected property set: " + String(prop));
                        }
                        target[prop] = value;
                        return true;
                    },
                }
            );
            lis.push(li);
            return li;
        },
    };
    global.fetch = async () => ({ status: 200, json: async () => messages });
    global.setInterval = () => 0;
    global.console.warn = () => {};
    viewer.setup();
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    return elem.children.map((li) => li.textContent);
};

(async () => {
    const msg = (c) => ({ data: Buffer.from(c).toString("base64") });
    // Content{dataMessage{body: "<img src=x onerror=alert(1)>", profile{displayName: "<b>A</b>"}}}
    const body = Buffer.from("<img src=x onerror=alert(1)>");
    const name = Buffer.from("<b>A</b>");
    const profile = Buffer.concat([Buffer.from([0x0a, name.length]), name]);
    const dm = Buffer.concat([
        Buffer.from([0x0a, body.length]),
        body,
        Buffer.from([0xaa, 0x06, profile.length]), // field 101, length-delimited
        profile,
    ]);
    const content = Buffer.concat([Buffer.from([0x0a, dm.length]), dm]);
    const bad = Buffer.from([0x0a, 0x7f, 0x01]); // length exceeds the message
    const rendered = await render([
        msg(Buffer.concat([content, Buffer.from([0x80, 0, 0])])),
        { data: "not base64!" },
        msg(bad),
        { nodata: true },
        null,
    ]);
    const empty = await render([]);

    console.log(JSON.stringify({ results, rendered, empty }));
})();
