#!/usr/bin/env python3
"""Developer check: screenshot a console page with an injected session cookie.

Usage: screenshot_check.py URL SESSION_COOKIE OUT_PNG [HASH]
Requires: chromium with --remote-debugging-port=9222 and websocket-client.
"""
import base64
import json
import sys
import time
import urllib.request

import websocket


def main() -> int:
    url, session, out = sys.argv[1], sys.argv[2], sys.argv[3]
    page_hash = sys.argv[4] if len(sys.argv) > 4 else ""
    targets = json.load(urllib.request.urlopen("http://127.0.0.1:9222/json"))
    target = next(t for t in targets if t["type"] == "page")
    ws = websocket.create_connection(target["webSocketDebuggerUrl"], timeout=20)
    counter = {"id": 0}
    errors = []

    def send(method, params=None):
        counter["id"] += 1
        ws.send(json.dumps({"id": counter["id"], "method": method, "params": params or {}}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == counter["id"]:
                return msg.get("result", {})
            if msg.get("method") in ("Runtime.exceptionThrown", "Log.entryAdded"):
                errors.append(msg["params"])

    send("Page.enable")
    send("Runtime.enable")
    send("Log.enable")
    host = "127.0.0.1"
    send("Network.enable")
    send("Network.setCookie", {"name": "nyx4r4_session", "value": session, "domain": host, "path": "/",
                               "httpOnly": True, "sameSite": "Strict"})
    send("Page.navigate", {"url": url + page_hash})
    time.sleep(4)
    shot = send("Page.captureScreenshot", {"format": "png"})
    with open(out, "wb") as fh:
        fh.write(base64.b64decode(shot["data"]))
    # Collect console/exception messages seen after navigation.
    ws.settimeout(0.5)
    try:
        while True:
            msg = json.loads(ws.recv())
            if msg.get("method") in ("Runtime.exceptionThrown", "Log.entryAdded"):
                errors.append(msg["params"])
    except Exception:
        pass
    for err in errors:
        print("BROWSER_ERROR:", json.dumps(err)[:400])
    print("saved", out, "errors:", len(errors))
    return 0


if __name__ == "__main__":
    sys.exit(main())
