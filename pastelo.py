"""pastelo: a small pastebin whose server stores only ciphertext.

The writer's browser encrypts each paste with a random key and uploads the
ciphertext. The key travels in the link's #fragment, which browsers never send
to the server. This server stores the ciphertext and serves it, together with
the two pages that do the encrypting and decrypting.

A writer can also ask for a short link, a 6-character code that redirects to
the full link for ten minutes. Short links live only in this process's memory,
and while one lives the server holds that paste's key.

There are no accounts: put "/" and everything under "/api/" behind your sign-in,
and let anyone through to "/p/", which answers only GET and HEAD.

Python standard library only. Run `python3 pastelo.py --help` for the options.
"""

import argparse
import base64
import binascii
import json
import math
import os
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEB_DIR = Path(__file__).parent / "web"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}
JSON_TYPE = "application/json"
TEXT_TYPE = "text/plain; charset=utf-8"

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "connect-src 'self'",
        "img-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

PASTE_ID = r"[A-Za-z0-9_-]{22}"
BASE64URL = r"[A-Za-z0-9_-]*"
IV_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32

# Short links: no 0, 1, i, l or o, which are easy to misread.
SHORT_LINK_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
SHORT_LINK_LENGTH = 6
SHORT_LINK_SECONDS = 600
SHORT_CODE = rf"[{SHORT_LINK_ALPHABET}]{{{SHORT_LINK_LENGTH}}}"

# A body over the limit but no larger than this is read and thrown away before the 413.
DRAIN_LIMIT = 16 * 1024 * 1024
DRAIN_CHUNK = 64 * 1024


def load_web_files():
    """Read the pages, scripts and stylesheets in web/ into memory, by file name."""
    web_files = {}
    for path in sorted(WEB_DIR.iterdir()):
        if path.suffix in CONTENT_TYPES:
            web_files[path.name] = (CONTENT_TYPES[path.suffix], path.read_bytes())
    return web_files


def decode_base64url(value):
    """Decode a string of base64url without padding; None if it isn't one."""
    # Python's decoder skips characters outside the alphabet instead of failing.
    if not isinstance(value, str) or not re.fullmatch(BASE64URL, value):
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        return None


def check_paste(paste):
    """Say what's wrong with an uploaded paste, or return None if nothing is."""
    iv = decode_base64url(paste["iv"])
    if iv is None:
        return '"iv" must be a string of base64url without padding.'
    if len(iv) != IV_BYTES:
        return f'"iv" must decode to {IV_BYTES} bytes.'

    ciphertext = decode_base64url(paste["ciphertext"])
    if ciphertext is None:
        return '"ciphertext" must be a string of base64url without padding.'
    if len(ciphertext) < TAG_BYTES:
        return f'"ciphertext" must decode to at least {TAG_BYTES} bytes.'

    return None


def check_short_link_request(request):
    """Say what's wrong with a request for a short link, or return None if nothing is."""
    if not isinstance(request["id"], str) or not re.fullmatch(PASTE_ID, request["id"]):
        return '"id" must be a paste ID: 22 characters of base64url.'

    key = decode_base64url(request["key"])
    if key is None:
        return '"key" must be a string of base64url without padding.'
    if len(key) != KEY_BYTES:
        return f'"key" must decode to {KEY_BYTES} bytes.'

    return None


def store_paste(data_dir, iv, ciphertext):
    """Write a new paste to the data directory and return its ID."""
    paste_id = secrets.token_urlsafe(16)
    record = {"iv": iv, "ciphertext": ciphertext, "created": int(time.time())}

    fd, temp_path = tempfile.mkstemp(dir=data_dir, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as file:
            json.dump(record, file)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp_path, data_dir / f"{paste_id}.json")
    except BaseException:
        os.unlink(temp_path)
        raise

    return paste_id


class ShortLinks:
    """Short codes for full links, kept only in memory, each deleted when it expires."""

    def __init__(self, seconds):
        self.seconds = seconds
        # code -> (paste_id, key, deadline on the monotonic clock, deadline in Unix time)
        self.links = {}
        self.lock = threading.Lock()

    def add(self, paste_id, key):
        """Make a new code for the paste and key; return it and when it expires, in Unix time."""
        with self.lock:
            code = new_short_code()
            while code in self.links:
                code = new_short_code()
            expires = time.time() + self.seconds
            self.links[code] = (paste_id, key, time.monotonic() + self.seconds, expires)
        # The key leaves memory when the code expires, whether or not anyone asks for it again.
        timer = threading.Timer(self.seconds, self.remove, args=[code])
        timer.daemon = True
        timer.start()
        return code, expires

    def find(self, code):
        """Return the paste ID and key a live code stands for, or None."""
        with self.lock:
            link = self.links.get(code)
        if link is None:
            return None
        paste_id, key, monotonic_deadline, wall_deadline = link
        # Its timer may not have run yet. The monotonic clock can't be stepped back, but it
        # stops while the machine sleeps; the wall clock counts sleep. Either one ends it.
        if time.monotonic() >= monotonic_deadline or time.time() >= wall_deadline:
            return None
        return paste_id, key

    def remove(self, code):
        with self.lock:
            self.links.pop(code, None)


def new_short_code():
    return "".join(secrets.choice(SHORT_LINK_ALPHABET) for _ in range(SHORT_LINK_LENGTH))


def mask_short_codes(line):
    """Hide the short codes in a log line: until it expires, a code is as good as its key."""
    return re.sub(rf"/p/{SHORT_CODE}(?![A-Za-z0-9_-])", "/p/<short code>", line)


class PasteloHandler(BaseHTTPRequestHandler):
    server_version = "pastelo"
    sys_version = ""
    # For the errors the base class sends itself, such as a malformed request.
    error_content_type = TEXT_TYPE
    error_message_format = "%(code)d %(message)s\n"

    # The base class writes the line, escaping control characters, after the short codes are masked.
    def log_message(self, format, *args):
        super().log_message("%s", mask_short_codes(format % args))
    # Seconds a client may stall before its connection is dropped.
    timeout = 60

    def route(self):
        path = self.path.partition("?")[0]
        reading = self.command in ("GET", "HEAD")

        if path == "/":
            if reading:
                self.send_web_file("write.html")
            else:
                self.send_method_not_allowed("GET, HEAD")

        elif path == "/api/pastes":
            if self.command == "POST":
                self.create_paste()
            else:
                self.send_method_not_allowed("POST")

        elif path == "/api/short-links":
            if self.command == "POST":
                self.create_short_link()
            else:
                self.send_method_not_allowed("POST")

        elif path.startswith("/p/"):
            data_match = re.fullmatch(rf"/p/({PASTE_ID})/data", path)
            asset_match = re.fullmatch(r"/p/static/([^/]+\.(?:js|css|svg|png))", path)
            short_match = re.fullmatch(rf"/p/({SHORT_CODE})", path)

            if not reading:
                self.send_method_not_allowed("GET, HEAD")
            elif re.fullmatch(rf"/p/{PASTE_ID}", path):
                self.send_web_file("view.html")
            elif data_match:
                self.send_paste(data_match[1])
            elif asset_match and asset_match[1] in self.server.web_files:
                self.send_web_file(asset_match[1])
            elif short_match:
                self.follow_short_link(short_match[1])
            else:
                self.send_text(404, "Not found.")

        else:
            self.send_text(404, "Not found.")

    # The base class calls do_<METHOD>; it answers methods not listed here with 501.
    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = route

    def read_json_object(self, keys):
        """Read a JSON object with exactly these keys from the request body.

        If the request is refused, answer it and return None.
        """
        length = self.headers.get("Content-Length")
        if length is None:
            self.send_json(411, {"error": "The request needs a Content-Length."})
            return None
        if not re.fullmatch(r"[0-9]+", length):
            self.send_json(400, {"error": "Content-Length must be a whole number."})
            return None
        # int() refuses more than 4300 digits, and more than 15 is over any limit anyway.
        size = int(length) if len(length) <= 15 else math.inf
        if size > self.server.max_bytes:
            # Closing with the body unread resets the connection before the client reads the 413.
            if size <= DRAIN_LIMIT:
                self.discard_body(size)
            limit = self.server.max_bytes
            self.send_json(413, {"error": f"The paste is larger than the limit of {limit} bytes."})
            return None

        body = self.rfile.read(size)

        if self.headers.get_content_type() != JSON_TYPE:
            self.send_json(415, {"error": f"Content-Type must be {JSON_TYPE}."})
            return None

        # RecursionError: deeply nested JSON.
        try:
            value = json.loads(body)
        except (ValueError, RecursionError):
            self.send_json(400, {"error": "The body isn't valid JSON."})
            return None

        if not isinstance(value, dict) or set(value) != set(keys):
            names = " and ".join(f'"{key}"' for key in keys)
            message = f"The body must be a JSON object with exactly the keys {names}."
            self.send_json(400, {"error": message})
            return None

        return value

    def create_paste(self):
        paste = self.read_json_object(["iv", "ciphertext"])
        if paste is None:
            return

        problem = check_paste(paste)
        if problem:
            self.send_json(400, {"error": problem})
            return

        paste_id = store_paste(self.server.data_dir, paste["iv"], paste["ciphertext"])
        self.send_json(201, {"id": paste_id})

    def create_short_link(self):
        request = self.read_json_object(["id", "key"])
        if request is None:
            return

        problem = check_short_link_request(request)
        if problem:
            self.send_json(400, {"error": problem})
            return
        if not (self.server.data_dir / f"{request['id']}.json").exists():
            self.send_json(404, {"error": "There's no paste with that ID."})
            return

        code, expires_at = self.server.short_links.add(request["id"], request["key"])
        self.send_json(201, {"code": code, "expires": int(expires_at)})

    def follow_short_link(self, code):
        link = self.server.short_links.find(code)
        if link is None:
            # The view page explains that the short link has expired.
            self.send_web_file("view.html", status=404)
            return

        paste_id, key = link
        self.send_response(302)
        self.send_header("Location", f"/p/{paste_id}#{key}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def discard_body(self, length):
        while length > 0:
            chunk = self.rfile.read(min(length, DRAIN_CHUNK))
            if not chunk:
                break
            length -= len(chunk)

    def send_paste(self, paste_id):
        path = self.server.data_dir / f"{paste_id}.json"
        try:
            record = json.loads(path.read_bytes())
            paste = {"iv": record["iv"], "ciphertext": record["ciphertext"]}
        except FileNotFoundError:
            self.send_json(404, {"error": "not found"})
            return
        except (ValueError, KeyError, TypeError):
            self.send_json(500, {"error": "The paste's file is damaged."})
            return

        self.send_json(200, paste)

    def send_web_file(self, name, status=200):
        content_type, body = self.server.web_files[name]
        self.send_body(status, content_type, body)

    def send_json(self, status, value):
        self.send_body(status, JSON_TYPE, json.dumps(value).encode())

    def send_text(self, status, text):
        self.send_body(status, TEXT_TYPE, f"{text}\n".encode())

    def send_method_not_allowed(self, allowed):
        self.send_body(405, TEXT_TYPE, b"Method not allowed.\n", {"Allow": allowed})

    def send_body(self, status, content_type, body, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # Overridden so that every response carries these, the base class's own errors included.
    def end_headers(self):
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()


class PasteloServer(ThreadingHTTPServer):
    def __init__(self, address, data_dir, max_bytes, short_link_seconds):
        self.data_dir = data_dir
        self.max_bytes = max_bytes
        self.short_links = ShortLinks(short_link_seconds)
        self.web_files = load_web_files()
        super().__init__(address, PasteloHandler)


def make_server(data_dir, host, port, max_bytes, short_link_seconds=SHORT_LINK_SECONDS):
    """Create the data directory if needed and return a server bound to host and port."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    return PasteloServer((host, port), data_dir, max_bytes, short_link_seconds)


def main():
    parser = argparse.ArgumentParser(description="A small pastebin that stores only ciphertext.")
    parser.add_argument(
        "--data",
        required=True,
        help="directory for the pastes, created if missing",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="address to listen on (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="port to listen on, 0 for any free one (default: %(default)s)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=1048576,
        help="largest upload accepted, in bytes (default: %(default)s)",
    )
    args = parser.parse_args()

    server = make_server(args.data, args.host, args.port, args.max_bytes)

    # As PID 1 in a container, the process would otherwise ignore SIGTERM.
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))

    host, port = server.server_address[:2]
    print(f"pastelo listening on http://{host}:{port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
