import base64
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pastelo  # noqa: E402

MAX_BYTES = 1000
UNKNOWN_ID = "A" * 22
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def valid_paste():
    return {"iv": b64url(os.urandom(12)), "ciphertext": b64url(os.urandom(40))}


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        quiet = mock.patch.object(pastelo.PasteloHandler, "log_message")
        quiet.start()
        cls.addClassCleanup(quiet.stop)

        data_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(data_dir.cleanup)
        cls.data_dir = Path(data_dir.name) / "pastes"

        cls.server = pastelo.make_server(cls.data_dir, "127.0.0.1", 0, MAX_BYTES)
        cls.port = cls.server.server_address[1]
        thread = threading.Thread(target=cls.server.serve_forever)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()

    def request_with_raw_headers(self, method, path, headers):
        """Send exactly these headers and no body; http.client would add Content-Length."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest(method, path)
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()

    def raw_exchange(self, data):
        """Send these bytes as they are and return everything the server answers."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(data)
            received = b""
            while chunk := sock.recv(4096):
                received += chunk
        return received

    def post(self, body, content_type="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        return self.request("POST", "/api/pastes", body, {"Content-Type": content_type})

    def create_paste(self):
        paste = valid_paste()
        response, body = self.post(paste)
        self.assertEqual(response.status, 201, body)
        return json.loads(body)["id"], paste

    def assert_json_error(self, response, body, status):
        self.assertEqual(response.status, status, body)
        self.assertEqual(response.getheader("Content-Type"), "application/json")
        self.assertIsInstance(json.loads(body)["error"], str)

    # Creating and reading pastes

    def test_post_stores_the_paste_and_answers_with_its_id(self):
        paste = valid_paste()
        response, body = self.post(paste)
        self.assertEqual(response.status, 201)
        self.assertEqual(response.getheader("Content-Type"), "application/json")
        paste_id = json.loads(body)["id"]
        self.assertRegex(paste_id, r"^[A-Za-z0-9_-]{22}$")

        stored = json.loads((self.data_dir / f"{paste_id}.json").read_text())
        self.assertEqual(stored["iv"], paste["iv"])
        self.assertEqual(stored["ciphertext"], paste["ciphertext"])
        self.assertIsInstance(stored["created"], int)

    def test_post_accepts_a_charset_parameter(self):
        response, body = self.post(valid_paste(), "application/json; charset=utf-8")
        self.assertEqual(response.status, 201, body)

    def test_data_returns_what_was_stored(self):
        paste_id, paste = self.create_paste()
        response, body = self.request("GET", f"/p/{paste_id}/data")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "application/json")
        self.assertEqual(json.loads(body), paste)

    def test_data_for_an_unknown_id_is_404(self):
        response, body = self.request("GET", f"/p/{UNKNOWN_ID}/data")
        self.assertEqual(response.status, 404)
        self.assertEqual(json.loads(body), {"error": "not found"})

    def test_data_from_a_damaged_file_is_500(self):
        damaged = {
            "D" * 22: "",
            "E" * 22: json.dumps({"iv": b64url(os.urandom(12)), "created": 1}),
            "F" * 22: json.dumps(["not", "an", "object"]),
        }
        for paste_id, content in damaged.items():
            (self.data_dir / f"{paste_id}.json").write_text(content)
            with self.subTest(content=content):
                response, body = self.request("GET", f"/p/{paste_id}/data")
                self.assertEqual(response.status, 500)
                self.assertEqual(json.loads(body), {"error": "The paste's file is damaged."})

    # Pages and assets

    def test_root_serves_the_write_page(self):
        response, body = self.request("GET", "/")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
        self.assertEqual(body, (pastelo.WEB_DIR / "write.html").read_bytes())

    def test_paste_path_serves_the_view_page_whether_or_not_the_paste_exists(self):
        paste_id, _ = self.create_paste()
        for paste_id in (paste_id, UNKNOWN_ID):
            with self.subTest(paste_id=paste_id):
                response, body = self.request("GET", f"/p/{paste_id}")
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
                self.assertEqual(body, (pastelo.WEB_DIR / "view.html").read_bytes())

    def test_query_strings_are_ignored(self):
        response, _ = self.request("GET", "/?from=somewhere")
        self.assertEqual(response.status, 200)

    def test_static_assets_are_served_by_name(self):
        for name, content_type in [
            ("crypto.js", "text/javascript; charset=utf-8"),
            ("style.css", "text/css; charset=utf-8"),
        ]:
            with self.subTest(name=name):
                response, body = self.request("GET", f"/p/static/{name}")
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), content_type)
                self.assertEqual(body, (pastelo.WEB_DIR / name).read_bytes())

    def test_paths_outside_the_assets_are_404(self):
        for path in [
            "/p/static/../pastelo.py",
            "/p/static/%2e%2e/pastelo.py",
            "/p/static/missing.js",
            "/p/static/view.html",
            "/p/not-an-id",
            f"/p/{UNKNOWN_ID}/",
            "/pastelo.py",
            "/web/write.html",
        ]:
            with self.subTest(path=path):
                response, _ = self.request("GET", path)
                self.assertEqual(response.status, 404)

    # HEAD

    def test_head_answers_like_get_without_a_body(self):
        paste_id, _ = self.create_paste()
        for path in ["/", f"/p/{paste_id}", f"/p/{paste_id}/data", "/p/static/crypto.js"]:
            with self.subTest(path=path):
                get, _ = self.request("GET", path)
                head, _ = self.request("HEAD", path)
                self.assertEqual(head.status, get.status)
                get_headers = {k: v for k, v in get.getheaders() if k != "Date"}
                head_headers = {k: v for k, v in head.getheaders() if k != "Date"}
                self.assertEqual(head_headers, get_headers)

                # http.client never reads a body after HEAD, so check the bytes on the wire.
                received = self.raw_exchange(f"HEAD {path} HTTP/1.0\r\n\r\n".encode())
                self.assertTrue(received.endswith(b"\r\n\r\n"), received)

    # Methods

    def test_writing_methods_under_p_are_405(self):
        paste_id, _ = self.create_paste()
        for path in [f"/p/{paste_id}", f"/p/{paste_id}/data", "/p/static/crypto.js"]:
            for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"]:
                with self.subTest(method=method, path=path):
                    response, _ = self.request(method, path, b"{}", {"Content-Type": "application/json"})
                    self.assertEqual(response.status, 405)
                    self.assertEqual(response.getheader("Allow"), "GET, HEAD")
        self.assertTrue((self.data_dir / f"{paste_id}.json").exists())

    def test_methods_the_server_does_not_know_are_501_under_p(self):
        paste_id, _ = self.create_paste()
        for path in [f"/p/{paste_id}", f"/p/{paste_id}/data"]:
            with self.subTest(path=path):
                response, _ = self.request("PROPFIND", path)
                self.assertEqual(response.status, 501)
        self.assertTrue((self.data_dir / f"{paste_id}.json").exists())

    def test_other_methods_on_root_are_405(self):
        response, _ = self.request("POST", "/", b"{}", {"Content-Type": "application/json"})
        self.assertEqual(response.status, 405)
        self.assertEqual(response.getheader("Allow"), "GET, HEAD")

    def test_other_methods_on_api_pastes_are_405(self):
        for method in ["GET", "HEAD", "PUT"]:
            with self.subTest(method=method):
                response, _ = self.request(method, "/api/pastes")
                self.assertEqual(response.status, 405)
                self.assertEqual(response.getheader("Allow"), "POST")

    # Rejected uploads

    def test_invalid_bodies_are_400(self):
        iv = b64url(os.urandom(12))
        ciphertext = b64url(os.urandom(40))
        cases = {
            "not JSON": b"{not json",
            "not an object": [iv, ciphertext],
            "missing key": {"iv": iv},
            "extra key": {"iv": iv, "ciphertext": ciphertext, "created": 1},
            "iv not a string": {"iv": 12, "ciphertext": ciphertext},
            "padded base64url": {
                "iv": iv,
                "ciphertext": base64.urlsafe_b64encode(os.urandom(41)).decode(),
            },
            "standard base64 alphabet": {"iv": iv, "ciphertext": "+/" + ciphertext[2:]},
            "space in base64url": {"iv": iv, "ciphertext": ciphertext[:10] + " " + ciphertext[10:]},
            "impossible base64url length": {"iv": iv, "ciphertext": "A" * 25},
            "iv 11 bytes": {"iv": b64url(os.urandom(11)), "ciphertext": ciphertext},
            "iv 13 bytes": {"iv": b64url(os.urandom(13)), "ciphertext": ciphertext},
            "ciphertext 15 bytes": {"iv": iv, "ciphertext": b64url(os.urandom(15))},
        }
        for name, body in cases.items():
            with self.subTest(name):
                response, answer = self.post(body)
                self.assert_json_error(response, answer, 400)

    def test_wrong_content_type_is_415(self):
        response, body = self.post(valid_paste(), "text/plain")
        self.assert_json_error(response, body, 415)

    def test_missing_content_length_is_411(self):
        response, body = self.request_with_raw_headers(
            "POST", "/api/pastes", {"Content-Type": "application/json"}
        )
        self.assert_json_error(response, body, 411)

    def test_non_numeric_content_length_is_400(self):
        response, body = self.request_with_raw_headers(
            "POST", "/api/pastes", {"Content-Type": "application/json", "Content-Length": "ten"}
        )
        self.assert_json_error(response, body, 400)

    def test_content_length_over_the_drain_limit_is_413_without_reading_the_body(self):
        response, body = self.request_with_raw_headers(
            "POST",
            "/api/pastes",
            {"Content-Type": "application/json", "Content-Length": str(pastelo.DRAIN_LIMIT + 1)},
        )
        self.assert_json_error(response, body, 413)
        self.assertIn(f"{MAX_BYTES} bytes", json.loads(body)["error"])

    def test_a_body_well_over_the_limit_gets_a_readable_413(self):
        # Large enough that, left unread, it would reset the connection before the answer.
        response, body = self.post(b"x" * (1024 * 1024))
        self.assert_json_error(response, body, 413)
        self.assertIn(f"{MAX_BYTES} bytes", json.loads(body)["error"])

    def test_a_content_length_of_5000_digits_is_413(self):
        response, body = self.request_with_raw_headers(
            "POST",
            "/api/pastes",
            {"Content-Type": "application/json", "Content-Length": "9" * 5000},
        )
        self.assert_json_error(response, body, 413)

    def test_rejected_uploads_store_nothing(self):
        before = set(self.data_dir.iterdir())
        self.post({"iv": "", "ciphertext": ""})
        self.post(valid_paste(), "text/plain")
        self.assertEqual(set(self.data_dir.iterdir()), before)

    # Headers on every answer

    def test_security_headers_on_every_kind_of_answer(self):
        paste_id, _ = self.create_paste()
        json_type = {"Content-Type": "application/json"}
        answers = {
            "page": self.request("GET", "/")[0],
            "asset": self.request("GET", "/p/static/write.js")[0],
            "data": self.request("GET", f"/p/{paste_id}/data")[0],
            "upload": self.post(valid_paste())[0],
            "404": self.request("GET", "/nowhere")[0],
            "405": self.request("DELETE", f"/p/{paste_id}")[0],
            "411": self.request_with_raw_headers("POST", "/api/pastes", json_type)[0],
            "413": self.request_with_raw_headers(
                "POST", "/api/pastes", {**json_type, "Content-Length": str(pastelo.DRAIN_LIMIT + 1)}
            )[0],
            "415": self.post(valid_paste(), "text/plain")[0],
        }
        headers = {name: dict(response.getheaders()) for name, response in answers.items()}

        # The base class answers a malformed request line itself. (A line without a version
        # counts as HTTP/0.9, which gets no headers at all.)
        received = self.raw_exchange(b"GET / extra HTTP/1.0\r\n\r\n")
        status_line, *header_lines = received.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        self.assertIn(" 400 ", status_line)
        headers["malformed request"] = dict(line.split(": ", 1) for line in header_lines)

        for name, answer in headers.items():
            with self.subTest(name):
                self.assertEqual(answer["Content-Security-Policy"], CONTENT_SECURITY_POLICY)
                self.assertEqual(answer["X-Content-Type-Options"], "nosniff")
                self.assertEqual(answer["Referrer-Policy"], "no-referrer")
                self.assertEqual(answer["Cache-Control"], "no-store")
                self.assertNotIn("Python", answer["Server"])


if __name__ == "__main__":
    unittest.main()
