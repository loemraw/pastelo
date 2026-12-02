# pastelo

A small self-hosted pastebin whose server stores only ciphertext. The writer's browser
encrypts the text, the server stores and serves what it was given, and the reader's browser
decrypts it. Text only.

pastelo has no accounts. A deployment puts the writing routes behind its own sign-in at a
reverse proxy and lets anyone through to the public prefix `/p/`, which answers only GET and
HEAD.

## How the encryption works

- The write page makes a random 256-bit AES-GCM key and a random 12-byte IV for each paste,
  encrypts the text in the browser, and uploads only the IV and ciphertext.
- The link it gives you is `https://<server>/p/<id>#<key>`. Browsers never send the part
  after `#` to any server, so the server stores and serves only ciphertext.
- The view page reads the key from the link, fetches the ciphertext and decrypts it in the
  browser. A wrong or changed key, IV or ciphertext fails to decrypt rather than showing
  garbage.
- Whoever has the whole link can read the paste. Share it like a password.
- The server sends the pages' code, so readers and writers trust whoever runs the server not to
  change that code to leak the key.

## Short links

A full link is too long to type, so after creating a paste the write page can also make a
short link, `<server>/p/<code>` with a 6-character code, for typing on another device. It
redirects to the full link for 10 minutes, any number of times. Short links are kept only in
the server's memory: never on disk, and lost when the server restarts. While a short link
lives, the server holds that paste's key, so that paste is no longer secret from the server.

## Routes

| Method    | Path                          | Who     | Answer                                                                                 |
| --------- | ----------------------------- | ------- | -------------------------------------------------------------------------------------- |
| GET, HEAD | `/`                           | writers | the write page                                                                         |
| POST      | `/api/pastes`                 | writers | stores a paste, `201 {"id": "<id>"}`                                                   |
| POST      | `/api/short-links`            | writers | makes a short link, `201 {"code": "<code>", "expires": <unix seconds>}`                |
| GET, HEAD | `/p/<id>`                     | public  | the view page, whether or not the paste exists                                         |
| GET, HEAD | `/p/<id>/data`                | public  | `{"iv": …, "ciphertext": …}`; `404 {"error": "not found"}`; 500 if the file is damaged |
| GET, HEAD | `/p/<code>`                   | public  | 302 to the full link while the short link lives; else 404 with the view page           |
| GET, HEAD | `/p/static/<file>`            | public  | the pages' scripts, stylesheet and icons: `.js`, `.css`, `.svg`, `.png`                |

Put `/` and everything under `/api/` behind your sign-in. Let everything under `/p/` through
without it; pastelo refuses any other method there (405, or 501 for a method it doesn't know).

`POST /api/pastes` takes `Content-Type: application/json` and a body of exactly
`{"iv": …, "ciphertext": …}`, both base64url without padding: the IV is 12 bytes and the
ciphertext at least 16 (the AES-GCM tag). A refused upload gets `{"error": "<what's wrong>"}`
with 411 (no `Content-Length`), 413 (over `--max-bytes`), 415 (another `Content-Type`) or 400
(anything else).

`POST /api/short-links` takes a body of exactly `{"id": …, "key": …}`: a paste's ID and its
key, 32 bytes of base64url without padding. It is refused the same ways, and with 404 if
there's no paste with that ID.

Every answer carries a strict Content-Security-Policy (scripts, styles and requests only
from the server itself, no framing), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

## Running it

Python 3.12 or newer, standard library only:

```sh
python3 pastelo.py --data ./data
```

| Option        | Default     | Meaning                                                    |
| ------------- | ----------- | ---------------------------------------------------------- |
| `--data`      | (required)  | directory for the pastes, created if missing               |
| `--host`      | `127.0.0.1` | address to listen on                                       |
| `--port`      | `8080`      | port to listen on; `0` picks a free one                    |
| `--max-bytes` | `1048576`   | largest upload body accepted, in bytes                     |

The upload is base64url inside JSON, so `--max-bytes` allows text of about three quarters of
that size.

pastelo prints `pastelo listening on http://HOST:PORT` to stderr once it's ready, logs each
request to stderr, and exits cleanly on SIGTERM. Access logs hold paste IDs, never keys, and
show short codes masked, since until it expires a code is as good as its key.

Browsers allow the encryption only on https or on localhost, so serve pastelo through a
reverse proxy with TLS.

## Storage

Each paste is one file, `<data>/<id>.json`:

```json
{"iv": "<base64url>", "ciphertext": "<base64url>", "created": 1764633600}
```

`created` is Unix seconds. IDs are 22 characters of base64url (128 random bits). Files are
written to a temporary file in the same directory, synced to disk, and renamed into place,
so a reader never sees half a paste. Back up or prune the directory with ordinary file tools.

## Tests

```sh
python3 -m unittest discover -s tests -v
node --test tests/*.test.mjs
```

`tests/test_server.py` runs the server in-process and checks routes, validation and headers.
`tests/crypto.test.mjs` checks the encryption round trips. `tests/flow.test.mjs` starts
`pastelo.py`, uploads a paste encrypted by `web/crypto.js`, and decrypts what comes back.
