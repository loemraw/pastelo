import { test } from "node:test";
import assert from "node:assert/strict";
import { encrypt, decrypt, toBase64url, fromBase64url } from "../web/crypto.js";

const BASE64URL = /^[A-Za-z0-9_-]*$/;

const texts = {
  ASCII: "Hello, world.",
  "multi-line": "first line\nsecond line\r\n\tindented third line\n\n",
  "emoji and non-Latin": "🙂🦊 naïve café · 日本語 · العربية · Ελληνικά · 𝄞",
  "empty string": "",
  "starting with U+FEFF": "\uFEFFtext after a byte order mark",
};

for (const [name, text] of Object.entries(texts)) {
  test(`round trip: ${name}`, async () => {
    const { key, iv, ciphertext } = await encrypt(text);
    assert.equal(await decrypt(key, iv, ciphertext), text);
  });
}

test("the key is 43 base64url characters and the IV 16", async () => {
  const { key, iv, ciphertext } = await encrypt("some text");
  assert.match(key, BASE64URL);
  assert.equal(key.length, 43);
  assert.match(iv, BASE64URL);
  assert.equal(iv.length, 16);
  assert.match(ciphertext, BASE64URL);
});

test("two encryptions of the same text differ", async () => {
  const first = await encrypt("the same text");
  const second = await encrypt("the same text");
  assert.notEqual(first.key, second.key);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("a wrong key throws", async () => {
  const paste = await encrypt("secret text");
  const other = await encrypt("other text");
  await assert.rejects(decrypt(other.key, paste.iv, paste.ciphertext));
});

test("a key cut short throws", async () => {
  const paste = await encrypt("secret text");
  await assert.rejects(decrypt(paste.key.slice(0, 30), paste.iv, paste.ciphertext));
});

test("a changed ciphertext byte throws", async () => {
  const paste = await encrypt("secret text");
  const bytes = fromBase64url(paste.ciphertext);
  bytes[0] ^= 0x01;
  await assert.rejects(decrypt(paste.key, paste.iv, toBase64url(bytes)));
});

test("fromBase64url(toBase64url(x)) round-trips", () => {
  const allByteValues = Uint8Array.from({ length: 256 }, (_, i) => i);
  for (let length = 0; length <= 256; length++) {
    const bytes = allByteValues.slice(0, length);
    const encoded = toBase64url(bytes);
    assert.match(encoded, BASE64URL);
    assert.deepEqual(fromBase64url(encoded), bytes);
  }
});

test("fromBase64url refuses anything but base64url without padding", () => {
  for (const bad of ["AAAA=", "AA+A", "AA/A", "AA A", "AAAAA"]) {
    assert.throws(() => fromBase64url(bad), `accepted ${JSON.stringify(bad)}`);
  }
});
