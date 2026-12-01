// Encryption for pastelo, shared by the write and view pages and the tests.
// AES-GCM with a fresh 256-bit key and 12-byte IV per paste; every value
// leaves here as base64url without padding.

const ALGORITHM = "AES-GCM";
const IV_BYTES = 12;
const BASE64URL = /^[A-Za-z0-9_-]*$/;

export async function encrypt(text) {
  const key = await globalThis.crypto.subtle.generateKey(
    { name: ALGORITHM, length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const plaintext = new TextEncoder().encode(text);
  const ciphertext = await globalThis.crypto.subtle.encrypt({ name: ALGORITHM, iv }, key, plaintext);
  const rawKey = await globalThis.crypto.subtle.exportKey("raw", key);
  return {
    key: toBase64url(new Uint8Array(rawKey)),
    iv: toBase64url(iv),
    ciphertext: toBase64url(new Uint8Array(ciphertext)),
  };
}

// Throws if the key is wrong or the IV or ciphertext were changed.
export async function decrypt(key, iv, ciphertext) {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    fromBase64url(key),
    { name: ALGORITHM },
    false,
    ["decrypt"],
  );
  const plaintext = await globalThis.crypto.subtle.decrypt(
    { name: ALGORITHM, iv: fromBase64url(iv) },
    cryptoKey,
    fromBase64url(ciphertext),
  );
  // ignoreBOM keeps a leading U+FEFF that is part of the text.
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
}

export function toBase64url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(string) {
  // atob alone would also accept "+", "/", padding and spaces.
  if (typeof string !== "string" || !BASE64URL.test(string)) {
    throw new TypeError("not a string of base64url without padding");
  }
  const binary = atob(string.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}
